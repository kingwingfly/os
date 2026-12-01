//! Lazy, strictly read-only VFS view of server `/srv` mounted at `/mnt/public` (`#122`).
//!
//! - Makes **ZERO** network requests at boot, on `stat("/mnt/public")`, or on `statfs("/mnt/public")`.
//! - Maps `/mnt/public/<rel>` strictly to `/srv/<rel>` on the Worker:
//!   - Metadata & directory listing via `GET /api/srv?op=stat|readdir&path=/srv/...`
//!   - File byte ranges via `GET /api/file?path=/srv/...` (`Range: bytes=start-end`)
//! - Every mutating VFS operation fails locally with `Errno::EROFS`.
//! - Server enforces standard CloudFS POSIX modes and ACLs for both signed-in users and guests.

use crate::cloudfs::{installed, promised};
use abi::contract::FsCapabilities;
use abi::fs::{
    Access, DirEntry, Entry, FILE_MAX, FileType, FsId, Handle, LockFamily, LockKind, LockRange,
    Metadata, NodeId, OpenOptions, OpenRef, RenameFlags, SetAttr, StatFs, Stop, Timespec, Walked,
    WriteAt, Written, XattrFlags, check_component,
};
use abi::{Errno, NAME_MAX};
use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use vfs::{BoxFuture, Conflict, Cred, Filesystem, Result, profiles};
use wasm_bindgen::JsCast;

const ROOT_INO: u64 = 1;
const GENERATION: u64 = 1;

#[derive(Clone, Debug)]
struct CachedNode {
    path: String,
    parent_ino: u64,
    name: String,
    meta: Metadata,
}

#[derive(Clone, Debug)]
struct OpenFile {
    path: String,
    meta: Metadata,
}

#[derive(Deserialize)]
struct SrvStatResp {
    ino: u64,
    file_type: String,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    #[serde(default)]
    mtime_sec: u64,
    #[serde(default)]
    mtime_nsec: u32,
}

#[derive(Deserialize)]
struct SrvReaddirResp {
    entries: Vec<SrvDirEntry>,
}

#[derive(Deserialize)]
struct SrvDirEntry {
    name: String,
    ino: u64,
    file_type: String,
}

fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

fn map_http_status(status: u16) -> Errno {
    match status {
        401 | 403 => Errno::EACCES,
        404 => Errno::ENOENT,
        400 => Errno::EINVAL,
        409 => Errno::EEXIST,
        412 => Errno::ESTALE,
        413 => Errno::EFBIG,
        _ => Errno::EIO,
    }
}

async fn host_fetch(url: &str, method: &str, range: Option<&str>) -> Result<(u16, Vec<u8>)> {
    let (global, func) = installed("publicSrvFetch")?;
    let range_js = match range {
        Some(r) => wasm_bindgen::JsValue::from_str(r),
        None => wasm_bindgen::JsValue::NULL,
    };
    let val = func
        .call3(
            &global,
            &wasm_bindgen::JsValue::from_str(url),
            &wasm_bindgen::JsValue::from_str(method),
            &range_js,
        )
        .map_err(|_| Errno::ENOTCONN)?;
    let obj = promised(val).await?;
    let status = js_sys::Reflect::get(&obj, &"status".into())
        .ok()
        .and_then(|v| v.as_f64())
        .ok_or(Errno::EIO)? as u16;
    let body_js = js_sys::Reflect::get(&obj, &"body".into()).map_err(|_| Errno::EIO)?;
    let body = if let Ok(arr) = body_js.dyn_into::<js_sys::Uint8Array>() {
        arr.to_vec()
    } else {
        Vec::new()
    };
    Ok((status, body))
}

fn srv_stat_to_metadata(s: &SrvStatResp) -> Metadata {
    let file_type = if s.file_type == "dir" {
        FileType::Dir
    } else {
        FileType::File
    };
    let ts = Timespec {
        sec: s.mtime_sec,
        nsec: s.mtime_nsec,
    };
    Metadata {
        file_type,
        mode: s.mode & 0o555,
        nlink: if file_type == FileType::Dir { 2 } else { 1 },
        uid: s.uid,
        gid: s.gid,
        size: s.size,
        atime: ts,
        mtime: ts,
        ctime: ts,
        rdev: None,
        acl: false,
    }
}

fn synthetic_root_meta() -> Metadata {
    let ts = Timespec { sec: 0, nsec: 0 };
    Metadata {
        file_type: FileType::Dir,
        mode: 0o555,
        nlink: 2,
        uid: 0,
        gid: 0,
        size: 0,
        atime: ts,
        mtime: ts,
        ctime: ts,
        rdev: None,
        acl: false,
    }
}

/// Strictly read-only, lazy VFS driver exposing the server's `/srv` tree at `/mnt/public`.
pub(crate) struct PublicSrvFs {
    fs_id: FsId,
    nodes_by_ino: RefCell<HashMap<u64, CachedNode>>,
    ino_by_path: RefCell<HashMap<String, u64>>,
    next_open_id: Cell<u64>,
    opens: RefCell<HashMap<u64, OpenFile>>,
}

impl PublicSrvFs {
    pub(crate) fn new() -> Self {
        let mut nodes_by_ino = HashMap::new();
        let mut ino_by_path = HashMap::new();
        nodes_by_ino.insert(
            ROOT_INO,
            CachedNode {
                path: "/srv".into(),
                parent_ino: ROOT_INO,
                name: String::new(),
                meta: synthetic_root_meta(),
            },
        );
        ino_by_path.insert("/srv".into(), ROOT_INO);
        Self {
            fs_id: FsId("cloud:public-srv".into()),
            nodes_by_ino: RefCell::new(nodes_by_ino),
            ino_by_path: RefCell::new(ino_by_path),
            next_open_id: Cell::new(1),
            opens: RefCell::new(HashMap::new()),
        }
    }

    fn handle_of(&self, ino: u64) -> Handle {
        Handle {
            fs: self.fs_id.clone(),
            node: NodeId {
                ino,
                generation: GENERATION,
            },
            proof: format!("public-srv:{ino}"),
        }
    }

    fn check_handle(&self, handle: &Handle) -> Result<CachedNode> {
        if handle.fs != self.fs_id || handle.node.generation != GENERATION {
            return Err(Errno::EACCES);
        }
        self.nodes_by_ino
            .borrow()
            .get(&handle.node.ino)
            .cloned()
            .ok_or(Errno::ESTALE)
    }

    fn remember(&self, parent_ino: u64, name: &str, path: String, resp: &SrvStatResp) -> Entry {
        // Avoid colliding with synthetic ROOT_INO == 1 if server inode happens to be 1.
        let ino = if path == "/srv" {
            ROOT_INO
        } else if resp.ino <= ROOT_INO {
            resp.ino.saturating_add(1_000_000)
        } else {
            resp.ino
        };
        let meta = srv_stat_to_metadata(resp);
        self.ino_by_path.borrow_mut().insert(path.clone(), ino);
        self.nodes_by_ino.borrow_mut().insert(
            ino,
            CachedNode {
                path,
                parent_ino,
                name: name.to_owned(),
                meta: meta.clone(),
            },
        );
        Entry {
            handle: self.handle_of(ino),
            metadata: meta,
        }
    }

    async fn fetch_stat(&self, path: &str) -> Result<SrvStatResp> {
        let url = format!("/api/srv?op=stat&path={}", encode_uri_component(path));
        let (status, body) = host_fetch(&url, "GET", None).await?;
        if status != 200 {
            return Err(map_http_status(status));
        }
        serde_json::from_slice::<SrvStatResp>(&body).map_err(|_| Errno::EIO)
    }
}

impl Filesystem for PublicSrvFs {
    fn id(&self) -> &FsId {
        &self.fs_id
    }

    fn capabilities(&self) -> FsCapabilities {
        profiles::IMAGE_PRIVATE
    }

    fn root(&self) -> Handle {
        self.handle_of(ROOT_INO)
    }

    fn lookup<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            check_component(name)?;
            let parent = self.check_handle(dir)?;
            if parent.meta.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            let child_path = format!("{}/{}", parent.path.trim_end_matches('/'), name);
            let resp = self.fetch_stat(&child_path).await?;
            Ok(self.remember(dir.node.ino, name, child_path, &resp))
        })
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            let mut cur_handle = dir.clone();
            let mut cur_node = self.check_handle(dir)?;
            for name in names {
                check_component(name)?;
            }
            let mut entries = Vec::new();
            for (idx, name) in names.iter().enumerate() {
                if cur_node.meta.file_type != FileType::Dir {
                    return Ok(Walked {
                        entries,
                        stop: Some(Stop::NotDirectory(idx.saturating_sub(1))),
                    });
                }
                match self.lookup(cred, &cur_handle, name).await {
                    Ok(entry) => {
                        cur_handle = entry.handle.clone();
                        cur_node = self.check_handle(&cur_handle)?;
                        entries.push(entry);
                    }
                    Err(Errno::ENOENT) => {
                        return Ok(Walked {
                            entries,
                            stop: Some(Stop::Missing(idx)),
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(Walked {
                entries,
                stop: None,
            })
        })
    }

    fn parent<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async move {
            let node = self.check_handle(dir)?;
            if node.meta.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            if dir.node.ino == ROOT_INO {
                return Ok(None);
            }
            let parent = self
                .nodes_by_ino
                .borrow()
                .get(&node.parent_ino)
                .cloned()
                .ok_or(Errno::ENOENT)?;
            Ok(Some((
                Entry {
                    handle: self.handle_of(node.parent_ino),
                    metadata: parent.meta,
                },
                node.name,
            )))
        })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let cached = self.check_handle(handle)?;
            // Root `/mnt/public` metadata stays 100% local so `ls /mnt` never triggers network I/O.
            if handle.node.ino == ROOT_INO {
                return Ok(cached.meta);
            }
            let resp = self.fetch_stat(&cached.path).await?;
            let meta = srv_stat_to_metadata(&resp);
            if let Some(slot) = self.nodes_by_ino.borrow_mut().get_mut(&handle.node.ino) {
                slot.meta = meta.clone();
            }
            Ok(meta)
        })
    }

    fn setattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let cached = self.check_handle(handle)?;
            if *attr == SetAttr::default() {
                return Ok(cached.meta);
            }
            Err(Errno::EROFS)
        })
    }

    fn read_dir<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let node = self.check_handle(dir)?;
            if node.meta.file_type != FileType::Dir {
                return Err(Errno::ENOTDIR);
            }
            let url = format!(
                "/api/srv?op=readdir&path={}",
                encode_uri_component(&node.path)
            );
            let (status, body) = host_fetch(&url, "GET", None).await?;
            if status != 200 {
                return Err(map_http_status(status));
            }
            let parsed: SrvReaddirResp = serde_json::from_slice(&body).map_err(|_| Errno::EIO)?;
            Ok(parsed
                .entries
                .into_iter()
                .map(|e| {
                    let ino = if e.ino <= ROOT_INO {
                        e.ino.saturating_add(1_000_000)
                    } else {
                        e.ino
                    };
                    DirEntry {
                        name: e.name,
                        node: NodeId {
                            ino,
                            generation: GENERATION,
                        },
                        file_type: if e.file_type == "dir" {
                            FileType::Dir
                        } else {
                            FileType::File
                        },
                    }
                })
                .collect())
        })
    }

    fn read_link<'a>(&'a self, _cred: &'a Cred, _link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn create<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
        _options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn mkdir<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn mknod<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
        _rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn mksock<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn symlink<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn link<'a>(
        &'a self,
        _cred: &'a Cred,
        _existing: &'a Handle,
        _dir: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn unlink<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn rmdir<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn rename<'a>(
        &'a self,
        _cred: &'a Cred,
        _from_dir: &'a Handle,
        _from_name: &'a str,
        _to_dir: &'a Handle,
        _to_name: &'a str,
        _flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn getxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async { Err(Errno::ENODATA) })
    }

    fn setxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
        _value: &'a [u8],
        _flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn listxattr<'a>(&'a self, _cred: &'a Cred, _handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async {
            Ok(StatFs {
                block_size: 4096,
                blocks: 0,
                blocks_free: 0,
                files: 0,
                files_free: 0,
                name_max: NAME_MAX as u64,
            })
        })
    }

    fn open<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            let access = options.access()?;
            if matches!(access, Access::Write | Access::ReadWrite)
                || options.is_truncate()
                || options.is_create()
            {
                return Err(Errno::EROFS);
            }
            if access == Access::Exec {
                return Err(Errno::EACCES);
            }
            let cached = self.check_handle(handle)?;
            let mut meta = cached.meta.clone();
            if cached.meta.file_type == FileType::File && access == Access::Read {
                // Verify READ permission + freshness upfront via HEAD `/api/file?path=/srv/...`.
                let url = format!("/api/file?path={}", encode_uri_component(&cached.path));
                let (status, _) = host_fetch(&url, "HEAD", None).await?;
                if status != 200 {
                    return Err(map_http_status(status));
                }
                if let Ok(fresh) = self.fetch_stat(&cached.path).await {
                    meta = srv_stat_to_metadata(&fresh);
                }
            }
            let id = self.next_open_id.get();
            self.next_open_id.set(id.wrapping_add(1).max(1));
            self.opens.borrow_mut().insert(
                id,
                OpenFile {
                    path: cached.path,
                    meta,
                },
            );
            Ok(OpenRef {
                fs: self.fs_id.clone(),
                id,
                node: handle.node,
                access,
            })
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if open.fs != self.fs_id {
                return Err(Errno::EACCES);
            }
            let entry = self.opens.borrow().get(&open.id).cloned().ok_or(Errno::EBADF)?;
            Ok(entry.meta)
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if open.fs != self.fs_id {
                return Err(Errno::EACCES);
            }
            if open.access != Access::Read {
                return Err(Errno::EBADF);
            }
            if offset > FILE_MAX || offset.checked_add(buf.len() as u64).is_none_or(|e| e > FILE_MAX)
            {
                return Err(Errno::EINVAL);
            }
            let entry = self.opens.borrow().get(&open.id).cloned().ok_or(Errno::EBADF)?;
            if entry.meta.file_type == FileType::Dir {
                return Err(Errno::EISDIR);
            }
            if buf.is_empty() || offset >= entry.meta.size {
                return Ok(0);
            }
            let want_end = offset
                .saturating_add(buf.len() as u64)
                .min(entry.meta.size)
                .saturating_sub(1);
            let range = format!("bytes={offset}-{want_end}");
            let url = format!("/api/file?path={}", encode_uri_component(&entry.path));
            let (status, body) = host_fetch(&url, "GET", Some(&range)).await?;
            if status == 416 {
                return Ok(0);
            }
            if status != 200 && status != 206 {
                return Err(map_http_status(status));
            }
            let slice = if status == 200 {
                let start = (offset as usize).min(body.len());
                &body[start..]
            } else {
                &body[..]
            };
            let take = slice.len().min(buf.len());
            buf[..take].copy_from_slice(&slice[..take]);
            Ok(take)
        })
    }

    fn write_at<'a>(
        &'a self,
        _open: &'a OpenRef,
        _buf: &'a [u8],
        _at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn set_len<'a>(&'a self, _open: &'a OpenRef, _size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EROFS) })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs != self.fs_id {
                return Err(Errno::EACCES);
            }
            Ok(())
        })
    }

    fn lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn try_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn unlock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn test_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs == self.fs_id {
                self.opens.borrow_mut().remove(&open.id);
            }
            Ok(())
        })
    }
}
