use super::*;
use crate::cloudfs::{CloudMountDriver, installed, promised};
use abi::{Batch, Bytes, Call, Dirent, Errno};
use serde_json::Value;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use vfs::procfs::{ProcDynamicEntry, ProcFs, ProcProvider};
use vfs::{
    BoxFuture, Cred, FILE_MAX, FileType, Filesystem, FsId, Handle, LockFamily, LockKind, LockRange,
    NodeId, RenameFlags, SetAttr, Timespec, XattrFlags, check_component,
};

/// `/proc` provider: numeric PIDs (`1`, `2`, ...), `self`, `mounts`, and `uptime` are served 100%
/// locally inside `os_vfs::ProcFs` via `ProcBridge` hooks with ZERO network RPCs (#54 L3a).
/// Non-numeric remote server accelerator/container job entries (`/proc/<hex-job-id>`) are queried
/// ONLY when remote accelerator devices (`archive` or `media`) are attached on this instance.
#[derive(Clone)]
pub(crate) struct BrowserProcProvider {
    state: Rc<RefCell<crate::State>>,
    cloud_mount: Rc<CloudMountDriver>,
}

impl BrowserProcProvider {
    pub(super) fn new(state: Rc<RefCell<crate::State>>, cloud_mount: Rc<CloudMountDriver>) -> Self {
        Self { state, cloud_mount }
    }

    pub(super) fn can_query_remote(&self, cred: &Cred) -> bool {
        let (remote_attached, has_accel) = {
            let st = self.state.borrow();
            (
                st.remote_attached && st.cloud_session.is_some(),
                st.attached_devices.contains_key("archive")
                    || st.attached_devices.contains_key("media"),
            )
        };
        if !remote_attached || !has_accel || !self.cloud_mount.is_cloud_signed_in() {
            return false;
        }
        if cred.token.as_deref().is_some_and(|t| !t.is_empty()) {
            return installed("cloudFsPost").is_ok();
        }
        if let Some(pid) = self
            .cloud_mount
            .active_pid
            .get()
            .filter(|&p| p < SCOPED_PAGE_PID_BASE)
        {
            if self.cloud_mount.is_pid_cloud_denied(pid) {
                return false;
            }
            let cloud_allowed = self
                .state
                .borrow()
                .table
                .proc(pid)
                .is_some_and(|p| p.state != abi::ProcState::Zombie && p.cred.cloud_access);
            return cloud_allowed
                && installed("cloudFsPost").is_ok()
                && installed("serviceAuthPost").is_ok();
        }
        self.cloud_mount.page_cloud_token().is_some() && installed("cloudFsPost").is_ok()
    }

    pub(super) async fn proc_call(&self, cred: &Cred, call: Call) -> vfs::Result<Value> {
        if !self.can_query_remote(cred) {
            return Err(Errno::ENOENT);
        }
        let proc_pid = self
            .cloud_mount
            .active_pid
            .get()
            .filter(|&p| p < SCOPED_PAGE_PID_BASE);
        let token = if let Some(tok) = cred.token.as_deref().filter(|t| !t.is_empty()) {
            Some(tok.to_string())
        } else if let Some(pid) = proc_pid {
            let existing = self.state.borrow().table.proc(pid).and_then(|p| {
                p.cred
                    .remote
                    .as_ref()
                    .filter(|r| r.cloud_access)
                    .map(|r| r.token.clone())
            });
            if let Some(tok) = existing {
                Some(tok)
            } else {
                let rem = crate::lazy_mint_remote_cred(&self.state, pid)
                    .await
                    .map_err(|_| Errno::ENOENT)?;
                Some(rem.token)
            }
        } else {
            self.cloud_mount.page_cloud_token()
        };
        if let Some(token) = token {
            let Ok((global, post)) = installed("cloudFsPost") else {
                return Err(Errno::ENOENT);
            };
            let instance_id = self.state.borrow().instance_id.clone();
            let body = serde_json::to_vec(&Batch {
                calls: vec![call],
                umask: None,
                sudo: false,
                pid: proc_pid,
                process: Some(token.clone()),
            })
            .map_err(|_| Errno::EIO)?;
            let headers = js_sys::Object::new();
            let _ =
                js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into());
            let _ = js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &token.into());
            if !instance_id.is_empty() {
                let _ =
                    js_sys::Reflect::set(&headers, &"X-OS-Instance".into(), &instance_id.into());
            }
            let arr = js_sys::Uint8Array::from(body.as_slice());
            let answer = post
                .call3(&global, &"/api/sys".into(), &headers, &arr)
                .map_err(|_| Errno::EIO)?;
            let reply = promised(answer).await?;
            let status = js_sys::Reflect::get(&reply, &"status".into())
                .ok()
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0) as u16;
            if status != 200 {
                return Err(Errno::ENOENT);
            }
            let raw = js_sys::Reflect::get(&reply, &"body".into()).map_err(|_| Errno::EIO)?;
            let bytes = js_sys::Uint8Array::new(&raw).to_vec();
            let res: abi::Results = serde_json::from_slice(&bytes).map_err(|_| Errno::EIO)?;
            return res
                .results
                .into_iter()
                .next()
                .ok_or(Errno::EIO)?
                .into_result()
                .map_err(|e| e.errno);
        }
        Err(Errno::ENOENT)
    }

    pub(super) async fn read_proc_file(&self, cred: &Cred, path: &str) -> vfs::Result<Vec<u8>> {
        let val = self
            .proc_call(
                cred,
                Call::Pread {
                    fd: None,
                    path: Some(path.to_string()),
                    offset: 0,
                    count: abi::INLINE_MAX,
                },
            )
            .await?;
        let data: Bytes = serde_json::from_value(val["data"].clone()).map_err(|_| Errno::EIO)?;
        Ok(data.0)
    }
    pub(super) async fn remote_job_entries(&self, cred: &Cred) -> Vec<(String, FileType)> {
        if !self.can_query_remote(cred) {
            return Vec::new();
        }
        let Ok(val) = self
            .proc_call(
                cred,
                Call::Getdents {
                    path: "/proc".to_string(),
                    cookie: 0,
                    count: None,
                },
            )
            .await
        else {
            return Vec::new();
        };
        let Ok(entries) = serde_json::from_value::<Vec<Dirent>>(val) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in entries {
            if !proc_is_remote_job_id(&e.name) {
                continue;
            }
            let file_type = e
                .stat
                .as_ref()
                .map_or(FileType::Dir, |s| proc_file_type_from_mode(s.mode));
            out.push((e.name, file_type));
        }
        out
    }
}

impl ProcProvider for BrowserProcProvider {
    fn list_pids<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, Vec<u32>> {
        // Numeric PIDs are 100% instance-local in `LocalProcessTable` (ZERO network RPCs).
        Box::pin(async { Ok(Vec::new()) })
    }

    fn top_entries<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, Vec<ProcDynamicEntry>> {
        // Keep `ProcFs::lookup` 100% local (ZERO network RPCs for `/proc/uptime`, `/proc/mounts`,
        // `/proc/self`, or `/proc/<pid>`). Remote accelerator jobs are merged directly in
        // `BrowserProcFs::read_dir` and resolved on demand in `BrowserProcFs::lookup`.
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_top<'a>(&'a self, cred: &'a Cred, name: &'a str) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move { self.read_proc_file(cred, &format!("/proc/{name}")).await })
    }

    fn pid_entries<'a>(
        &'a self,
        _cred: &'a Cred,
        _pid: u32,
    ) -> BoxFuture<'a, Vec<ProcDynamicEntry>> {
        // All numeric `/proc/<pid>/*` entries render 100% locally (ZERO network RPCs).
        Box::pin(async { Ok(Vec::new()) })
    }

    fn read_pid<'a>(
        &'a self,
        _cred: &'a Cred,
        _pid: u32,
        _name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async { Err(Errno::ENOENT) })
    }
}

pub(super) const PROC_GENERATION: u64 = 1;
pub(super) const PROC_ROOT_INO: u64 = 1;
pub(super) const PROC_REMOTE_TAG: u64 = 8;
pub(super) const PROC_REMOTE_OPEN_BIT: u64 = 1 << 63;

pub(super) fn proc_is_remote_ino(ino: u64) -> bool {
    ino <= abi::fs::JS_SAFE && (ino >> 48) == PROC_REMOTE_TAG
}

pub(super) fn proc_is_local_only_root_child(name: &str) -> bool {
    matches!(
        name,
        "mounts"
            | "self"
            | "uptime"
            | "cmdline"
            | "filesystems"
            | "version"
            | "meminfo"
            | "cpuinfo"
            | "stat"
            | "loadavg"
            | "sys"
    ) || name.parse::<u32>().is_ok_and(|pid| pid.to_string() == name)
}

pub(super) fn proc_is_remote_job_id(name: &str) -> bool {
    !name.is_empty()
        && !proc_is_local_only_root_child(name)
        && (name.len() == 32 || !name.bytes().all(|b| b.is_ascii_digit()))
        && name.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn proc_file_type_from_mode(mode: u32) -> FileType {
    match mode & abi::S_IFMT {
        abi::S_IFDIR => FileType::Dir,
        abi::S_IFLNK => FileType::Symlink,
        abi::S_IFCHR => FileType::CharDevice,
        abi::S_IFSOCK => FileType::Socket,
        abi::S_IFIFO => FileType::Fifo,
        _ => FileType::File,
    }
}

pub(super) fn proc_metadata_from_stat(st: &abi::Stat) -> vfs::Metadata {
    vfs::Metadata {
        file_type: proc_file_type_from_mode(st.mode),
        mode: (st.mode & 0o7777) as u16,
        nlink: st.nlink,
        uid: st.uid,
        gid: st.gid,
        size: st.size,
        atime: Timespec {
            sec: st.atime,
            nsec: st.atime_nsec,
        },
        mtime: Timespec {
            sec: st.mtime,
            nsec: st.mtime_nsec,
        },
        ctime: Timespec {
            sec: st.ctime,
            nsec: st.ctime_nsec,
        },
        rdev: st.rdev.clone(),
        acl: st.acl,
    }
}

pub(super) struct BrowserProcOpen {
    ino: u64,
    access: vfs::Access,
    bytes: Option<Vec<u8>>,
    metadata: vfs::Metadata,
}

pub(super) struct BrowserProcState {
    next_remote_id: u64,
    paths: HashMap<u64, String>,
    path_to_ino: HashMap<String, u64>,
    parents: HashMap<u64, (u64, String)>,
    next_open: u64,
    opens: HashMap<u64, BrowserProcOpen>,
}

impl Default for BrowserProcState {
    fn default() -> Self {
        Self {
            next_remote_id: 1,
            paths: HashMap::new(),
            path_to_ino: HashMap::new(),
            parents: HashMap::new(),
            next_open: 1,
            opens: HashMap::new(),
        }
    }
}

impl BrowserProcState {
    pub(super) fn intern_remote(
        &mut self,
        parent_ino: u64,
        name: &str,
        path: &str,
    ) -> vfs::Result<u64> {
        if let Some(&ino) = self.path_to_ino.get(path) {
            self.parents
                .entry(ino)
                .or_insert_with(|| (parent_ino, name.to_string()));
            return Ok(ino);
        }
        let seq = self.next_remote_id;
        if seq > 0xffff_ffff_ffff {
            return Err(Errno::ENOSPC);
        }
        self.next_remote_id += 1;
        let ino = (PROC_REMOTE_TAG << 48) | seq;
        self.paths.insert(ino, path.to_string());
        self.path_to_ino.insert(path.to_string(), ino);
        self.parents.insert(ino, (parent_ino, name.to_string()));
        Ok(ino)
    }
}

/// Wrapper over [`ProcFs`] delegating non-numeric `/proc/<job-id>` directory hierarchies
/// (`/proc/<job>/{status,cmdline,fd,fd/<n>}`) to `/api/sys` while keeping local PID and namespace
/// entries inside `os_vfs::ProcFs`.
pub(crate) struct BrowserProcFs {
    fs_id: FsId,
    inner: Rc<ProcFs<BrowserProcProvider>>,
    provider: BrowserProcProvider,
    state: RefCell<BrowserProcState>,
}

impl BrowserProcFs {
    pub(super) fn new(
        fs_id: FsId,
        inner: Rc<ProcFs<BrowserProcProvider>>,
        provider: BrowserProcProvider,
    ) -> Self {
        Self {
            fs_id,
            inner,
            provider,
            state: RefCell::new(BrowserProcState::default()),
        }
    }

    pub(super) fn handle(&self, ino: u64) -> Handle {
        Handle {
            fs: self.fs_id.clone(),
            node: NodeId {
                ino,
                generation: PROC_GENERATION,
            },
            proof: String::new(),
        }
    }

    pub(super) fn check_remote_handle(&self, handle: &Handle) -> vfs::Result<String> {
        if handle.fs != self.fs_id || !handle.proof.is_empty() {
            return Err(Errno::EACCES);
        }
        if handle.node.generation != PROC_GENERATION {
            return Err(Errno::ESTALE);
        }
        if !proc_is_remote_ino(handle.node.ino) {
            return Err(Errno::ESTALE);
        }
        self.state
            .borrow()
            .paths
            .get(&handle.node.ino)
            .cloned()
            .ok_or(Errno::ESTALE)
    }

    pub(super) async fn remote_meta(&self, cred: &Cred, path: &str) -> vfs::Result<vfs::Metadata> {
        let val = self
            .provider
            .proc_call(
                cred,
                Call::Lstat {
                    path: path.to_string(),
                },
            )
            .await?;
        let st: abi::Stat = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
        Ok(proc_metadata_from_stat(&st))
    }

    pub(super) async fn lookup_remote(
        &self,
        cred: &Cred,
        parent_ino: u64,
        parent_path: &str,
        name: &str,
    ) -> vfs::Result<vfs::Entry> {
        check_component(name)?;
        let child_path = format!("{parent_path}/{name}");
        let metadata = self.remote_meta(cred, &child_path).await?;
        let ino = self
            .state
            .borrow_mut()
            .intern_remote(parent_ino, name, &child_path)?;
        Ok(vfs::Entry {
            handle: self.handle(ino),
            metadata,
        })
    }

    pub(super) async fn walk_via_lookup(
        &self,
        cred: &Cred,
        dir: &Handle,
        names: &[String],
    ) -> vfs::Result<vfs::Walked> {
        for name in names {
            check_component(name)?;
        }
        let cur_meta = self.metadata(cred, dir).await?;
        if !cur_meta.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        let mut cur_handle = dir.clone();
        let mut cur_type = FileType::Dir;
        let mut entries = Vec::new();
        for (idx, name) in names.iter().enumerate() {
            if idx > 0 {
                let stop = match cur_type {
                    FileType::Dir => None,
                    FileType::Symlink => Some(vfs::Stop::Symlink(idx - 1)),
                    _ => Some(vfs::Stop::NotDirectory(idx - 1)),
                };
                if stop.is_some() {
                    return Ok(vfs::Walked { entries, stop });
                }
            }
            match self.lookup(cred, &cur_handle, name).await {
                Ok(entry) => {
                    cur_handle = entry.handle.clone();
                    cur_type = entry.metadata.file_type;
                    entries.push(entry);
                }
                Err(Errno::ENOENT) => {
                    return Ok(vfs::Walked {
                        entries,
                        stop: Some(vfs::Stop::Missing(idx)),
                    });
                }
                Err(e) => return Err(e),
            }
        }
        Ok(vfs::Walked {
            entries,
            stop: None,
        })
    }
}

impl Filesystem for BrowserProcFs {
    fn id(&self) -> &FsId {
        &self.fs_id
    }

    fn capabilities(&self) -> abi::contract::FsCapabilities {
        self.inner.capabilities()
    }

    fn root(&self) -> Handle {
        self.inner.root()
    }

    fn lookup<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let parent_path = self.check_remote_handle(dir)?;
                if !self.remote_meta(cred, &parent_path).await?.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                return self
                    .lookup_remote(cred, dir.node.ino, &parent_path, name)
                    .await;
            }
            check_component(name)?;
            if dir.node.ino == PROC_ROOT_INO && !proc_is_local_only_root_child(name) {
                if !proc_is_remote_job_id(name) || !self.provider.can_query_remote(cred) {
                    return Err(Errno::ENOENT);
                }
                return self.lookup_remote(cred, PROC_ROOT_INO, "/proc", name).await;
            }
            let entry = self.inner.lookup(cred, dir, name).await?;
            // Promote dynamic directory entries under a remote numeric PID (`TAG_PID_DYN = 5`)
            // so `fd/<n>` inside remote PID directories can be traversed too.
            if entry.metadata.is_dir()
                && ((entry.handle.node.ino >> 48) == 5 || (entry.handle.node.ino >> 48) == 1)
                && (dir.node.ino >> 48) == 2
                && (dir.node.ino & 0xffff) == 0
            {
                let pid = ((dir.node.ino >> 16) & 0xffff_ffff) as u32;
                let path = format!("/proc/{pid}/{name}");
                let ino = self
                    .state
                    .borrow_mut()
                    .intern_remote(dir.node.ino, name, &path)?;
                return Ok(vfs::Entry {
                    handle: self.handle(ino),
                    metadata: entry.metadata,
                });
            }
            Ok(entry)
        })
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, vfs::Walked> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                return self.walk_via_lookup(cred, dir, names).await;
            }
            if dir.node.ino == PROC_ROOT_INO
                && names
                    .first()
                    .is_some_and(|n| !proc_is_local_only_root_child(n))
            {
                return self.walk_via_lookup(cred, dir, names).await;
            }
            match self.inner.walk(cred, dir, names).await {
                Ok(mut walked) => {
                    if dir.node.ino == PROC_ROOT_INO
                        && let Some(first) = walked.entries.first_mut()
                        && first.metadata.is_dir()
                        && ((first.handle.node.ino >> 48) == 1
                            || (first.handle.node.ino >> 48) == 5)
                    {
                        return self.walk_via_lookup(cred, dir, names).await;
                    }
                    Ok(walked)
                }
                Err(Errno::ENOTDIR) if names.len() > 1 => {
                    self.walk_via_lookup(cred, dir, names).await
                }
                Err(e) => Err(e),
            }
        })
    }

    fn parent<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(vfs::Entry, String)>> {
        Box::pin(async move {
            if !proc_is_remote_ino(dir.node.ino) {
                return self.inner.parent(cred, dir).await;
            }
            let _ = self.check_remote_handle(dir)?;
            let parent = self.state.borrow().parents.get(&dir.node.ino).cloned();
            let Some((parent_ino, name)) = parent else {
                return Ok(None);
            };
            let parent_handle = self.handle(parent_ino);
            let metadata = self.metadata(cred, &parent_handle).await?;
            Ok(Some((
                vfs::Entry {
                    handle: parent_handle,
                    metadata,
                },
                name,
            )))
        })
    }

    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, vfs::Metadata> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let path = self.check_remote_handle(handle)?;
                return self.remote_meta(cred, &path).await;
            }
            self.inner.metadata(cred, handle).await
        })
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, vfs::Metadata> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let path = self.check_remote_handle(handle)?;
                let meta = self.remote_meta(cred, &path).await?;
                if *attr == SetAttr::default() {
                    return Ok(meta);
                }
                return Err(Errno::EPERM);
            }
            self.inner.setattr(cred, handle, attr).await
        })
    }

    fn read_dir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Vec<vfs::DirEntry>> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let dir_path = self.check_remote_handle(dir)?;
                if !self.remote_meta(cred, &dir_path).await?.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                let val = self
                    .provider
                    .proc_call(
                        cred,
                        Call::Getdents {
                            path: dir_path.clone(),
                            cookie: 0,
                            count: None,
                        },
                    )
                    .await?;
                let entries: Vec<Dirent> = serde_json::from_value(val).map_err(|_| Errno::EIO)?;
                let mut state = self.state.borrow_mut();
                let mut out = Vec::with_capacity(entries.len());
                for de in entries {
                    if de.name == "." || de.name == ".." {
                        continue;
                    }
                    let child_path = format!("{dir_path}/{}", de.name);
                    let ino = state.intern_remote(dir.node.ino, &de.name, &child_path)?;
                    let file_type = de
                        .stat
                        .as_ref()
                        .map(|s| proc_file_type_from_mode(s.mode))
                        .unwrap_or(FileType::File);
                    out.push(vfs::DirEntry {
                        name: de.name,
                        node: NodeId {
                            ino,
                            generation: PROC_GENERATION,
                        },
                        file_type,
                    });
                }
                return Ok(out);
            }
            let mut entries = self.inner.read_dir(cred, dir).await?;
            if dir.node.ino == PROC_ROOT_INO {
                let remote_jobs = self.provider.remote_job_entries(cred).await;
                let mut state = self.state.borrow_mut();
                for de in &mut entries {
                    if !proc_is_local_only_root_child(&de.name) {
                        let child_path = format!("/proc/{}", de.name);
                        de.node.ino = state.intern_remote(PROC_ROOT_INO, &de.name, &child_path)?;
                    }
                }
                for (name, file_type) in remote_jobs {
                    if entries.iter().any(|de| de.name == name) {
                        continue;
                    }
                    let child_path = format!("/proc/{name}");
                    let ino = state.intern_remote(PROC_ROOT_INO, &name, &child_path)?;
                    entries.push(vfs::DirEntry {
                        name,
                        node: NodeId {
                            ino,
                            generation: PROC_GENERATION,
                        },
                        file_type,
                    });
                }
            }
            Ok(entries)
        })
    }

    fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async move {
            if proc_is_remote_ino(link.node.ino) {
                let path = self.check_remote_handle(link)?;
                let val = self
                    .provider
                    .proc_call(cred, Call::Readlink { path })
                    .await?;
                return serde_json::from_value::<String>(val).map_err(|_| Errno::EIO);
            }
            self.inner.read_link(cred, link).await
        })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a vfs::OpenOptions,
    ) -> BoxFuture<'a, (vfs::Entry, vfs::OpenRef)> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) || dir.node.ino == PROC_ROOT_INO {
                check_component(name)?;
                match self.lookup(cred, dir, name).await {
                    Ok(entry) => {
                        if options.is_create_new() {
                            return Err(Errno::EEXIST);
                        }
                        if entry.metadata.is_dir() {
                            return Err(Errno::EISDIR);
                        }
                        let open = self.open(cred, &entry.handle, options).await?;
                        return Ok((entry, open));
                    }
                    Err(Errno::ENOENT) if proc_is_remote_ino(dir.node.ino) => {
                        return Err(Errno::EACCES);
                    }
                    Err(e) if proc_is_remote_ino(dir.node.ino) => return Err(e),
                    Err(_) => {}
                }
            }
            self.inner.create(cred, dir, name, mode, options).await
        })
    }

    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.mkdir(cred, dir, name, mode).await
        })
    }

    fn mknod<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        rdev: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.mknod(cred, dir, name, mode, rdev).await
        })
    }

    fn symlink<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        target: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                return self
                    .inner
                    .symlink(cred, &self.inner.root(), name, target)
                    .await;
            }
            self.inner.symlink(cred, dir, name, target).await
        })
    }

    fn link<'a>(
        &'a self,
        cred: &'a Cred,
        target: &'a Handle,
        dir: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, vfs::Entry> {
        Box::pin(async move {
            if proc_is_remote_ino(target.node.ino) || proc_is_remote_ino(dir.node.ino) {
                if proc_is_remote_ino(target.node.ino) {
                    let _ = self.check_remote_handle(target)?;
                }
                if proc_is_remote_ino(dir.node.ino) {
                    let _ = self.check_remote_handle(dir)?;
                }
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.link(cred, target, dir, name).await
        })
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.unlink(cred, dir, name).await
        })
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(dir.node.ino) {
                let _ = self.check_remote_handle(dir)?;
                check_component(name)?;
                return Err(Errno::EPERM);
            }
            self.inner.rmdir(cred, dir, name).await
        })
    }

    fn rename<'a>(
        &'a self,
        cred: &'a Cred,
        from_dir: &'a Handle,
        from: &'a str,
        to_dir: &'a Handle,
        to: &'a str,
        flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(from_dir.node.ino) || proc_is_remote_ino(to_dir.node.ino) {
                if proc_is_remote_ino(from_dir.node.ino) {
                    let _ = self.check_remote_handle(from_dir)?;
                }
                if proc_is_remote_ino(to_dir.node.ino) {
                    let _ = self.check_remote_handle(to_dir)?;
                }
                check_component(from)?;
                check_component(to)?;
                return Err(Errno::EPERM);
            }
            self.inner
                .rename(cred, from_dir, from, to_dir, to, flags)
                .await
        })
    }

    fn getxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return self.inner.getxattr(cred, &self.inner.root(), name).await;
            }
            self.inner.getxattr(cred, handle, name).await
        })
    }

    fn setxattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
        value: &'a [u8],
        flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return self
                    .inner
                    .setxattr(cred, &self.inner.root(), name, value, flags)
                    .await;
            }
            self.inner.setxattr(cred, handle, name, value, flags).await
        })
    }

    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return Ok(Vec::new());
            }
            self.inner.listxattr(cred, handle).await
        })
    }

    fn removexattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if proc_is_remote_ino(handle.node.ino) {
                let _ = self.check_remote_handle(handle)?;
                return self.inner.removexattr(cred, &self.inner.root(), name).await;
            }
            self.inner.removexattr(cred, handle, name).await
        })
    }

    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, vfs::StatFs> {
        self.inner.statfs(cred)
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a vfs::OpenOptions,
    ) -> BoxFuture<'a, vfs::OpenRef> {
        Box::pin(async move {
            if !proc_is_remote_ino(handle.node.ino) {
                return self.inner.open(cred, handle, options).await;
            }
            let path = self.check_remote_handle(handle)?;
            let access = options.access()?;
            let mut metadata = self.remote_meta(cred, &path).await?;
            if access != vfs::Access::Path {
                if metadata.is_symlink() {
                    return Err(Errno::ELOOP);
                }
                if metadata.is_dir() {
                    if access.writes() || options.is_truncate() {
                        return Err(Errno::EISDIR);
                    }
                } else if access.writes() || options.is_truncate() || access == vfs::Access::Exec {
                    return Err(Errno::EACCES);
                }
            }
            let bytes = if metadata.is_file() && access != vfs::Access::Path {
                let data = self.provider.read_proc_file(cred, &path).await?;
                metadata.size = data.len() as u64;
                Some(data)
            } else {
                None
            };
            let mut state = self.state.borrow_mut();
            let id = state.next_open | PROC_REMOTE_OPEN_BIT;
            state.next_open += 1;
            state.opens.insert(
                id,
                BrowserProcOpen {
                    ino: handle.node.ino,
                    access,
                    bytes,
                    metadata,
                },
            );
            Ok(vfs::OpenRef {
                fs: self.fs_id.clone(),
                id,
                node: handle.node,
                access,
            })
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a vfs::OpenRef) -> BoxFuture<'a, vfs::Metadata> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.open_metadata(open).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            Ok(rec.metadata.clone())
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.read_at(open, buf, offset).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if !rec.access.reads() {
                return Err(Errno::EBADF);
            }
            if rec.metadata.is_dir() {
                return Err(Errno::EISDIR);
            }
            let Some(bytes) = rec.bytes.as_deref() else {
                return Err(Errno::EINVAL);
            };
            if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            if offset >= bytes.len() as u64 || buf.is_empty() {
                return Ok(0);
            }
            let start = offset as usize;
            let len = (bytes.len() - start).min(buf.len());
            buf[..len].copy_from_slice(&bytes[start..start + len]);
            Ok(len)
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        buf: &'a [u8],
        at: vfs::WriteAt,
    ) -> BoxFuture<'a, vfs::Written> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.write_at(open, buf, at).await;
            }
            let state = self.state.borrow();
            let _ = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            Err(Errno::EBADF)
        })
    }

    fn set_len<'a>(&'a self, open: &'a vfs::OpenRef, size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.set_len(open, size).await;
            }
            let state = self.state.borrow();
            let _ = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            Err(Errno::EINVAL)
        })
    }

    fn sync_all<'a>(&'a self, open: &'a vfs::OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.sync_all(open).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn lock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.lock(open, family, kind, range).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Err(Errno::ENOLCK)
        })
    }

    fn try_lock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        self.lock(open, family, kind, range)
    }

    fn unlock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.unlock(open, family, range).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn test_lock<'a>(
        &'a self,
        open: &'a vfs::OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> BoxFuture<'a, Option<vfs::Conflict>> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.test_lock(open, kind, range).await;
            }
            let state = self.state.borrow();
            let rec = state
                .opens
                .get(&open.id)
                .filter(|r| open.fs == self.fs_id && r.ino == open.node.ino)
                .ok_or(Errno::EBADF)?;
            if rec.access == vfs::Access::Path {
                return Err(Errno::EBADF);
            }
            Ok(None)
        })
    }

    fn release<'a>(&'a self, open: &'a vfs::OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if (open.id & PROC_REMOTE_OPEN_BIT) == 0 {
                return self.inner.release(open).await;
            }
            let mut state = self.state.borrow_mut();
            if state
                .opens
                .get(&open.id)
                .is_none_or(|r| open.fs != self.fs_id || r.ino != open.node.ino)
            {
                return Err(Errno::EBADF);
            }
            state.opens.remove(&open.id);
            Ok(())
        })
    }
}
