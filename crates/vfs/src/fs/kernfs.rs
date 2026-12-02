//! Shared virtual filesystem core (mirroring Linux `fs/kernfs/`).
//!
//! In Linux, `sysfs`, `cgroup2`, `securityfs`, and `debugfs` share a common in-memory virtual
//! filesystem engine (`kernfs`) rather than re-implementing VFS boilerplate. [`Kernfs`] implements
//! the complete [`Filesystem`] trait once over any [`KernfsOps`] provider.

use crate::fs::libfs::{PSEUDO_GENERATION, PSEUDO_ROOT_INO, PathInoTable};
use crate::{
    Access, BoxFuture, Conflict, Cred, DirEntry, Entry, FILE_MAX, FileType, Filesystem, FsId,
    Handle, LockFamily, LockKind, LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags,
    Result, SetAttr, StatFs, Stop, Timespec, Walked, WriteAt, Written, XattrFlags, check_component,
};
use abi::Errno;
use abi::contract::FsCapabilities;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

/// Virtual tree node resolved by a [`KernfsOps`] backend.
pub enum KernfsNode {
    Dir {
        mode: u16,
        children: Vec<(String, FileType)>,
    },
    File {
        mode: u16,
        writable: bool,
        bytes: Vec<u8>,
    },
    Symlink {
        target: String,
    },
}

/// Pluggable backend for [`Kernfs`]-powered virtual filesystems (`sysfs`, `securityfs`, `debugfs`).
pub trait KernfsOps {
    fn capabilities(&self) -> FsCapabilities;
    fn resolve(&self, path: &str) -> Option<KernfsNode>;

    /// Optional access gate invoked on lookup/walk/open/readdir (e.g. `debugfs` root-only gate).
    fn check_access(&self, _cred: &Cred, _path: &str) -> Result<()> {
        Ok(())
    }

    /// Optional attribute write handler for writable kernfs attributes.
    fn write_attr(&self, _cred: &Cred, _path: &str, _data: &[u8]) -> Result<()> {
        Err(Errno::EACCES)
    }
}

struct OpenKernfsFile {
    path: String,
    cred: Cred,
    writable: bool,
    bytes: Vec<u8>,
    metadata: Metadata,
}

/// Complete [`Filesystem`] implementation backed by [`KernfsOps`].
pub struct Kernfs<O: KernfsOps> {
    id: FsId,
    mounted_at: Timespec,
    ops: O,
    paths: RefCell<PathInoTable>,
    next_open: Cell<u64>,
    opens: RefCell<HashMap<u64, OpenKernfsFile>>,
}

impl<O: KernfsOps> Kernfs<O> {
    pub fn new(id: FsId, mounted_at: Timespec, ops: O) -> Self {
        Self {
            id,
            mounted_at,
            ops,
            paths: RefCell::new(PathInoTable::new()),
            next_open: Cell::new(1),
            opens: RefCell::new(HashMap::new()),
        }
    }

    pub fn ops(&self) -> &O {
        &self.ops
    }

    fn handle_for(&self, ino: u64) -> Handle {
        Handle {
            fs: self.id.clone(),
            node: NodeId {
                ino,
                generation: PSEUDO_GENERATION,
            },
            proof: String::new(),
        }
    }

    fn check_handle(&self, handle: &Handle) -> Result<String> {
        if handle.fs != self.id {
            return Err(Errno::EACCES);
        }
        if handle.node.generation != PSEUDO_GENERATION {
            return Err(Errno::ESTALE);
        }
        self.paths
            .borrow()
            .path(handle.node.ino)
            .ok_or(Errno::ESTALE)
    }

    fn join(parent: &str, name: &str) -> String {
        if parent.is_empty() {
            name.to_string()
        } else {
            format!("{parent}/{name}")
        }
    }

    fn metadata_of(&self, node: &KernfsNode) -> Metadata {
        match node {
            KernfsNode::Dir { mode, .. } => Metadata {
                file_type: FileType::Dir,
                mode: mode & 0o7777,
                nlink: 2,
                uid: 0,
                gid: 0,
                size: 0,
                atime: self.mounted_at,
                mtime: self.mounted_at,
                ctime: self.mounted_at,
                rdev: None,
                acl: false,
            },
            KernfsNode::File { mode, bytes, .. } => Metadata {
                file_type: FileType::File,
                mode: mode & 0o7777,
                nlink: 1,
                uid: 0,
                gid: 0,
                size: bytes.len() as u64,
                atime: self.mounted_at,
                mtime: self.mounted_at,
                ctime: self.mounted_at,
                rdev: None,
                acl: false,
            },
            KernfsNode::Symlink { target } => Metadata {
                file_type: FileType::Symlink,
                mode: 0o777,
                nlink: 1,
                uid: 0,
                gid: 0,
                size: target.len() as u64,
                atime: self.mounted_at,
                mtime: self.mounted_at,
                ctime: self.mounted_at,
                rdev: None,
                acl: false,
            },
        }
    }

    fn entry_for_path(&self, path: &str) -> Result<Entry> {
        let node = self.ops.resolve(path).ok_or(Errno::ENOENT)?;
        let ino = self.paths.borrow_mut().intern(path);
        Ok(Entry {
            handle: self.handle_for(ino),
            metadata: self.metadata_of(&node),
        })
    }
}

impl<O: KernfsOps> Filesystem for Kernfs<O> {
    fn id(&self) -> &FsId {
        &self.id
    }

    fn capabilities(&self) -> FsCapabilities {
        self.ops.capabilities()
    }

    fn root(&self) -> Handle {
        self.handle_for(PSEUDO_ROOT_INO)
    }

    fn lookup<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            check_component(name)?;
            let dir_path = self.check_handle(dir)?;
            self.ops.check_access(cred, &dir_path)?;
            let Some(KernfsNode::Dir { .. }) = self.ops.resolve(&dir_path) else {
                return Err(Errno::ENOTDIR);
            };
            let child = Self::join(&dir_path, name);
            self.entry_for_path(&child)
        })
    }

    fn walk<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            for name in names {
                check_component(name)?;
            }
            let mut cur_path = self.check_handle(dir)?;
            self.ops.check_access(cred, &cur_path)?;
            let Some(KernfsNode::Dir { .. }) = self.ops.resolve(&cur_path) else {
                return Err(Errno::ENOTDIR);
            };
            let mut entries = Vec::new();
            for (idx, name) in names.iter().enumerate() {
                let next_path = Self::join(&cur_path, name);
                let Some(node) = self.ops.resolve(&next_path) else {
                    return Ok(Walked {
                        entries,
                        stop: Some(Stop::Missing(idx)),
                    });
                };
                let ino = self.paths.borrow_mut().intern(&next_path);
                let meta = self.metadata_of(&node);
                let is_symlink = meta.is_symlink();
                let is_dir = meta.is_dir();
                entries.push(Entry {
                    handle: self.handle_for(ino),
                    metadata: meta,
                });
                if is_symlink {
                    return Ok(Walked {
                        entries,
                        stop: Some(Stop::Symlink(idx)),
                    });
                }
                if !is_dir && idx + 1 < names.len() {
                    return Ok(Walked {
                        entries,
                        stop: Some(Stop::NotDirectory(idx)),
                    });
                }
                if is_dir && idx + 1 < names.len() {
                    self.ops.check_access(cred, &next_path)?;
                }
                cur_path = next_path;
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
            let path = self.check_handle(dir)?;
            if path.is_empty() {
                return Ok(None);
            }
            let (parent_path, leaf) = match path.rsplit_once('/') {
                Some((p, n)) => (p, n.to_string()),
                None => ("", path.clone()),
            };
            let entry = self.entry_for_path(parent_path)?;
            Ok(Some((entry, leaf)))
        })
    }

    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let path = self.check_handle(handle)?;
            self.ops.check_access(cred, &path)?;
            let node = self.ops.resolve(&path).ok_or(Errno::ENOENT)?;
            Ok(self.metadata_of(&node))
        })
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let path = self.check_handle(handle)?;
            self.ops.check_access(cred, &path)?;
            let node = self.ops.resolve(&path).ok_or(Errno::ENOENT)?;
            if *attr == SetAttr::default() {
                return Ok(self.metadata_of(&node));
            }
            Err(Errno::EPERM)
        })
    }

    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let path = self.check_handle(dir)?;
            self.ops.check_access(cred, &path)?;
            let Some(KernfsNode::Dir { children, .. }) = self.ops.resolve(&path) else {
                return Err(Errno::ENOTDIR);
            };
            let mut out = Vec::with_capacity(children.len());
            for (name, file_type) in children {
                let child_path = Self::join(&path, &name);
                let ino = self.paths.borrow_mut().intern(&child_path);
                out.push(DirEntry {
                    name,
                    node: NodeId {
                        ino,
                        generation: PSEUDO_GENERATION,
                    },
                    file_type,
                });
            }
            Ok(out)
        })
    }

    fn read_link<'a>(&'a self, cred: &'a Cred, link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async move {
            let path = self.check_handle(link)?;
            self.ops.check_access(cred, &path)?;
            match self.ops.resolve(&path).ok_or(Errno::ENOENT)? {
                KernfsNode::Symlink { target } => Ok(target),
                _ => Err(Errno::EINVAL),
            }
        })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async move {
            check_component(name)?;
            let dir_path = self.check_handle(dir)?;
            self.ops.check_access(cred, &dir_path)?;
            let Some(KernfsNode::Dir { .. }) = self.ops.resolve(&dir_path) else {
                return Err(Errno::ENOTDIR);
            };
            let child = Self::join(&dir_path, name);
            match self.entry_for_path(&child) {
                Ok(entry) => {
                    if options.is_create_new() {
                        return Err(Errno::EEXIST);
                    }
                    if entry.metadata.is_dir() {
                        return Err(Errno::EISDIR);
                    }
                    let open = self.open(cred, &entry.handle, options).await?;
                    Ok((entry, open))
                }
                Err(Errno::ENOENT) => Err(Errno::EPERM),
                Err(e) => Err(e),
            }
        })
    }

    fn mkdir<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn mknod<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
        _rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn symlink<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn link<'a>(
        &'a self,
        _cred: &'a Cred,
        _target: &'a Handle,
        _dir: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn unlink<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn rmdir<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn rename<'a>(
        &'a self,
        _cred: &'a Cred,
        _from_dir: &'a Handle,
        _from: &'a str,
        _to_dir: &'a Handle,
        _to: &'a str,
        _flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn getxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Err(Errno::ENODATA)
        })
    }

    fn setxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        _name: &'a str,
        _value: &'a [u8],
        _flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Err(Errno::EOPNOTSUPP)
        })
    }

    fn listxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Ok(Vec::new())
        })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Err(Errno::EOPNOTSUPP)
        })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            Ok(StatFs {
                block_size: 4096,
                blocks: 0,
                blocks_free: 0,
                files: 0,
                files_free: 0,
                name_max: abi::NAME_MAX as u64,
            })
        })
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            let path = self.check_handle(handle)?;
            let access = options.access()?;
            if access != Access::Path {
                self.ops.check_access(cred, &path)?;
            }
            let node = self.ops.resolve(&path).ok_or(Errno::ENOENT)?;
            match node {
                KernfsNode::Dir { .. } => {
                    if access.writes() || options.is_truncate() {
                        return Err(Errno::EISDIR);
                    }
                    let meta = self.metadata_of(&node);
                    let id = self.next_open.get();
                    self.next_open.set(id + 1);
                    self.opens.borrow_mut().insert(
                        id,
                        OpenKernfsFile {
                            path,
                            cred: cred.clone(),
                            writable: false,
                            bytes: Vec::new(),
                            metadata: meta,
                        },
                    );
                    Ok(OpenRef {
                        fs: self.id.clone(),
                        id,
                        node: handle.node,
                        access,
                    })
                }
                KernfsNode::File {
                    mode,
                    writable,
                    bytes,
                } => {
                    if access == Access::Exec {
                        return Err(Errno::EACCES);
                    }
                    if (access.writes() || options.is_truncate())
                        && (!writable || cred.identity.id != 0)
                    {
                        return Err(Errno::EACCES);
                    }
                    let meta = Metadata {
                        file_type: FileType::File,
                        mode: mode & 0o7777,
                        nlink: 1,
                        uid: 0,
                        gid: 0,
                        size: bytes.len() as u64,
                        atime: self.mounted_at,
                        mtime: self.mounted_at,
                        ctime: self.mounted_at,
                        rdev: None,
                        acl: false,
                    };
                    let id = self.next_open.get();
                    self.next_open.set(id + 1);
                    self.opens.borrow_mut().insert(
                        id,
                        OpenKernfsFile {
                            path,
                            cred: cred.clone(),
                            writable,
                            bytes,
                            metadata: meta,
                        },
                    );
                    Ok(OpenRef {
                        fs: self.id.clone(),
                        id,
                        node: handle.node,
                        access,
                    })
                }
                KernfsNode::Symlink { .. } => {
                    if access != Access::Path {
                        return Err(Errno::ELOOP);
                    }
                    let meta = self.metadata_of(&node);
                    let id = self.next_open.get();
                    self.next_open.set(id + 1);
                    self.opens.borrow_mut().insert(
                        id,
                        OpenKernfsFile {
                            path,
                            cred: cred.clone(),
                            writable: false,
                            bytes: Vec::new(),
                            metadata: meta,
                        },
                    );
                    Ok(OpenRef {
                        fs: self.id.clone(),
                        id,
                        node: handle.node,
                        access,
                    })
                }
            }
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            self.opens
                .borrow()
                .get(&open.id)
                .map(|o| o.metadata.clone())
                .ok_or(Errno::EBADF)
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            if !open.access.reads() {
                return Err(Errno::EBADF);
            }
            if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            let mut opens = self.opens.borrow_mut();
            let entry = opens.get_mut(&open.id).ok_or(Errno::EBADF)?;
            if entry.metadata.is_dir() {
                return Err(Errno::EISDIR);
            }
            if offset == 0 {
                // Re-sample dynamic kernfs attributes on rewind to offset 0 (Linux `kernfs_fop_read_iter`).
                if let Some(KernfsNode::File { bytes, .. }) = self.ops.resolve(&entry.path) {
                    entry.metadata.size = bytes.len() as u64;
                    entry.bytes = bytes;
                }
            }
            if offset >= entry.bytes.len() as u64 {
                return Ok(0);
            }
            let start = offset as usize;
            let n = (entry.bytes.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&entry.bytes[start..start + n]);
            Ok(n)
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            if !open.access.writes() {
                return Err(Errno::EBADF);
            }
            let (path, cred, writable) = {
                let opens = self.opens.borrow();
                let entry = opens.get(&open.id).ok_or(Errno::EBADF)?;
                (entry.path.clone(), entry.cred.clone(), entry.writable)
            };
            if !writable {
                return Err(Errno::EACCES);
            }
            let offset = match at {
                WriteAt::Offset(o) => o,
                WriteAt::End => 0,
            };
            self.ops.write_attr(&cred, &path, buf)?;
            Ok(Written {
                offset,
                len: buf.len(),
            })
        })
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            let writable = self
                .opens
                .borrow()
                .get(&open.id)
                .map(|o| o.writable)
                .ok_or(Errno::EBADF)?;
            if writable && size == 0 && open.access.writes() {
                return Ok(());
            }
            Err(Errno::EINVAL)
        })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs != self.id || !self.opens.borrow().contains_key(&open.id) {
                return Err(Errno::EBADF);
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
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn try_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn unlock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn test_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs == self.id {
                self.opens.borrow_mut().remove(&open.id);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct DynamicAttrOps(Rc<RefCell<String>>);

    impl KernfsOps for DynamicAttrOps {
        fn capabilities(&self) -> FsCapabilities {
            crate::profiles::SYSFS
        }

        fn resolve(&self, path: &str) -> Option<KernfsNode> {
            match path {
                "" => Some(KernfsNode::Dir {
                    mode: 0o555,
                    children: vec![("counter".into(), FileType::File)],
                }),
                "counter" => Some(KernfsNode::File {
                    mode: 0o644,
                    writable: true,
                    bytes: self.0.borrow().as_bytes().to_vec(),
                }),
                _ => None,
            }
        }

        fn write_attr(&self, _cred: &Cred, path: &str, data: &[u8]) -> Result<()> {
            if path == "counter" {
                *self.0.borrow_mut() =
                    std::str::from_utf8(data).map_err(|_| Errno::EINVAL)?.to_string();
                Ok(())
            } else {
                Err(Errno::ENOENT)
            }
        }
    }

    #[test]
    fn kernfs_rewind_to_zero_refreshes_dynamic_attribute() {
        let state = Rc::new(RefCell::new("1\n".to_string()));
        let fs = Kernfs::new(
            FsId("sysfs".into()),
            Timespec::default(),
            DynamicAttrOps(Rc::clone(&state)),
        );
        let cred = Cred::root();
        let entry = now_or_never(fs.lookup(&cred, &fs.root(), "counter"))
            .unwrap()
            .unwrap();
        let mut ro = OpenOptions::new();
        ro.read(true);
        let open = now_or_never(fs.open(&cred, &entry.handle, &ro))
            .unwrap()
            .unwrap();

        let mut buf = [0u8; 16];
        let n1 = now_or_never(fs.read_at(&open, &mut buf, 0))
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n1], b"1\n");

        // Mutate underlying attribute while descriptor stays open; rewind (offset 0) refreshes!
        *state.borrow_mut() = "42\n".to_string();
        let n2 = now_or_never(fs.read_at(&open, &mut buf, 0))
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n2], b"42\n");
    }
}
