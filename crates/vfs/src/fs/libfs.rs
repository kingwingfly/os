//! Shared kernel filesystem library helpers (mirroring Linux `fs/libfs.c`).
//!
//! Provides:
//! - [`PseudoFs`]: the shared superblock engine for kernel-internal (`kern_mount`) anonymous-inode
//!   pseudo-filesystems (`pipefs`, `sockfs`, `nsfs`, `anon_inodefs`), mirroring Linux's
//!   `init_pseudo` / `pseudo_fs_context`.
//! - [`PathInoTable`]: stable 53-bit JS-safe (`<= abi::fs::JS_SAFE`) path-to-inode intern table
//!   shared by virtual filesystems (`kernfs`, `sysfs`, `mqueue`, `securityfs`, `debugfs`).

use crate::mount::FsType;
use crate::{
    Access, BoxFuture, Conflict, Cred, DirEntry, Entry, FileType, Filesystem, FsId, Handle,
    LockFamily, LockKind, LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags, SetAttr,
    StatFs, Stop, Timespec, Walked, WriteAt, Written, XattrFlags, profiles,
};
use abi::Errno;
use abi::contract::FsCapabilities;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

pub const PSEUDO_GENERATION: u64 = 1;
pub const PSEUDO_ROOT_INO: u64 = 1;

/// Stable 53-bit JS-safe path -> inode table shared by virtual filesystems.
pub struct PathInoTable {
    path_to_ino: HashMap<String, u64>,
    ino_to_path: HashMap<u64, String>,
    next_ino: u64,
}

impl Default for PathInoTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PathInoTable {
    pub fn new() -> Self {
        let mut path_to_ino = HashMap::new();
        let mut ino_to_path = HashMap::new();
        path_to_ino.insert(String::new(), PSEUDO_ROOT_INO);
        ino_to_path.insert(PSEUDO_ROOT_INO, String::new());
        Self {
            path_to_ino,
            ino_to_path,
            next_ino: PSEUDO_ROOT_INO + 1,
        }
    }

    pub fn intern(&mut self, path: &str) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(path) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino = if ino >= abi::fs::JS_SAFE {
            PSEUDO_ROOT_INO + 1
        } else {
            ino + 1
        };
        self.path_to_ino.insert(path.to_string(), ino);
        self.ino_to_path.insert(ino, path.to_string());
        ino
    }

    pub fn path(&self, ino: u64) -> Option<String> {
        self.ino_to_path.get(&ino).cloned()
    }
}

struct PseudoInode {
    metadata: Metadata,
    refs: usize,
    label: String,
}

/// One kernel-internal (`kern_mount`) pseudo-filesystem superblock (`pipefs`, `sockfs`, `nsfs`,
/// or `anon_inodefs`), implementing [`Filesystem`] with real JS-safe 53-bit `(st_dev, st_ino)`.
pub struct PseudoFs {
    id: FsId,
    fstype: FsType,
    clock: Rc<dyn Fn() -> (u64, u32)>,
    next_ino: Cell<u64>,
    next_open: Cell<u64>,
    inodes: RefCell<HashMap<u64, PseudoInode>>,
}

impl PseudoFs {
    pub fn new(fstype: FsType, clock: Rc<dyn Fn() -> (u64, u32)>) -> Self {
        debug_assert!(
            fstype.is_internal(),
            "PseudoFs is only for kernel-internal fstypes"
        );
        Self {
            id: FsId(fstype.as_str().to_string()),
            fstype,
            clock,
            next_ino: Cell::new(PSEUDO_ROOT_INO + 1),
            next_open: Cell::new(1),
            inodes: RefCell::new(HashMap::new()),
        }
    }

    pub fn fstype(&self) -> FsType {
        self.fstype
    }

    fn now(&self) -> Timespec {
        let (sec, nsec) = (self.clock)();
        Timespec { sec, nsec }
    }

    fn alloc_next_ino(&self) -> u64 {
        let mut ino = self.next_ino.get();
        let map = self.inodes.borrow();
        while ino <= PSEUDO_ROOT_INO || map.contains_key(&ino) {
            ino = ino.wrapping_add(1);
            if ino > abi::fs::JS_SAFE || ino <= PSEUDO_ROOT_INO {
                ino = PSEUDO_ROOT_INO + 1;
            }
        }
        self.next_ino.set(if ino >= abi::fs::JS_SAFE {
            PSEUDO_ROOT_INO + 1
        } else {
            ino + 1
        });
        ino
    }

    fn next_open_id(&self) -> u64 {
        let id = self.next_open.get();
        self.next_open.set(id.saturating_add(1));
        id
    }

    /// Allocate a fresh inode on this pseudo-filesystem (or pin `fixed_ino` if provided, as `nsfs`
    /// uses namespace IDs as inode numbers).
    pub fn alloc_inode(
        &self,
        file_type: FileType,
        mode: u16,
        uid: u32,
        gid: u32,
        fixed_ino: Option<u64>,
        label_for_ino: impl FnOnce(u64) -> String,
    ) -> (Handle, Metadata, String) {
        let ino = fixed_ino.unwrap_or_else(|| self.alloc_next_ino());
        let now = self.now();
        let meta = Metadata {
            file_type,
            mode: mode & 0o7777,
            nlink: 1,
            uid,
            gid,
            size: 0,
            atime: now,
            mtime: now,
            ctime: now,
            rdev: None,
            acl: false,
        };
        let mut map = self.inodes.borrow_mut();
        let label = if let Some(existing) = map.get_mut(&ino) {
            existing.refs += 1;
            existing.label.clone()
        } else {
            let label = label_for_ino(ino);
            map.insert(
                ino,
                PseudoInode {
                    metadata: meta.clone(),
                    refs: 1,
                    label: label.clone(),
                },
            );
            label
        };
        let handle = Handle {
            fs: self.id.clone(),
            node: NodeId {
                ino,
                generation: PSEUDO_GENERATION,
            },
            proof: String::new(),
        };
        (handle, meta, label)
    }

    /// Open a reference to an already-allocated pseudo-inode (e.g. the second end of a pipe).
    pub fn open_existing(&self, node: NodeId, access: Access, bump_ref: bool) -> OpenRef {
        if bump_ref
            && let Some(inode) = self.inodes.borrow_mut().get_mut(&node.ino)
        {
            inode.refs += 1;
        }
        OpenRef {
            fs: self.id.clone(),
            id: self.next_open_id(),
            node,
            access,
        }
    }

    /// Look up the `/proc/<pid>/fd/<n>` symlink text for an active pseudo-inode.
    pub fn link_label(&self, ino: u64) -> Option<String> {
        self.inodes.borrow().get(&ino).map(|i| i.label.clone())
    }

    /// Synchronously release one reference to `ino` (called from `FileRef::close` and `Drop`).
    pub fn release_inode(&self, ino: u64) {
        let mut map = self.inodes.borrow_mut();
        if let Some(inode) = map.get_mut(&ino) {
            inode.refs = inode.refs.saturating_sub(1);
            if inode.refs == 0 {
                map.remove(&ino);
            }
        }
    }

    /// Number of currently live pseudo-inodes on this superblock.
    pub fn live_inodes(&self) -> usize {
        self.inodes.borrow().len()
    }
}

impl Filesystem for PseudoFs {
    fn id(&self) -> &FsId {
        &self.id
    }

    fn capabilities(&self) -> FsCapabilities {
        profiles::KERNEL_PSEUDO
    }

    fn root(&self) -> Handle {
        Handle {
            fs: self.id.clone(),
            node: NodeId {
                ino: PSEUDO_ROOT_INO,
                generation: PSEUDO_GENERATION,
            },
            proof: String::new(),
        }
    }

    fn lookup<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle, _name: &'a str) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::ENOENT) })
    }

    fn walk<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async {
            Ok(Walked {
                entries: Vec::new(),
                stop: Some(Stop::Missing(0)),
            })
        })
    }

    fn parent<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async { Ok(None) })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if handle.fs != self.id {
                return Err(Errno::EACCES);
            }
            if handle.node.ino == PSEUDO_ROOT_INO {
                let now = self.now();
                return Ok(Metadata {
                    file_type: FileType::Dir,
                    mode: 0o500,
                    nlink: 2,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    atime: now,
                    mtime: now,
                    ctime: now,
                    rdev: None,
                    acl: false,
                });
            }
            self.inodes
                .borrow()
                .get(&handle.node.ino)
                .map(|i| i.metadata.clone())
                .ok_or(Errno::ESTALE)
        })
    }

    fn setattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn read_dir<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async { Err(Errno::ENOTDIR) })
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
        Box::pin(async { Err(Errno::EPERM) })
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
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn listxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            Ok(StatFs {
                block_size: 4096,
                blocks: 0,
                blocks_free: 0,
                files: self.inodes.borrow().len() as u64,
                files_free: 0,
                name_max: abi::NAME_MAX as u64,
            })
        })
    }

    fn open<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async { Err(Errno::ENXIO) })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            self.inodes
                .borrow()
                .get(&open.node.ino)
                .map(|i| i.metadata.clone())
                .ok_or(Errno::ESTALE)
        })
    }

    fn is_nonseekable_open(&self, _open: &OpenRef) -> bool {
        true
    }

    fn read_at<'a>(
        &'a self,
        _open: &'a OpenRef,
        _buf: &'a mut [u8],
        _offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async { Err(Errno::ESPIPE) })
    }

    fn write_at<'a>(
        &'a self,
        _open: &'a OpenRef,
        _buf: &'a [u8],
        _at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async { Err(Errno::ESPIPE) })
    }

    fn set_len<'a>(&'a self, _open: &'a OpenRef, _size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn sync_all<'a>(&'a self, _open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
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
                self.release_inode(open.node.ino);
            }
            Ok(())
        })
    }
}
