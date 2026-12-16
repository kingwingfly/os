//! Adversarial, boundary, and stateful differential test suites for `OverlayFs`:
//! 1. `overlayfs_stateful_differential_model_multi_lower`
//! 2. `overlayfs_whiteout_name_max_boundary_252_to_255`
//! 3. `overlayfs_special_file_copy_up_and_stage_over_whiteouts`
//! 4. `overlayfs_xattr_flags_and_opaque_value_edge_cases`
//! 5. `overlayfs_rename_and_unlink_if_edge_cases`
//! 6. `overlayfs_ro_enforcement_volatile_and_mount_option_fuzz`
//! 7. `overlayfs_locks_deadlock_walk_and_setattr_open`

use abi::contract::{FsCapabilities, WriterModel};
use abi::{Errno, NAME_MAX, O_CREAT, O_PATH, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PATH_MAX};
use os_core::permissions::Identity;
use os_vfs::locks::with_posix_lock_owner;
use os_vfs::memfs::MemFs;
use os_vfs::overlayfs::{
    MAX_OVERLAY_LOWERS, OVERLAY_OPAQUE_XATTR, OVERLAY_WH_OPAQUE, OVERLAY_WH_PREFIX,
    OVERLAY_XATTR_PREFIX, OverlayConfig, OverlayFs, OverlayLayer, OverlayUpper,
    default_locked_base_paths_for_target, parse_overlay_mount_options,
};
use os_vfs::{
    BoxFuture, Conflict, Cred, DefaultFilesystemFactory, DirEntry, DirPage, Entry, FILE_MAX,
    FileType, Filesystem, FsId, FsType, Handle, LockFamily, LockKind, LockRange, Metadata,
    MountBacking, NodeId, OpenOptions, OpenRef, RenameFlags, Result, SetAttr, StartAnchor, StatFs,
    Stop, Time, Vfs, Walked, WriteAt, Written, XattrFlags, now_or_never,
};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

#[derive(Clone, Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() % upper as u64) as usize
        }
    }

    fn next_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
}

fn run<F: Future>(fut: F) -> F::Output {
    now_or_never(fut).expect("in-memory vfs future must resolve synchronously")
}

fn poll_once<F: Future>(fut: Pin<&mut F>) -> Poll<F::Output> {
    let w = Waker::noop();
    let mut cx = Context::from_waker(w);
    fut.poll(&mut cx)
}

fn root_cred() -> Cred {
    let mut c = Cred::root();
    c.umask = 0;
    c
}

fn user_cred(uid: u32, gid: u32) -> Cred {
    Cred {
        identity: Identity {
            id: uid,
            group: gid,
            groups: BTreeSet::from([gid]),
        },
        umask: 0,
        token: None,
    }
}

fn memfs(name: &str) -> Rc<MemFs> {
    Rc::new(MemFs::new(
        FsId(format!("memfs:{name}")),
        1,
        0,
        0,
        0o755,
        Box::new(|| (1_700_000_200, 0)),
    ))
}

fn make_layer(fs: &Rc<MemFs>, root: Handle, label: &str) -> OverlayLayer {
    OverlayLayer {
        fs: Rc::clone(fs) as Rc<dyn Filesystem>,
        root,
        label: label.to_string(),
    }
}

fn make_upper(name: &str) -> (Rc<MemFs>, OverlayUpper) {
    let fs = memfs(name);
    let root = fs.root();
    let rc = root_cred();
    let upper_root = run(fs.mkdir(&rc, &root, "upper", 0o755)).unwrap().handle;
    let work_root = run(fs.mkdir(&rc, &root, "work", 0o755)).unwrap().handle;
    let upper = OverlayUpper {
        fs: Rc::clone(&fs) as Rc<dyn Filesystem>,
        upper_root,
        work_root,
    };
    (fs, upper)
}

fn write_file_raw(fs: &dyn Filesystem, dir: &Handle, name: &str, mode: u16, data: &[u8]) -> Handle {
    let rc = root_cred();
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let (entry, open) = run(fs.create(&rc, dir, name, mode, &opts)).unwrap();
    if !data.is_empty() {
        run(fs.write_at(&open, data, WriteAt::Offset(0))).unwrap();
    }
    run(fs.release(&open)).unwrap();
    entry.handle
}

fn read_all_handle(fs: &dyn Filesystem, handle: &Handle) -> Vec<u8> {
    let rc = root_cred();
    let mut opts = OpenOptions::new();
    opts.read(true);
    let open = run(fs.open(&rc, handle, &opts)).unwrap();
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    let mut off = 0u64;
    loop {
        let n = run(fs.read_at(&open, &mut buf, off)).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    run(fs.release(&open)).unwrap();
    out
}

fn lookup_rel(fs: &dyn Filesystem, rel: &[&str]) -> Result<Entry> {
    let rc = root_cred();
    let mut cur = fs.root();
    let mut last_meta = run(fs.metadata(&rc, &cur))?;
    for comp in rel {
        let e = run(fs.lookup(&rc, &cur, comp))?;
        cur = e.handle;
        last_meta = e.metadata;
    }
    Ok(Entry {
        handle: cur,
        metadata: last_meta,
    })
}

// Snapshot an entire MemFs tree so we can assert lower layers remain byte-for-byte unmodified.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LayerEntrySnap {
    file_type: FileType,
    mode: u16,
    uid: u32,
    gid: u32,
    rdev: Option<String>,
    data: Vec<u8>,
    symlink_target: Option<String>,
    xattrs: BTreeMap<String, Vec<u8>>,
}

fn snapshot_layer(fs: &dyn Filesystem) -> BTreeMap<String, LayerEntrySnap> {
    fn walk_rec(
        fs: &dyn Filesystem,
        dir: &Handle,
        prefix: &str,
        out: &mut BTreeMap<String, LayerEntrySnap>,
    ) {
        let rc = root_cred();
        let meta = run(fs.metadata(&rc, dir)).unwrap();
        let mut xattrs = BTreeMap::new();
        for xk in run(fs.listxattr(&rc, dir)).unwrap() {
            let xv = run(fs.getxattr(&rc, dir, &xk)).unwrap();
            xattrs.insert(xk, xv);
        }
        out.insert(
            prefix.to_string(),
            LayerEntrySnap {
                file_type: meta.file_type,
                mode: meta.mode,
                uid: meta.uid,
                gid: meta.gid,
                rdev: meta.rdev.clone(),
                data: Vec::new(),
                symlink_target: None,
                xattrs,
            },
        );
        let mut entries = run(fs.read_dir(&rc, dir)).unwrap();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for de in entries {
            let child_path = if prefix == "/" {
                format!("/{}", de.name)
            } else {
                format!("{prefix}/{}", de.name)
            };
            let entry = run(fs.lookup(&rc, dir, &de.name)).unwrap();
            let cm = entry.metadata;
            let mut cxattrs = BTreeMap::new();
            for xk in run(fs.listxattr(&rc, &entry.handle)).unwrap() {
                let xv = run(fs.getxattr(&rc, &entry.handle, &xk)).unwrap();
                cxattrs.insert(xk, xv);
            }
            match cm.file_type {
                FileType::Dir => {
                    walk_rec(fs, &entry.handle, &child_path, out);
                }
                FileType::File => {
                    let data = read_all_handle(fs, &entry.handle);
                    out.insert(
                        child_path,
                        LayerEntrySnap {
                            file_type: cm.file_type,
                            mode: cm.mode,
                            uid: cm.uid,
                            gid: cm.gid,
                            rdev: cm.rdev,
                            data,
                            symlink_target: None,
                            xattrs: cxattrs,
                        },
                    );
                }
                FileType::Symlink => {
                    let target = run(fs.read_link(&rc, &entry.handle)).unwrap();
                    out.insert(
                        child_path,
                        LayerEntrySnap {
                            file_type: cm.file_type,
                            mode: cm.mode,
                            uid: cm.uid,
                            gid: cm.gid,
                            rdev: cm.rdev,
                            data: Vec::new(),
                            symlink_target: Some(target),
                            xattrs: cxattrs,
                        },
                    );
                }
                _ => {
                    out.insert(
                        child_path,
                        LayerEntrySnap {
                            file_type: cm.file_type,
                            mode: cm.mode,
                            uid: cm.uid,
                            gid: cm.gid,
                            rdev: cm.rdev,
                            data: Vec::new(),
                            symlink_target: None,
                            xattrs: cxattrs,
                        },
                    );
                }
            }
        }
    }
    let mut map = BTreeMap::new();
    walk_rec(fs, &fs.root(), "/", &mut map);
    map
}

// ============================================================================
// Suite 1: 600-op stateful differential model vs pure-Rust oracle (3-layer stack)
// ============================================================================

/// Wrapper around `MemFs` that reports `FileType::Fifo` for entries whose names start with
/// `"fifo"` so tests directly exercise `OverlayFs`'s `FileType::Fifo` copy-up and permission paths
/// even though `MemFs::mknod(..., "")` stores empty-rdev nodes as `FileType::File`.
struct FifoLowerFs {
    inner: Rc<MemFs>,
    fifo_inos: std::cell::RefCell<BTreeSet<u64>>,
}

impl FifoLowerFs {
    fn new(inner: Rc<MemFs>) -> Self {
        Self {
            inner,
            fifo_inos: std::cell::RefCell::new(BTreeSet::new()),
        }
    }

    fn mark_fifo(&self, handle: &Handle) {
        self.fifo_inos.borrow_mut().insert(handle.node.ino);
    }

    fn patch_meta(&self, node: NodeId, mut meta: Metadata) -> Metadata {
        if self.fifo_inos.borrow().contains(&node.ino) {
            meta.file_type = FileType::Fifo;
        }
        meta
    }
}

impl Filesystem for FifoLowerFs {
    fn id(&self) -> &FsId { self.inner.id() }
    fn capabilities(&self) -> FsCapabilities { self.inner.capabilities() }
    fn root(&self) -> Handle { self.inner.root() }
    fn lookup<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let mut e = self.inner.lookup(cred, dir, name).await?;
            e.metadata = self.patch_meta(e.handle.node, e.metadata);
            Ok(e)
        })
    }
    fn walk<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, names: &'a [String]) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            let mut w = self.inner.walk(cred, dir, names).await?;
            for e in &mut w.entries {
                e.metadata = self.patch_meta(e.handle.node, e.metadata.clone());
            }
            Ok(w)
        })
    }
    fn parent<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
        self.inner.parent(cred, handle)
    }
    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let m = self.inner.metadata(cred, handle).await?;
            Ok(self.patch_meta(handle.node, m))
        })
    }
    fn setattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, attr: &'a SetAttr) -> BoxFuture<'a, Metadata> {
        self.inner.setattr(cred, handle, attr)
    }
    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let mut entries = self.inner.read_dir(cred, dir).await?;
            let fifos = self.fifo_inos.borrow();
            for de in &mut entries {
                if fifos.contains(&de.node.ino) {
                    de.file_type = FileType::Fifo;
                }
            }
            Ok(entries)
        })
    }
    fn read_dir_page<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, cookie: u64, max: usize) -> BoxFuture<'a, DirPage> {
        Box::pin(async move {
            let mut page = self.inner.read_dir_page(cred, dir, cookie, max).await?;
            let fifos = self.fifo_inos.borrow();
            for de in &mut page.entries {
                if fifos.contains(&de.node.ino) {
                    de.file_type = FileType::Fifo;
                }
            }
            Ok(page)
        })
    }
    fn read_link<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, String> {
        self.inner.read_link(cred, handle)
    }
    fn create<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16, opts: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> {
        self.inner.create(cred, dir, name, mode, opts)
    }
    fn mkdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16) -> BoxFuture<'a, Entry> {
        self.inner.mkdir(cred, dir, name, mode)
    }
    fn mknod<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16, rdev: &'a str) -> BoxFuture<'a, Entry> {
        self.inner.mknod(cred, dir, name, mode, rdev)
    }
    fn mksock<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16) -> BoxFuture<'a, Entry> {
        self.inner.mksock(cred, dir, name, mode)
    }
    fn symlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, target: &'a str) -> BoxFuture<'a, Entry> {
        self.inner.symlink(cred, dir, name, target)
    }
    fn link<'a>(&'a self, cred: &'a Cred, src: &'a Handle, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        self.inner.link(cred, src, dir, name)
    }
    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.inner.unlink(cred, dir, name)
    }
    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.inner.rmdir(cred, dir, name)
    }
    fn rename<'a>(&'a self, cred: &'a Cred, fd: &'a Handle, f: &'a str, td: &'a Handle, t: &'a str, fl: RenameFlags) -> BoxFuture<'a, ()> {
        self.inner.rename(cred, fd, f, td, t, fl)
    }
    fn getxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, name: &'a str) -> BoxFuture<'a, Vec<u8>> {
        self.inner.getxattr(cred, handle, name)
    }
    fn setxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, name: &'a str, val: &'a [u8], fl: XattrFlags) -> BoxFuture<'a, ()> {
        self.inner.setxattr(cred, handle, name, val, fl)
    }
    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        self.inner.listxattr(cred, handle)
    }
    fn removexattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.inner.removexattr(cred, handle, name)
    }
    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        self.inner.statfs(cred)
    }
    fn open<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, opts: &'a OpenOptions) -> BoxFuture<'a, OpenRef> {
        self.inner.open(cred, handle, opts)
    }
    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        self.inner.open_metadata(open)
    }
    fn read_at<'a>(&'a self, open: &'a OpenRef, buf: &'a mut [u8], offset: u64) -> BoxFuture<'a, usize> {
        self.inner.read_at(open, buf, offset)
    }
    fn write_at<'a>(&'a self, open: &'a OpenRef, buf: &'a [u8], at: WriteAt) -> BoxFuture<'a, Written> {
        self.inner.write_at(open, buf, at)
    }
    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        self.inner.set_len(open, size)
    }
    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.inner.sync_all(open)
    }
    fn sync_data<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.inner.sync_data(open)
    }
    fn lock<'a>(&'a self, open: &'a OpenRef, fam: LockFamily, kind: LockKind, range: LockRange) -> BoxFuture<'a, ()> {
        self.inner.lock(open, fam, kind, range)
    }
    fn try_lock<'a>(&'a self, open: &'a OpenRef, fam: LockFamily, kind: LockKind, range: LockRange) -> BoxFuture<'a, ()> {
        self.inner.try_lock(open, fam, kind, range)
    }
    fn unlock<'a>(&'a self, open: &'a OpenRef, fam: LockFamily, range: LockRange) -> BoxFuture<'a, ()> {
        self.inner.unlock(open, fam, range)
    }
    fn test_lock<'a>(&'a self, open: &'a OpenRef, kind: LockKind, range: LockRange) -> BoxFuture<'a, Option<Conflict>> {
        self.inner.test_lock(open, kind, range)
    }
    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.inner.release(open)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RefPayload {
    Dir,
    File(Vec<u8>),
    Symlink(String),
    Socket,
    CharDevice(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefInode {
    payload: RefPayload,
    mode: u16,
    xattrs: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug)]
struct RefOracle {
    next_ino: u64,
    /// Map of canonical absolute path (`"/"`, `"/a"`, `"/sub/x"`) -> oracle inode id.
    paths: BTreeMap<String, u64>,
    inodes: BTreeMap<u64, RefInode>,
    locked_prefixes: Vec<String>,
}

impl RefOracle {
    fn new(locked_prefixes: Vec<String>) -> Self {
        let mut oracle = Self {
            next_ino: 2,
            paths: BTreeMap::new(),
            inodes: BTreeMap::new(),
            locked_prefixes,
        };
        oracle.paths.insert("/".into(), 1);
        oracle.inodes.insert(
            1,
            RefInode {
                payload: RefPayload::Dir,
                mode: 0o755,
                xattrs: BTreeMap::new(),
            },
        );
        oracle
    }

    fn alloc_inode(&mut self, payload: RefPayload, mode: u16) -> u64 {
        let id = self.next_ino;
        self.next_ino += 1;
        self.inodes.insert(
            id,
            RefInode {
                payload,
                mode,
                xattrs: BTreeMap::new(),
            },
        );
        id
    }

    fn insert_new(&mut self, path: &str, payload: RefPayload, mode: u16) -> u64 {
        let id = self.alloc_inode(payload, mode);
        self.paths.insert(path.to_string(), id);
        id
    }

    fn is_locked(&self, path: &str) -> bool {
        self.locked_prefixes.iter().any(|lp| {
            path == lp
                || path
                    .strip_prefix(lp)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    fn is_locked_ancestor(&self, path: &str) -> bool {
        self.locked_prefixes.iter().any(|lp| {
            lp.strip_prefix(path)
                .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    fn nlink(&self, ino: u64) -> u64 {
        self.paths.values().filter(|&&v| v == ino).count() as u64
    }

    fn children(&self, dir: &str) -> Vec<String> {
        let prefix = if dir == "/" {
            "/".to_string()
        } else {
            format!("{dir}/")
        };
        let mut out = Vec::new();
        for p in self.paths.keys() {
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(rest.to_string());
            }
        }
        out
    }

    fn remove_path(&mut self, path: &str) {
        if let Some(ino) = self.paths.remove(path)
            && self.nlink(ino) == 0
        {
            self.inodes.remove(&ino);
        }
    }

    fn rename_subtree(&mut self, src: &str, dst: &str) {
        if src == dst {
            return;
        }
        let src_ino = *self.paths.get(src).unwrap();
        let is_dir = matches!(self.inodes[&src_ino].payload, RefPayload::Dir);
        // Remove destination if it exists.
        if self.paths.contains_key(dst) {
            self.remove_path(dst);
        }
        if !is_dir {
            self.paths.remove(src);
            self.paths.insert(dst.to_string(), src_ino);
            return;
        }
        let src_prefix = format!("{src}/");
        let moved: Vec<(String, u64)> = self
            .paths
            .iter()
            .filter(|(p, _)| p.as_str() == src || p.starts_with(&src_prefix))
            .map(|(p, &ino)| (p.clone(), ino))
            .collect();
        for (old_p, _) in &moved {
            self.paths.remove(old_p);
        }
        for (old_p, ino) in moved {
            let new_p = if old_p == src {
                dst.to_string()
            } else {
                format!("{dst}{}", &old_p[src.len()..])
            };
            self.paths.insert(new_p, ino);
        }
    }
}

fn split_parent_name(path: &str) -> (String, String) {
    let trimmed = path.trim_start_matches('/');
    match trimmed.rsplit_once('/') {
        Some((dir, name)) => (format!("/{dir}"), name.to_string()),
        None => ("/".to_string(), trimmed.to_string()),
    }
}

fn path_comps(path: &str) -> Vec<&str> {
    if path == "/" {
        Vec::new()
    } else {
        path.trim_start_matches('/').split('/').collect()
    }
}

fn read_dir_paged_all(fs: &dyn Filesystem, dir: &Handle, page_size: usize) -> Vec<DirEntry> {
    let rc = root_cred();
    let mut cookie = 0u64;
    let mut out = Vec::new();
    loop {
        let page = run(fs.read_dir_page(&rc, dir, cookie, page_size)).unwrap();
        out.extend(page.entries);
        match page.next_cookie {
            Some(next) => cookie = next,
            None => break,
        }
    }
    out
}

fn verify_overlay_against_oracle(ovl: &OverlayFs, oracle: &RefOracle, seed: u64, step: usize) {
    let rc = root_cred();

    // Recursively walk every directory present in the oracle and compare against OverlayFs.
    let dirs: Vec<String> = oracle
        .paths
        .iter()
        .filter(|(_, ino)| matches!(oracle.inodes[ino].payload, RefPayload::Dir))
        .map(|(p, _)| p.clone())
        .collect();

    for dir_path in &dirs {
        let comps = path_comps(dir_path);
        let dir_entry = lookup_rel(ovl, &comps).unwrap_or_else(|e| {
            panic!("seed={seed:#x} step={step}: oracle dir {dir_path} missing in ovl: {e:?}")
        });
        assert_eq!(dir_entry.metadata.file_type, FileType::Dir);

        let expected_children = oracle.children(dir_path);
        let mut actual_entries = run(ovl.read_dir(&rc, &dir_entry.handle)).unwrap();
        actual_entries.sort_by(|a, b| a.name.cmp(&b.name));
        let actual_names: Vec<String> = actual_entries.iter().map(|e| e.name.clone()).collect();
        assert_eq!(
            actual_names, expected_children,
            "seed={seed:#x} step={step}: read_dir mismatch at {dir_path}"
        );

        // Zero whiteout leaks in read_dir and lookup.
        for e in &actual_entries {
            assert!(
                !e.name.starts_with(OVERLAY_WH_PREFIX),
                "seed={seed:#x} step={step}: whiteout filename leaked: {}",
                e.name
            );
        }
        assert_eq!(
            run(ovl.lookup(&rc, &dir_entry.handle, OVERLAY_WH_OPAQUE)),
            Err(Errno::ENOENT)
        );

        // Verify `read_dir_page` matches identically for page sizes 1, 2, 7.
        for page_size in [1usize, 2, 7] {
            let mut paged = read_dir_paged_all(ovl, &dir_entry.handle, page_size);
            paged.sort_by(|a, b| a.name.cmp(&b.name));
            let paged_names: Vec<String> = paged.iter().map(|e| e.name.clone()).collect();
            assert_eq!(
                paged_names, expected_children,
                "seed={seed:#x} step={step}: read_dir_page(size={page_size}) mismatch at {dir_path}"
            );
        }

        // Verify `parent()` on non-root dirs.
        if dir_path != "/" {
            let (exp_parent, exp_name) = split_parent_name(dir_path);
            let parent_res = run(ovl.parent(&rc, &dir_entry.handle)).unwrap();
            let (p_entry, got_name) = parent_res.unwrap_or_else(|| {
                panic!("seed={seed:#x} step={step}: parent() returned None for {dir_path}")
            });
            assert_eq!(got_name, exp_name);
            let want_p = lookup_rel(ovl, &path_comps(&exp_parent)).unwrap();
            assert_eq!(p_entry.handle.node, want_p.handle.node);
        }
    }

    // Verify every single oracle path's metadata, content/readlink, and xattrs.
    for (path, &ino) in &oracle.paths {
        let ref_node = &oracle.inodes[&ino];
        let entry = lookup_rel(ovl, &path_comps(path)).unwrap_or_else(|e| {
            panic!("seed={seed:#x} step={step}: lookup {path} failed: {e:?}")
        });
        let meta = run(ovl.metadata(&rc, &entry.handle)).unwrap();

        // No 0:0 whiteout char device ever visible!
        assert!(
            !(meta.file_type == FileType::CharDevice && meta.rdev.as_deref() == Some("0:0")),
            "seed={seed:#x} step={step}: 0:0 whiteout leaked at {path}"
        );

        match &ref_node.payload {
            RefPayload::Dir => {
                assert_eq!(meta.file_type, FileType::Dir, "seed={seed:#x} step={step} {path}");
                assert_eq!(meta.mode & 0o7777, ref_node.mode & 0o7777, "seed={seed:#x} step={step} {path}");
            }
            RefPayload::File(bytes) => {
                assert_eq!(meta.file_type, FileType::File, "seed={seed:#x} step={step} {path}");
                assert_eq!(meta.size, bytes.len() as u64, "seed={seed:#x} step={step} {path}");
                assert_eq!(meta.mode & 0o7777, ref_node.mode & 0o7777, "seed={seed:#x} step={step} {path}");
                assert_eq!(meta.nlink, oracle.nlink(ino) as u32, "seed={seed:#x} step={step} nlink {path}");
                assert_eq!(
                    read_all_handle(ovl, &entry.handle),
                    *bytes,
                    "seed={seed:#x} step={step}: content mismatch at {path}"
                );
            }
            RefPayload::Symlink(target) => {
                assert_eq!(meta.file_type, FileType::Symlink, "seed={seed:#x} step={step} {path}");
                assert_eq!(
                    run(ovl.read_link(&rc, &entry.handle)).unwrap(),
                    *target,
                    "seed={seed:#x} step={step}: readlink mismatch at {path}"
                );
            }
            RefPayload::Socket => {
                assert_eq!(meta.file_type, FileType::Socket, "seed={seed:#x} step={step} {path}");
                assert_eq!(meta.mode & 0o7777, ref_node.mode & 0o7777, "seed={seed:#x} step={step} {path}");
            }
            RefPayload::CharDevice(rdev) => {
                assert_eq!(meta.file_type, FileType::CharDevice, "seed={seed:#x} step={step} {path}");
                assert_eq!(meta.rdev.as_deref(), Some(rdev.as_str()));
                assert_eq!(meta.mode & 0o7777, ref_node.mode & 0o7777, "seed={seed:#x} step={step} {path}");
            }
        }

        // Verify xattrs match and ZERO `trusted.overlay.*` xattrs leak!
        let mut xnames = run(ovl.listxattr(&rc, &entry.handle)).unwrap();
        xnames.sort();
        for xn in &xnames {
            assert!(
                !xn.starts_with(OVERLAY_XATTR_PREFIX),
                "seed={seed:#x} step={step}: overlay xattr {xn} leaked on {path}"
            );
        }
        assert_eq!(
            run(ovl.getxattr(&rc, &entry.handle, OVERLAY_OPAQUE_XATTR)),
            Err(Errno::ENODATA)
        );
        let expected_xnames: Vec<String> = ref_node.xattrs.keys().cloned().collect();
        assert_eq!(
            xnames, expected_xnames,
            "seed={seed:#x} step={step}: listxattr mismatch at {path}"
        );
        for (xk, xv) in &ref_node.xattrs {
            assert_eq!(
                run(ovl.getxattr(&rc, &entry.handle, xk)).unwrap(),
                *xv,
                "seed={seed:#x} step={step}: getxattr({xk}) mismatch at {path}"
            );
        }
    }
}

#[test]
fn overlayfs_stateful_differential_model_multi_lower() {
    let rc = root_cred();

    for seed in [0x0F1A_0001u64, 0x0F1A_0002, 0x0F1A_0003] {
        // Build 3-layer stack: lower_2 (base) + lower_1 (mid) + writable MemFs upper.
        let lower_2 = memfs("diff-l2");
        let lower_1 = memfs("diff-l1");
        let (_ufs, upper) = make_upper("diff-u");

        // --- Seed lower_2 (base) ---
        write_file_raw(&*lower_2, &lower_2.root(), "a", 0o644, b"base-a");
        write_file_raw(&*lower_2, &lower_2.root(), "b", 0o644, b"base-b-hidden-chr");
        write_file_raw(&*lower_2, &lower_2.root(), "c", 0o644, b"base-c-hidden-wh");
        run(lower_2.symlink(&rc, &lower_2.root(), "d", "/target-base")).unwrap();

        let l2_sub = run(lower_2.mkdir(&rc, &lower_2.root(), "sub", 0o755)).unwrap().handle;
        write_file_raw(&*lower_2, &l2_sub, "x", 0o644, b"base-sub-x");
        write_file_raw(&*lower_2, &l2_sub, "y", 0o644, b"base-sub-y-hidden-opq");

        let l2_deep = run(lower_2.mkdir(&rc, &lower_2.root(), "deep", 0o755)).unwrap().handle;
        let l2_m = run(lower_2.mkdir(&rc, &l2_deep, "m", 0o755)).unwrap().handle;
        write_file_raw(&*lower_2, &l2_m, "n", 0o644, b"base-deep-m-n-hidden-xattr-opq");

        // Special files in base layer (char device + socket).
        run(lower_2.mknod(&rc, &lower_2.root(), "chr0", 0o640, "1:3")).unwrap();
        run(lower_2.mksock(&rc, &lower_2.root(), "sock0", 0o660)).unwrap();

        // Locked base paths `/etc/os-release` and `/etc/os-trust/ca.pem`.
        let l2_etc = run(lower_2.mkdir(&rc, &lower_2.root(), "etc", 0o755)).unwrap().handle;
        write_file_raw(&*lower_2, &l2_etc, "os-release", 0o644, b"REAL-BASE-OS\n");
        let l2_trust = run(lower_2.mkdir(&rc, &l2_etc, "os-trust", 0o755)).unwrap().handle;
        write_file_raw(&*lower_2, &l2_trust, "ca.pem", 0o644, b"TRUSTED-CA\n");

        // --- Seed lower_1 (mid) with BOTH native 0:0 + `.wh.<name>` whiteouts,
        //     BOTH `.wh..wh..opq` + `trusted.overlay.opaque=y`, AND spoofed locked paths! ---
        run(lower_1.mknod(&rc, &lower_1.root(), "b", 0, "0:0")).unwrap();
        write_file_raw(&*lower_1, &lower_1.root(), ".wh.c", 0o644, b"");

        let l1_sub = run(lower_1.mkdir(&rc, &lower_1.root(), "sub", 0o755)).unwrap().handle;
        write_file_raw(&*lower_1, &l1_sub, OVERLAY_WH_OPAQUE, 0o644, b"");
        write_file_raw(&*lower_1, &l1_sub, "x", 0o644, b"mid-sub-x");

        let l1_deep = run(lower_1.mkdir(&rc, &lower_1.root(), "deep", 0o755)).unwrap().handle;
        let l1_m = run(lower_1.mkdir(&rc, &l1_deep, "m", 0o755)).unwrap().handle;
        run(lower_1.setxattr(&rc, &l1_m, OVERLAY_OPAQUE_XATTR, b"y", XattrFlags::empty())).unwrap();
        let l1_n = write_file_raw(&*lower_1, &l1_m, "n", 0o640, b"mid-deep-n");
        run(lower_1.setxattr(&rc, &l1_n, "user.origin", b"mid", XattrFlags::empty())).unwrap();

        // Spoofed locked paths in lower_1 MUST be completely ignored by OverlayFs!
        let l1_etc = run(lower_1.mkdir(&rc, &lower_1.root(), "etc", 0o755)).unwrap().handle;
        write_file_raw(&*lower_1, &l1_etc, "os-release", 0o644, b"SPOOFED");
        run(lower_1.mknod(&rc, &l1_etc, "os-trust", 0, "0:0")).unwrap();

        let snap_l2_before = snapshot_layer(&*lower_2);
        let snap_l1_before = snapshot_layer(&*lower_1);

        let ovl = OverlayFs::new_rw(
            vec![
                make_layer(&lower_1, lower_1.root(), "mid"),
                make_layer(&lower_2, lower_2.root(), "base"),
            ],
            upper,
            OverlayConfig {
                locked_base_paths: vec!["/etc/os-trust".into(), "/etc/os-release".into()],
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .unwrap();

        // Populate matching initial oracle state.
        let mut oracle = RefOracle::new(vec!["/etc/os-trust".into(), "/etc/os-release".into()]);
        oracle.insert_new("/a", RefPayload::File(b"base-a".to_vec()), 0o644);
        oracle.insert_new("/d", RefPayload::Symlink("/target-base".into()), 0o777);
        oracle.insert_new("/chr0", RefPayload::CharDevice("1:3".into()), 0o640);
        oracle.insert_new("/sock0", RefPayload::Socket, 0o660);
        oracle.insert_new("/sub", RefPayload::Dir, 0o755);
        oracle.insert_new("/sub/x", RefPayload::File(b"mid-sub-x".to_vec()), 0o644);
        oracle.insert_new("/deep", RefPayload::Dir, 0o755);
        oracle.insert_new("/deep/m", RefPayload::Dir, 0o755);
        let n_ino = oracle.insert_new("/deep/m/n", RefPayload::File(b"mid-deep-n".to_vec()), 0o640);
        oracle
            .inodes
            .get_mut(&n_ino)
            .unwrap()
            .xattrs
            .insert("user.origin".into(), b"mid".to_vec());
        oracle.insert_new("/etc", RefPayload::Dir, 0o755);
        oracle.insert_new("/etc/os-release", RefPayload::File(b"REAL-BASE-OS\n".to_vec()), 0o644);
        oracle.insert_new("/etc/os-trust", RefPayload::Dir, 0o755);
        oracle.insert_new("/etc/os-trust/ca.pem", RefPayload::File(b"TRUSTED-CA\n".to_vec()), 0o644);

        verify_overlay_against_oracle(&ovl, &oracle, seed, 0);

        let namespace = [
            "/a",
            "/b",
            "/c",
            "/d",
            "/sub",
            "/sub/x",
            "/sub/y",
            "/deep",
            "/deep/m",
            "/deep/m/n",
            "/etc/os-release",
            "/etc/os-trust",
            "/etc/os-trust/ca.pem",
        ];

        let mut rng = SplitMix64::new(seed);
        // 200 ops per seed × 3 seeds = 600 deterministic operations total.
        for step in 1..=200usize {
            let path = namespace[rng.next_usize(namespace.len())];
            let (parent_path, name) = split_parent_name(path);

            // Check if parent exists as a directory in oracle.
            let parent_is_dir = oracle
                .paths
                .get(&parent_path)
                .is_some_and(|ino| matches!(oracle.inodes[ino].payload, RefPayload::Dir));
            if !parent_is_dir {
                continue;
            }
            let parent_h = lookup_rel(&ovl, &path_comps(&parent_path)).unwrap().handle;
            let locked = oracle.is_locked(path) || oracle.is_locked_ancestor(path);

            match rng.next_usize(13) {
                // 0: create + write file
                0 => {
                    let data = format!("seed={seed:x}-step={step}").into_bytes();
                    let mode = [0o644, 0o600, 0o755][rng.next_usize(3)];
                    let mut opts = OpenOptions::new();
                    opts.write(true).create(true).create_new(true);
                    let res = run(ovl.create(&rc, &parent_h, &name, mode, &opts));
                    if locked {
                        assert_eq!(res.err(), Some(Errno::EROFS), "seed={seed:#x} step={step}");
                    } else if oracle.paths.contains_key(path) {
                        assert_eq!(res.err(), Some(Errno::EEXIST), "seed={seed:#x} step={step}");
                    } else {
                        let (_, open) = res.unwrap();
                        run(ovl.write_at(&open, &data, WriteAt::Offset(0))).unwrap();
                        run(ovl.release(&open)).unwrap();
                        oracle.insert_new(path, RefPayload::File(data), mode);
                    }
                }
                // 1: overwrite/append existing file via open + write_at
                1 => {
                    let Some(&ino) = oracle.paths.get(path) else {
                        continue;
                    };
                    if !matches!(oracle.inodes[&ino].payload, RefPayload::File(_)) {
                        continue;
                    }
                    let h = lookup_rel(&ovl, &path_comps(path)).unwrap().handle;
                    let mut opts = OpenOptions::new();
                    opts.read(true).write(true);
                    let open_res = run(ovl.open(&rc, &h, &opts));
                    if locked {
                        assert_eq!(open_res.err(), Some(Errno::EROFS));
                    } else {
                        let open = open_res.unwrap();
                        let chunk = format!("w{step}").into_bytes();
                        let off = rng.next_usize(16) as u64;
                        run(ovl.write_at(&open, &chunk, WriteAt::Offset(off))).unwrap();
                        run(ovl.release(&open)).unwrap();
                        if let RefPayload::File(ref mut buf) = oracle.inodes.get_mut(&ino).unwrap().payload {
                            let end = off as usize + chunk.len();
                            if buf.len() < end {
                                buf.resize(end, 0);
                            }
                            buf[off as usize..end].copy_from_slice(&chunk);
                        }
                    }
                }
                // 2: mkdir
                2 => {
                    let res = run(ovl.mkdir(&rc, &parent_h, &name, 0o755));
                    if locked {
                        assert_eq!(res.err(), Some(Errno::EROFS));
                    } else if oracle.paths.contains_key(path) {
                        assert_eq!(res.err(), Some(Errno::EEXIST));
                    } else {
                        res.unwrap();
                        oracle.insert_new(path, RefPayload::Dir, 0o755);
                    }
                }
                // 3: unlink
                3 => {
                    let res = run(ovl.unlink(&rc, &parent_h, &name));
                    if locked {
                        assert_eq!(res, Err(Errno::EROFS));
                    } else {
                        match oracle.paths.get(path) {
                            None => assert_eq!(res, Err(Errno::ENOENT)),
                            Some(&ino) if matches!(oracle.inodes[&ino].payload, RefPayload::Dir) => {
                                assert_eq!(res, Err(Errno::EISDIR));
                            }
                            Some(_) => {
                                res.unwrap();
                                oracle.remove_path(path);
                            }
                        }
                    }
                }
                // 4: unlink_if (matching and stale NodeId)
                4 => {
                    let Some(&ino) = oracle.paths.get(path) else {
                        continue;
                    };
                    let entry = lookup_rel(&ovl, &path_comps(path)).unwrap();
                    // First test stale NodeId -> ESTALE (unless locked -> EROFS).
                    let bogus = NodeId {
                        ino: entry.handle.node.ino + 999_999,
                        generation: 99,
                    };
                    let stale_res = run(ovl.unlink_if(&rc, &parent_h, &name, bogus));
                    if locked {
                        assert_eq!(stale_res, Err(Errno::EROFS));
                    } else {
                        assert_eq!(stale_res, Err(Errno::ESTALE));
                        if !matches!(oracle.inodes[&ino].payload, RefPayload::Dir) {
                            run(ovl.unlink_if(&rc, &parent_h, &name, entry.handle.node)).unwrap();
                            oracle.remove_path(path);
                        }
                    }
                }
                // 5: rmdir
                5 => {
                    let res = run(ovl.rmdir(&rc, &parent_h, &name));
                    if locked {
                        assert_eq!(res, Err(Errno::EROFS));
                    } else {
                        match oracle.paths.get(path) {
                            None => assert_eq!(res, Err(Errno::ENOENT)),
                            Some(&ino) if !matches!(oracle.inodes[&ino].payload, RefPayload::Dir) => {
                                assert_eq!(res, Err(Errno::ENOTDIR));
                            }
                            Some(_) if !oracle.children(path).is_empty() => {
                                assert_eq!(res, Err(Errno::ENOTEMPTY));
                            }
                            Some(_) => {
                                res.unwrap();
                                oracle.remove_path(path);
                            }
                        }
                    }
                }
                // 6: symlink
                6 => {
                    let target = format!("/sym-target-{step}");
                    let res = run(ovl.symlink(&rc, &parent_h, &name, &target));
                    if locked {
                        assert_eq!(res.err(), Some(Errno::EROFS));
                    } else if oracle.paths.contains_key(path) {
                        assert_eq!(res.err(), Some(Errno::EEXIST));
                    } else {
                        res.unwrap();
                        oracle.insert_new(path, RefPayload::Symlink(target), 0o777);
                    }
                }
                // 7: mknod CharDevice("1:3")
                7 => {
                    let res = run(ovl.mknod(&rc, &parent_h, &name, 0o640, "1:3"));
                    if locked {
                        assert_eq!(res.err(), Some(Errno::EROFS));
                    } else if oracle.paths.contains_key(path) {
                        assert_eq!(res.err(), Some(Errno::EEXIST));
                    } else {
                        res.unwrap();
                        oracle.insert_new(path, RefPayload::CharDevice("1:3".into()), 0o640);
                    }
                }
                // 8: mksock
                8 => {
                    let res = run(ovl.mksock(&rc, &parent_h, &name, 0o660));
                    if locked {
                        assert_eq!(res.err(), Some(Errno::EROFS));
                    } else if oracle.paths.contains_key(path) {
                        assert_eq!(res.err(), Some(Errno::EEXIST));
                    } else {
                        res.unwrap();
                        oracle.insert_new(path, RefPayload::Socket, 0o660);
                    }
                }
                // 9: setattr (chmod / truncate)
                9 => {
                    let Some(&ino) = oracle.paths.get(path) else {
                        continue;
                    };
                    if matches!(oracle.inodes[&ino].payload, RefPayload::Symlink(_)) {
                        continue;
                    }
                    let h = lookup_rel(&ovl, &path_comps(path)).unwrap().handle;
                    let is_file = matches!(oracle.inodes[&ino].payload, RefPayload::File(_));
                    let new_mode = if matches!(oracle.inodes[&ino].payload, RefPayload::Dir) {
                        0o755
                    } else {
                        [0o600, 0o644, 0o640][rng.next_usize(3)]
                    };
                    let new_size = if is_file && rng.next_bool() {
                        Some(rng.next_usize(12) as u64)
                    } else {
                        None
                    };
                    let attr = SetAttr {
                        mode: Some(new_mode),
                        size: new_size,
                        ..SetAttr::default()
                    };
                    let res = run(ovl.setattr(&rc, &h, &attr));
                    if oracle.is_locked(path) {
                        assert_eq!(res.err(), Some(Errno::EROFS));
                    } else {
                        res.unwrap();
                        let node = oracle.inodes.get_mut(&ino).unwrap();
                        node.mode = new_mode;
                        if let (Some(sz), RefPayload::File(buf)) = (new_size, &mut node.payload) {
                            buf.resize(sz as usize, 0);
                        }
                    }
                }
                // 10: setxattr / removexattr
                10 => {
                    let Some(&ino) = oracle.paths.get(path) else {
                        continue;
                    };
                    let h = lookup_rel(&ovl, &path_comps(path)).unwrap().handle;
                    let is_file_or_dir = matches!(
                        oracle.inodes[&ino].payload,
                        RefPayload::File(_) | RefPayload::Dir
                    );
                    let xname = if is_file_or_dir && rng.next_bool() {
                        ["user.k1", "user.k2"][rng.next_usize(2)]
                    } else {
                        "trusted.k1"
                    };
                    if rng.next_bool() {
                        let val = format!("v{step}").into_bytes();
                        let res = run(ovl.setxattr(&rc, &h, xname, &val, XattrFlags::empty()));
                        if oracle.is_locked(path) {
                            assert_eq!(res, Err(Errno::EROFS));
                        } else {
                            res.unwrap();
                            oracle
                                .inodes
                                .get_mut(&ino)
                                .unwrap()
                                .xattrs
                                .insert(xname.to_string(), val);
                        }
                    } else {
                        let res = run(ovl.removexattr(&rc, &h, xname));
                        if oracle.is_locked(path) {
                            assert_eq!(res, Err(Errno::EROFS));
                        } else if oracle.inodes[&ino].xattrs.contains_key(xname) {
                            res.unwrap();
                            oracle.inodes.get_mut(&ino).unwrap().xattrs.remove(xname);
                        } else {
                            assert_eq!(res, Err(Errno::ENODATA));
                        }
                    }
                }
                // 11: rename (within namespace)
                11 => {
                    let dst_path = namespace[rng.next_usize(namespace.len())];
                    let (dst_parent, dst_name) = split_parent_name(dst_path);
                    let dst_parent_is_dir = oracle
                        .paths
                        .get(&dst_parent)
                        .is_some_and(|ino| matches!(oracle.inodes[ino].payload, RefPayload::Dir));
                    if !dst_parent_is_dir || path == dst_path {
                        continue;
                    }
                    let Some(&src_ino) = oracle.paths.get(path) else {
                        continue;
                    };
                    let dst_parent_h = lookup_rel(&ovl, &path_comps(&dst_parent)).unwrap().handle;
                    let src_locked = oracle.is_locked(path) || oracle.is_locked_ancestor(path);
                    let dst_locked =
                        oracle.is_locked(dst_path) || oracle.is_locked_ancestor(dst_path);
                    let flags = if rng.next_bool() {
                        RenameFlags::NOREPLACE
                    } else {
                        RenameFlags::empty()
                    };
                    let res = run(ovl.rename(&rc, &parent_h, &name, &dst_parent_h, &dst_name, flags));
                    let src_is_dir = matches!(oracle.inodes[&src_ino].payload, RefPayload::Dir);
                    let into_descendant = src_is_dir
                        && dst_path
                            .strip_prefix(path)
                            .is_some_and(|rest| rest.starts_with('/'));

                    if src_locked || dst_locked {
                        assert_eq!(res, Err(Errno::EROFS), "seed={seed:#x} step={step}");
                    } else if oracle.paths.contains_key(dst_path)
                        && flags.contains(RenameFlags::NOREPLACE)
                    {
                        assert_eq!(res, Err(Errno::EEXIST), "seed={seed:#x} step={step}");
                    } else if into_descendant {
                        assert_eq!(res, Err(Errno::EINVAL), "seed={seed:#x} step={step}");
                    } else if let Some(&dst_ino) = oracle.paths.get(dst_path) {
                        let dst_is_dir = matches!(oracle.inodes[&dst_ino].payload, RefPayload::Dir);
                        if src_ino == dst_ino {
                            // POSIX rename of two hard links to the same inode is a no-op!
                            res.unwrap();
                        } else if !src_is_dir && dst_is_dir {
                            assert_eq!(res, Err(Errno::EISDIR), "seed={seed:#x} step={step}");
                        } else if src_is_dir && !dst_is_dir {
                            assert_eq!(res, Err(Errno::ENOTDIR), "seed={seed:#x} step={step}");
                        } else if src_is_dir && dst_is_dir && !oracle.children(dst_path).is_empty()
                        {
                            assert_eq!(res, Err(Errno::ENOTEMPTY), "seed={seed:#x} step={step}");
                        } else if src_is_dir {
                            // OverlayFs may reject renaming a merged/lower dir with EXDEV.
                            match res {
                                Ok(()) => oracle.rename_subtree(path, dst_path),
                                Err(Errno::EXDEV) => {}
                                Err(e) => panic!("seed={seed:#x} step={step}: unexpected rename err {e:?}"),
                            }
                        } else {
                            res.unwrap();
                            oracle.rename_subtree(path, dst_path);
                        }
                    } else if src_is_dir {
                        match res {
                            Ok(()) => oracle.rename_subtree(path, dst_path),
                            Err(Errno::EXDEV) => {}
                            Err(e) => panic!("seed={seed:#x} step={step}: unexpected dir rename err {e:?}"),
                        }
                    } else {
                        res.unwrap();
                        oracle.rename_subtree(path, dst_path);
                    }
                }
                // 12: hard link
                _ => {
                    let dst_path = namespace[rng.next_usize(namespace.len())];
                    let (dst_parent, dst_name) = split_parent_name(dst_path);
                    let dst_parent_is_dir = oracle
                        .paths
                        .get(&dst_parent)
                        .is_some_and(|ino| matches!(oracle.inodes[ino].payload, RefPayload::Dir));
                    if !dst_parent_is_dir {
                        continue;
                    }
                    let Some(&src_ino) = oracle.paths.get(path) else {
                        continue;
                    };
                    let src_h = lookup_rel(&ovl, &path_comps(path)).unwrap().handle;
                    let dst_parent_h = lookup_rel(&ovl, &path_comps(&dst_parent)).unwrap().handle;
                    let res = run(ovl.link(&rc, &src_h, &dst_parent_h, &dst_name));
                    if oracle.is_locked(path)
                        || oracle.is_locked(dst_path)
                        || oracle.is_locked_ancestor(dst_path)
                    {
                        assert_eq!(res.err(), Some(Errno::EROFS));
                    } else if oracle.paths.contains_key(dst_path) {
                        assert_eq!(res.err(), Some(Errno::EEXIST));
                    } else if matches!(oracle.inodes[&src_ino].payload, RefPayload::Dir) {
                        assert_eq!(res.err(), Some(Errno::EPERM));
                    } else {
                        res.unwrap();
                        oracle.paths.insert(dst_path.to_string(), src_ino);
                    }
                }
            }

            if step % 25 == 0 {
                verify_overlay_against_oracle(&ovl, &oracle, seed, step);
            }
        }

        verify_overlay_against_oracle(&ovl, &oracle, seed, 200);
        // Lower layers MUST remain 100% byte-for-byte unmodified!
        assert_eq!(
            snapshot_layer(&*lower_2),
            snap_l2_before,
            "seed={seed:#x}: lower_2 was mutated!"
        );
        assert_eq!(
            snapshot_layer(&*lower_1),
            snap_l1_before,
            "seed={seed:#x}: lower_1 was mutated!"
        );
    }
}

// ============================================================================
// Suite 2: Whiteout NAME_MAX boundary (251..=255 and 256 ENAMETOOLONG)
// ============================================================================

#[test]
fn overlayfs_whiteout_name_max_boundary_252_to_255() {
    assert_eq!(NAME_MAX, 255);
    let rc = root_cred();
    let lower = memfs("nmax-lower");
    let (_ufs, upper) = make_upper("nmax-upper");

    let file_names: Vec<String> = (251..=255)
        .map(|len| format!("f{}", "a".repeat(len - 1)))
        .collect();
    let dir_names: Vec<String> = (251..=255)
        .map(|len| format!("d{}", "b".repeat(len - 1)))
        .collect();

    for name in &file_names {
        write_file_raw(&*lower, &lower.root(), name, 0o644, b"lower-file");
    }
    for name in &dir_names {
        let dh = run(lower.mkdir(&rc, &lower.root(), name, 0o755)).unwrap().handle;
        write_file_raw(&*lower, &dh, "lower_secret", 0o644, b"must-stay-hidden");
    }
    let link_src = write_file_raw(&*lower, &lower.root(), "link_target", 0o644, b"linked");

    let ovl = OverlayFs::new_rw(
        vec![make_layer(&lower, lower.root(), "base")],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    for name in &file_names {
        let len = name.len();
        // Unlink lower file -> succeeds using native 0:0 whiteout when len >= 252.
        run(ovl.unlink(&rc, &root, name)).unwrap();
        assert_eq!(run(ovl.lookup(&rc, &root, name)), Err(Errno::ENOENT), "len={len}");
        assert!(
            !run(ovl.read_dir(&rc, &root))
                .unwrap()
                .iter()
                .any(|e| e.name == *name),
            "len={len}: unlinked name still in read_dir"
        );

        // Recreate as regular file -> unlink -> mkdir -> rmdir -> symlink -> unlink
        // -> mknod -> unlink -> mksock -> unlink -> hard link -> rename!
        let f_h = write_file_raw(&ovl, &root, name, 0o644, b"recreated-file");
        assert_eq!(read_all_handle(&ovl, &f_h), b"recreated-file");
        run(ovl.unlink(&rc, &root, name)).unwrap();

        run(ovl.mkdir(&rc, &root, name, 0o755)).unwrap();
        run(ovl.rmdir(&rc, &root, name)).unwrap();

        let sym = run(ovl.symlink(&rc, &root, name, "/some-target")).unwrap();
        assert_eq!(run(ovl.read_link(&rc, &sym.handle)).unwrap(), "/some-target");
        run(ovl.unlink(&rc, &root, name)).unwrap();

        let cdev = run(ovl.mknod(&rc, &root, name, 0o640, "1:3")).unwrap();
        assert_eq!(cdev.metadata.file_type, FileType::CharDevice);
        assert_eq!(cdev.metadata.rdev.as_deref(), Some("1:3"));
        run(ovl.unlink(&rc, &root, name)).unwrap();

        let empty_rdev = run(ovl.mknod(&rc, &root, name, 0o640, "")).unwrap();
        assert_eq!(empty_rdev.metadata.rdev, None);
        run(ovl.unlink(&rc, &root, name)).unwrap();

        let sock = run(ovl.mksock(&rc, &root, name, 0o660)).unwrap();
        assert_eq!(sock.metadata.file_type, FileType::Socket);
        run(ovl.unlink(&rc, &root, name)).unwrap();

        let src_ovl = run(ovl.lookup(&rc, &root, "link_target")).unwrap().handle;
        let linked = run(ovl.link(&rc, &src_ovl, &root, name)).unwrap();
        assert_eq!(read_all_handle(&ovl, &linked.handle), b"linked");

        // Rename another file OVER the long-name entry, then rename FROM the long-name entry.
        write_file_raw(&ovl, &root, "tmp_src", 0o644, b"renamed-over");
        run(ovl.rename(&rc, &root, "tmp_src", &root, name, RenameFlags::empty())).unwrap();
        assert_eq!(
            read_all_handle(&ovl, &run(ovl.lookup(&rc, &root, name)).unwrap().handle),
            b"renamed-over"
        );
        run(ovl.rename(&rc, &root, name, &root, "tmp_dst", RenameFlags::empty())).unwrap();
        assert_eq!(run(ovl.lookup(&rc, &root, name)), Err(Errno::ENOENT));
        run(ovl.unlink(&rc, &root, "tmp_dst")).unwrap();
    }

    // rmdir of 251..=255-byte lower dir + mkdir at exact same name sets opaque & hides lower children!
    for name in &dir_names {
        let dh = run(ovl.lookup(&rc, &root, name)).unwrap().handle;
        run(ovl.unlink(&rc, &dh, "lower_secret")).unwrap();
        run(ovl.rmdir(&rc, &root, name)).unwrap();
        assert_eq!(run(ovl.lookup(&rc, &root, name)), Err(Errno::ENOENT));

        let new_dh = run(ovl.mkdir(&rc, &root, name, 0o755)).unwrap().handle;
        assert_eq!(
            run(ovl.lookup(&rc, &new_dh, "lower_secret")),
            Err(Errno::ENOENT),
            "len={}: lower child leaked after rmdir+mkdir",
            name.len()
        );
        assert!(run(ovl.read_dir(&rc, &new_dh)).unwrap().is_empty());
    }

    // 256-byte names fail ENAMETOOLONG across all entrypoints.
    let too_long = "z".repeat(256);
    let mut create_opts = OpenOptions::new();
    create_opts.write(true).create(true);
    assert_eq!(run(ovl.lookup(&rc, &root, &too_long)), Err(Errno::ENAMETOOLONG));
    assert_eq!(
        run(ovl.create(&rc, &root, &too_long, 0o644, &create_opts)),
        Err(Errno::ENAMETOOLONG)
    );
    assert_eq!(run(ovl.mkdir(&rc, &root, &too_long, 0o755)), Err(Errno::ENAMETOOLONG));
    assert_eq!(
        run(ovl.symlink(&rc, &root, &too_long, "/x")),
        Err(Errno::ENAMETOOLONG)
    );
    assert_eq!(
        run(ovl.mknod(&rc, &root, &too_long, 0o640, "")),
        Err(Errno::ENAMETOOLONG)
    );
    assert_eq!(run(ovl.mksock(&rc, &root, &too_long, 0o660)), Err(Errno::ENAMETOOLONG));
    assert_eq!(run(ovl.unlink(&rc, &root, &too_long)), Err(Errno::ENAMETOOLONG));
    assert_eq!(run(ovl.rmdir(&rc, &root, &too_long)), Err(Errno::ENAMETOOLONG));
    let _ = link_src;
}

// ============================================================================
// Suite 3: Special-file copy-up & staging over both whiteout variants
// ============================================================================

#[test]
fn overlayfs_special_file_copy_up_and_stage_over_whiteouts() {
    let rc = root_cred();
    let lower_mem = memfs("spec-lower");
    let lower = Rc::new(FifoLowerFs::new(Rc::clone(&lower_mem)));
    let (ufs, upper) = make_upper("spec-upper");

    // Seed locked base path `/etc/os-trust` + 4 sets of special files (one per copy-up trigger:
    // setattr, setxattr, rename, link).
    let l_etc = run(lower_mem.mkdir(&rc, &lower_mem.root(), "etc", 0o755))
        .unwrap()
        .handle;
    write_file_raw(&*lower_mem, &l_etc, "os-trust", 0o644, b"LOCKED");

    for tag in ["setattr", "setxattr", "rename", "link"] {
        let f = run(lower_mem.mknod(&rc, &lower_mem.root(), &format!("fifo_{tag}"), 0o640, ""))
            .unwrap()
            .handle;
        lower.mark_fifo(&f);
        run(lower_mem.setxattr(&rc, &f, "trusted.orig", b"fifo", XattrFlags::empty())).unwrap();

        let s = run(lower_mem.mksock(&rc, &lower_mem.root(), &format!("sock_{tag}"), 0o660))
            .unwrap()
            .handle;
        run(lower_mem.setxattr(&rc, &s, "trusted.orig", b"sock", XattrFlags::empty())).unwrap();

        let c = run(lower_mem.mknod(&rc, &lower_mem.root(), &format!("chr_{tag}"), 0o600, "1:3"))
            .unwrap()
            .handle;
        run(lower_mem.setxattr(&rc, &c, "trusted.orig", b"chr", XattrFlags::empty())).unwrap();

        let sym = run(lower_mem.symlink(
            &rc,
            &lower_mem.root(),
            &format!("sym_{tag}"),
            "/etc/os-trust/dangling",
        ))
        .unwrap()
        .handle;
        run(lower_mem.setxattr(&rc, &sym, "trusted.orig", b"sym", XattrFlags::empty())).unwrap();
    }

    // Lower regular file for hardlink copy-up test, plus lower directory for EPERM link check.
    write_file_raw(&*lower_mem, &lower_mem.root(), "lower_reg", 0o644, b"init");
    run(lower_mem.mkdir(&rc, &lower_mem.root(), "lower_dir", 0o755)).unwrap();

    // Pre-seed BOTH native `0:0` char whiteouts AND OCI `.wh.<name>` whiteouts in upper.
    for kind in ["fifo", "chr", "sock", "sym", "link"] {
        run(ufs.mknod(&rc, &upper.upper_root, &format!("over_chr_{kind}"), 0, "0:0")).unwrap();
        write_file_raw(
            &*ufs,
            &upper.upper_root,
            &format!(".wh.over_oci_{kind}"),
            0o644,
            b"",
        );
    }

    let ovl = OverlayFs::new_rw(
        vec![OverlayLayer {
            fs: Rc::clone(&lower) as Rc<dyn Filesystem>,
            root: lower.root(),
            label: "base".into(),
        }],
        upper.clone(),
        OverlayConfig {
            locked_base_paths: vec!["/etc/os-trust".into()],
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    // Note: `MemFs` upper implements `mknod(..., "")` as `FileType::File` (`rdev: None`), while
    // `FifoLowerFs` presents lower `fifo_*` nodes as `FileType::Fifo` so we verify `OverlayFs`'s
    // `FileType::Fifo` copy-up branch directly (`overlayfs.rs:2039`)!
    // 1. Trigger copy-up via `setattr` (mode/uid/gid/mtime).
    for (name, exp_lower_ty, exp_upper_ty, exp_rdev, exp_tag) in [
        ("fifo_setattr", FileType::Fifo, FileType::File, None, b"fifo".as_slice()),
        ("sock_setattr", FileType::Socket, FileType::Socket, None, b"sock".as_slice()),
        ("chr_setattr", FileType::CharDevice, FileType::CharDevice, Some("1:3"), b"chr".as_slice()),
        ("sym_setattr", FileType::Symlink, FileType::Symlink, None, b"sym".as_slice()),
    ] {
        let entry = run(ovl.lookup(&rc, &root, name)).unwrap();
        assert_eq!(entry.metadata.file_type, exp_lower_ty);
        let h = entry.handle;
        let attr = SetAttr {
            uid: Some(1000),
            gid: Some(1000),
            mode: (exp_lower_ty != FileType::Symlink).then_some(0o644),
            mtime: Time::At { sec: 1_700_005_000, nsec: 0 },
            ..SetAttr::default()
        };
        let meta = run(ovl.setattr(&rc, &h, &attr)).unwrap();
        assert_eq!(meta.file_type, exp_upper_ty);
        assert_eq!(meta.uid, 1000);
        assert_eq!(meta.gid, 1000);
        assert_eq!(meta.rdev.as_deref(), exp_rdev);
        assert_eq!(run(ovl.getxattr(&rc, &h, "trusted.orig")).unwrap(), exp_tag);
        if exp_lower_ty == FileType::Symlink {
            assert_eq!(run(ovl.read_link(&rc, &h)).unwrap(), "/etc/os-trust/dangling");
        }
    }

    // 2. Trigger copy-up via `setxattr`.
    for (name, exp_upper_ty, exp_rdev, exp_tag) in [
        ("fifo_setxattr", FileType::File, None, b"fifo".as_slice()),
        ("sock_setxattr", FileType::Socket, None, b"sock".as_slice()),
        ("chr_setxattr", FileType::CharDevice, Some("1:3"), b"chr".as_slice()),
        ("sym_setxattr", FileType::Symlink, None, b"sym".as_slice()),
    ] {
        let h = run(ovl.lookup(&rc, &root, name)).unwrap().handle;
        run(ovl.setxattr(&rc, &h, "trusted.added", b"yes", XattrFlags::empty())).unwrap();
        let meta = run(ovl.metadata(&rc, &h)).unwrap();
        assert_eq!(meta.file_type, exp_upper_ty);
        assert_eq!(meta.rdev.as_deref(), exp_rdev);
        assert_eq!(run(ovl.getxattr(&rc, &h, "trusted.orig")).unwrap(), exp_tag);
        assert_eq!(run(ovl.getxattr(&rc, &h, "trusted.added")).unwrap(), b"yes");
        if exp_upper_ty == FileType::Symlink {
            assert_eq!(run(ovl.read_link(&rc, &h)).unwrap(), "/etc/os-trust/dangling");
        }
    }

    // 3. Trigger copy-up via `rename`.
    for (name, exp_upper_ty, exp_rdev, exp_tag) in [
        ("fifo_rename", FileType::File, None, b"fifo".as_slice()),
        ("sock_rename", FileType::Socket, None, b"sock".as_slice()),
        ("chr_rename", FileType::CharDevice, Some("1:3"), b"chr".as_slice()),
        ("sym_rename", FileType::Symlink, None, b"sym".as_slice()),
    ] {
        let dst = format!("{name}_moved");
        run(ovl.rename(&rc, &root, name, &root, &dst, RenameFlags::empty())).unwrap();
        let entry = run(ovl.lookup(&rc, &root, &dst)).unwrap();
        assert_eq!(entry.metadata.file_type, exp_upper_ty);
        assert_eq!(entry.metadata.rdev.as_deref(), exp_rdev);
        assert_eq!(run(ovl.getxattr(&rc, &entry.handle, "trusted.orig")).unwrap(), exp_tag);
        if exp_upper_ty == FileType::Symlink {
            assert_eq!(
                run(ovl.read_link(&rc, &entry.handle)).unwrap(),
                "/etc/os-trust/dangling"
            );
        }
    }

    // 4. Trigger copy-up via hard `link`.
    for (name, exp_upper_ty, exp_rdev, exp_tag) in [
        ("fifo_link", FileType::File, None, b"fifo".as_slice()),
        ("sock_link", FileType::Socket, None, b"sock".as_slice()),
        ("chr_link", FileType::CharDevice, Some("1:3"), b"chr".as_slice()),
        ("sym_link", FileType::Symlink, None, b"sym".as_slice()),
    ] {
        let src_h = run(ovl.lookup(&rc, &root, name)).unwrap().handle;
        let dst = format!("{name}_hl");
        let entry = run(ovl.link(&rc, &src_h, &root, &dst)).unwrap();
        assert_eq!(entry.metadata.file_type, exp_upper_ty);
        assert_eq!(entry.metadata.rdev.as_deref(), exp_rdev);
        assert_eq!(run(ovl.getxattr(&rc, &entry.handle, "trusted.orig")).unwrap(), exp_tag);
        if exp_upper_ty == FileType::Symlink {
            assert_eq!(
                run(ovl.read_link(&rc, &entry.handle)).unwrap(),
                "/etc/os-trust/dangling"
            );
        }
    }

    // 5. Stage special files & hard links over BOTH `0:0` and `.wh.*` upper whiteouts!
    let hl_src = run(ovl.lookup(&rc, &root, "lower_reg")).unwrap().handle;
    for prefix in ["over_chr", "over_oci"] {
        let f = run(ovl.mknod(&rc, &root, &format!("{prefix}_fifo"), 0o640, "")).unwrap();
        assert_eq!(f.metadata.rdev, None);

        let c = run(ovl.mknod(&rc, &root, &format!("{prefix}_chr"), 0o600, "1:3")).unwrap();
        assert_eq!(c.metadata.file_type, FileType::CharDevice);
        assert_eq!(c.metadata.rdev.as_deref(), Some("1:3"));

        let s = run(ovl.mksock(&rc, &root, &format!("{prefix}_sock"), 0o660)).unwrap();
        assert_eq!(s.metadata.file_type, FileType::Socket);

        let sym = run(ovl.symlink(&rc, &root, &format!("{prefix}_sym"), "/ok")).unwrap();
        assert_eq!(run(ovl.read_link(&rc, &sym.handle)).unwrap(), "/ok");

        let ln = run(ovl.link(&rc, &hl_src, &root, &format!("{prefix}_link"))).unwrap();
        assert_eq!(read_all_handle(&ovl, &ln.handle), b"init");
    }

    // 6. Unprivileged mknod: non-zero rdev -> EPERM; empty rdev (FIFO/regular) -> Ok.
    let world_dir = run(ovl.mkdir(&rc, &root, "world", 0o777)).unwrap().handle;
    let alice = user_cred(1000, 1000);
    assert_eq!(
        run(ovl.mknod(&alice, &world_dir, "dev", 0o644, "1:3")),
        Err(Errno::EPERM)
    );
    let fifo_u = run(ovl.mknod(&alice, &world_dir, "pipe", 0o644, "")).unwrap();
    assert_eq!(fifo_u.metadata.rdev, None);

    // 7. Hard link edge cases: dir -> EPERM; unlinked open handle -> ENOENT; locked -> EROFS;
    //    double hard link of lower file shares upper inode on writes!
    let dir_h = run(ovl.lookup(&rc, &root, "lower_dir")).unwrap().handle;
    assert_eq!(run(ovl.link(&rc, &dir_h, &root, "dir_hl")), Err(Errno::EPERM));

    let ephemeral_h = write_file_raw(&ovl, &root, "ephem", 0o644, b"x");
    let mut ro = OpenOptions::new();
    ro.read(true);
    let open_ephem = run(ovl.open(&rc, &ephemeral_h, &ro)).unwrap();
    run(ovl.unlink(&rc, &root, "ephem")).unwrap();
    assert_eq!(
        run(ovl.link(&rc, &ephemeral_h, &root, "resurrect")),
        Err(Errno::ENOENT)
    );
    run(ovl.release(&open_ephem)).unwrap();

    let locked_h = lookup_rel(&ovl, &["etc", "os-trust"]).unwrap().handle;
    let etc_h = lookup_rel(&ovl, &["etc"]).unwrap().handle;
    assert_eq!(
        run(ovl.link(&rc, &locked_h, &root, "locked_hl")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl.link(&rc, &hl_src, &etc_h, "os-trust")),
        Err(Errno::EROFS)
    );

    // Double hard link of a fresh lower file -> nlink == 3 & writes via one path appear in all!
    write_file_raw(&*lower_mem, &lower_mem.root(), "dbl", 0o644, b"v0");
    let dbl_h = run(ovl.lookup(&rc, &root, "dbl")).unwrap().handle;
    let hl1 = run(ovl.link(&rc, &dbl_h, &root, "dbl_1")).unwrap();
    assert_eq!(hl1.metadata.nlink, 2);
    let hl2 = run(ovl.link(&rc, &dbl_h, &root, "dbl_2")).unwrap();
    assert_eq!(hl2.metadata.nlink, 3);
    let mut rw = OpenOptions::new();
    rw.read(true).write(true);
    let fd = run(ovl.open(&rc, &hl1.handle, &rw)).unwrap();
    run(ovl.write_at(&fd, b"SHARED!", WriteAt::Offset(0))).unwrap();
    run(ovl.release(&fd)).unwrap();
    assert_eq!(read_all_handle(&ovl, &dbl_h), b"SHARED!");
    assert_eq!(read_all_handle(&ovl, &hl2.handle), b"SHARED!");
}

// ============================================================================
// Suite 4: Xattr flags (no spurious copy-up!) & non-"y" opaque xattr edge cases
// ============================================================================

#[test]
fn overlayfs_xattr_flags_and_opaque_value_edge_cases() {
    let rc = root_cred();
    let lower_mem = memfs("xattr-lower");
    let lower = Rc::new(FifoLowerFs::new(Rc::clone(&lower_mem)));
    let lower_mid = memfs("xattr-mid");
    let (ufs, upper) = make_upper("xattr-upper");

    let lf = write_file_raw(&*lower_mem, &lower_mem.root(), "lower_only", 0o644, b"payload");
    run(lower_mem.setxattr(&rc, &lf, "user.existing", b"v1", XattrFlags::empty())).unwrap();

    // Pre-seed lower & mid dirs with non-"y" `trusted.overlay.opaque` values.
    let bad_opq_values: &[(&str, &[u8])] = &[
        ("opq_n", b"n"),
        ("opq_empty", b""),
        ("opq_upper_y", b"Y"),
        ("opq_yes", b"yes"),
        ("opq_nul", b"y\0"),
    ];
    for &(dname, val) in bad_opq_values {
        let base_d = run(lower_mem.mkdir(&rc, &lower_mem.root(), dname, 0o755))
            .unwrap()
            .handle;
        write_file_raw(&*lower_mem, &base_d, "from_base", 0o644, b"visible");

        let mid_d = run(lower_mid.mkdir(&rc, &lower_mid.root(), dname, 0o755))
            .unwrap()
            .handle;
        run(lower_mid.setxattr(&rc, &mid_d, OVERLAY_OPAQUE_XATTR, val, XattrFlags::empty()))
            .unwrap();
    }
    // Also test a non-"y" opaque xattr directly in upper!
    let base_u_d = run(lower_mem.mkdir(&rc, &lower_mem.root(), "upper_bad_opq", 0o755))
        .unwrap()
        .handle;
    write_file_raw(&*lower_mem, &base_u_d, "still_visible", 0o644, b"ok");
    let u_d = run(ufs.mkdir(&rc, &upper.upper_root, "upper_bad_opq", 0o755))
        .unwrap()
        .handle;
    run(ufs.setxattr(&rc, &u_d, OVERLAY_OPAQUE_XATTR, b"yes", XattrFlags::empty())).unwrap();

    // Special files for xattr testing.
    run(lower_mem.symlink(&rc, &lower_mem.root(), "sym_x", "/etc/does-not-exist")).unwrap();
    let fifo_x = run(lower_mem.mknod(&rc, &lower_mem.root(), "fifo_x", 0o640, ""))
        .unwrap()
        .handle;
    lower.mark_fifo(&fifo_x);
    run(lower_mem.mksock(&rc, &lower_mem.root(), "sock_x", 0o660)).unwrap();
    run(lower_mem.mknod(&rc, &lower_mem.root(), "chr_x", 0o600, "1:3")).unwrap();
    run(lower_mem.mkdir(&rc, &lower_mem.root(), "dir_x", 0o755)).unwrap();

    let ovl = OverlayFs::new_rw(
        vec![
            make_layer(&lower_mid, lower_mid.root(), "mid"),
            OverlayLayer {
                fs: Rc::clone(&lower) as Rc<dyn Filesystem>,
                root: lower.root(),
                label: "base".into(),
            },
        ],
        upper.clone(),
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();
    let lf_h = run(ovl.lookup(&rc, &root, "lower_only")).unwrap().handle;

    // 1. removexattr on missing xattr -> ENODATA and NO copy-up!
    assert_eq!(
        run(ovl.removexattr(&rc, &lf_h, "user.missing")),
        Err(Errno::ENODATA)
    );
    assert_eq!(
        run(ufs.lookup(&rc, &upper.upper_root, "lower_only")),
        Err(Errno::ENOENT),
        "failing removexattr must NOT copy up lower-only file"
    );

    // 2. setxattr CREATE on existing lower xattr -> EEXIST and NO copy-up (R3 fix)!
    assert_eq!(
        run(ovl.setxattr(&rc, &lf_h, "user.existing", b"v2", XattrFlags::CREATE)),
        Err(Errno::EEXIST)
    );
    assert_eq!(
        run(ufs.lookup(&rc, &upper.upper_root, "lower_only")),
        Err(Errno::ENOENT),
        "failing setxattr(CREATE) must NOT trigger spurious copy-up"
    );

    // 3. setxattr REPLACE on missing lower xattr -> ENODATA and NO copy-up (R3 fix)!
    assert_eq!(
        run(ovl.setxattr(&rc, &lf_h, "user.absent", b"v2", XattrFlags::REPLACE)),
        Err(Errno::ENODATA)
    );
    assert_eq!(
        run(ufs.lookup(&rc, &upper.upper_root, "lower_only")),
        Err(Errno::ENOENT),
        "failing setxattr(REPLACE) must NOT trigger spurious copy-up"
    );

    // 4. Succeeding CREATE and REPLACE copy up cleanly and persist values.
    run(ovl.setxattr(&rc, &lf_h, "user.new", b"created", XattrFlags::CREATE)).unwrap();
    assert!(run(ufs.lookup(&rc, &upper.upper_root, "lower_only")).is_ok());
    run(ovl.setxattr(&rc, &lf_h, "user.existing", b"replaced", XattrFlags::REPLACE)).unwrap();
    assert_eq!(
        run(ovl.getxattr(&rc, &lf_h, "user.existing")).unwrap(),
        b"replaced"
    );
    assert_eq!(run(ovl.getxattr(&rc, &lf_h, "user.new")).unwrap(), b"created");

    // 5. Non-"y" `trusted.overlay.opaque` values MUST NOT hide lower entries, MUST stay hidden,
    //    and MUST NOT be copied up into upper!
    for &(dname, _) in bad_opq_values {
        let dh = run(ovl.lookup(&rc, &root, dname)).unwrap().handle;
        let child = run(ovl.lookup(&rc, &dh, "from_base"))
            .unwrap_or_else(|e| panic!("non-'y' opaque dir `{dname}` hid lower child: {e:?}"));
        assert_eq!(read_all_handle(&ovl, &child.handle), b"visible");
        assert_eq!(
            run(ovl.getxattr(&rc, &dh, OVERLAY_OPAQUE_XATTR)),
            Err(Errno::ENODATA)
        );
        assert!(
            !run(ovl.listxattr(&rc, &dh))
                .unwrap()
                .iter()
                .any(|n| n.starts_with(OVERLAY_XATTR_PREFIX))
        );
        // Trigger copy-up of the directory via chmod -> `trusted.overlay.opaque` must NOT be copied!
        run(ovl.setattr(
            &rc,
            &dh,
            &SetAttr {
                mode: Some(0o750),
                ..SetAttr::default()
            },
        ))
        .unwrap();
        let u_dir_h = run(ufs.lookup(&rc, &upper.upper_root, dname)).unwrap().handle;
        assert_eq!(
            run(ufs.getxattr(&rc, &u_dir_h, OVERLAY_OPAQUE_XATTR)),
            Err(Errno::ENODATA),
            "non-'y' trusted.overlay.opaque on `{dname}` leaked into upper copy-up!"
        );
    }
    let ub_h = run(ovl.lookup(&rc, &root, "upper_bad_opq")).unwrap().handle;
    assert_eq!(
        read_all_handle(&ovl, &run(ovl.lookup(&rc, &ub_h, "still_visible")).unwrap().handle),
        b"ok"
    );

    // 6. Xattrs on symlinks (no deref), FIFOs, sockets, char devices, and dirs.
    for sname in ["sym_x", "fifo_x", "sock_x", "chr_x"] {
        let h = run(ovl.lookup(&rc, &root, sname)).unwrap().handle;
        // `user.*` on non-(file|dir) rejected EPERM; `trusted.*` succeeds!
        assert_eq!(
            run(ovl.setxattr(&rc, &h, "user.nope", b"1", XattrFlags::empty())),
            Err(Errno::EPERM)
        );
        run(ovl.setxattr(&rc, &h, "trusted.meta", b"ok", XattrFlags::empty())).unwrap();
        assert_eq!(run(ovl.getxattr(&rc, &h, "trusted.meta")).unwrap(), b"ok");
    }
    let dir_x = run(ovl.lookup(&rc, &root, "dir_x")).unwrap().handle;
    run(ovl.setxattr(&rc, &dir_x, "user.d", b"dirval", XattrFlags::empty())).unwrap();
    run(ovl.setxattr(&rc, &dir_x, "trusted.d", b"tval", XattrFlags::empty())).unwrap();
    assert_eq!(run(ovl.getxattr(&rc, &dir_x, "user.d")).unwrap(), b"dirval");
    assert_eq!(run(ovl.getxattr(&rc, &dir_x, "trusted.d")).unwrap(), b"tval");
    assert_eq!(
        run(ovl.setxattr(&rc, &dir_x, "security.unsupported", b"x", XattrFlags::empty())),
        Err(Errno::EOPNOTSUPP)
    );
}

// ============================================================================
// Suite 5: Rename & unlink_if edge cases
// ============================================================================

#[test]
fn overlayfs_rename_and_unlink_if_edge_cases() {
    let rc = root_cred();
    let lower = memfs("ren-lower");
    let (ufs, upper) = make_upper("ren-upper");

    let l_etc = run(lower.mkdir(&rc, &lower.root(), "etc", 0o755)).unwrap().handle;
    write_file_raw(&*lower, &l_etc, "os-trust", 0o644, b"LOCKED");

    // Empty lower dir + lower dir whose children will all be whited out.
    run(lower.mkdir(&rc, &lower.root(), "empty_lower_dir", 0o755)).unwrap();
    let l_wh_dir = run(lower.mkdir(&rc, &lower.root(), "whited_lower_dir", 0o755))
        .unwrap()
        .handle;
    write_file_raw(&*lower, &l_wh_dir, "ghost", 0o644, b"must-not-reappear");

    // Lower symlinks: dangling + pointing to locked base path.
    run(lower.symlink(&rc, &lower.root(), "sym_dangle", "/no/such/file")).unwrap();
    run(lower.symlink(&rc, &lower.root(), "sym_locked", "/etc/os-trust")).unwrap();

    // Lower file for unlink_if whiteout + stale NodeId test.
    write_file_raw(&*lower, &lower.root(), "target_file", 0o644, b"v0");

    let ovl = OverlayFs::new_rw(
        vec![make_layer(&lower, lower.root(), "base")],
        upper.clone(),
        OverlayConfig {
            locked_base_paths: vec!["/etc/os-trust".into()],
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();

    // 1. Rename directory into its own descendant -> EINVAL.
    let d1 = run(ovl.mkdir(&rc, &root, "anc", 0o755)).unwrap().handle;
    let d2 = run(ovl.mkdir(&rc, &d1, "sub", 0o755)).unwrap().handle;
    assert_eq!(
        run(ovl.rename(&rc, &root, "anc", &d2, "anc", RenameFlags::empty())),
        Err(Errno::EINVAL)
    );

    // 2. Type mismatches & non-empty directory overwrite.
    write_file_raw(&ovl, &root, "reg", 0o644, b"file");
    let non_empty = run(ovl.mkdir(&rc, &root, "non_empty", 0o755)).unwrap().handle;
    write_file_raw(&ovl, &non_empty, "child", 0o644, b"c");
    let src_dir = run(ovl.mkdir(&rc, &root, "src_dir", 0o755)).unwrap().handle;
    assert_eq!(
        run(ovl.rename(&rc, &root, "reg", &root, "src_dir", RenameFlags::empty())),
        Err(Errno::EISDIR)
    );
    assert_eq!(
        run(ovl.rename(&rc, &root, "src_dir", &root, "reg", RenameFlags::empty())),
        Err(Errno::ENOTDIR)
    );
    assert_eq!(
        run(ovl.rename(&rc, &root, "src_dir", &root, "non_empty", RenameFlags::empty())),
        Err(Errno::ENOTEMPTY)
    );

    // 3a. Pure-upper dir renamed over lower-only empty directory -> succeeds & becomes opaque!
    let pu1 = run(ovl.mkdir(&rc, &root, "pure_upper_1", 0o755)).unwrap().handle;
    write_file_raw(&ovl, &pu1, "from_upper", 0o644, b"u1");
    run(ovl.rename(&rc, &root, "pure_upper_1", &root, "empty_lower_dir", RenameFlags::empty()))
        .unwrap();
    let replaced1 = run(ovl.lookup(&rc, &root, "empty_lower_dir")).unwrap().handle;
    assert_eq!(
        read_all_handle(&ovl, &run(ovl.lookup(&rc, &replaced1, "from_upper")).unwrap().handle),
        b"u1"
    );
    let u_r1 = run(ufs.lookup(&rc, &upper.upper_root, "empty_lower_dir"))
        .unwrap()
        .handle;
    assert_eq!(
        run(ufs.getxattr(&rc, &u_r1, OVERLAY_OPAQUE_XATTR)).unwrap(),
        b"y"
    );

    // 3b. Pure-upper dir renamed over lower dir whose children are ALL whited-out -> succeeds &
    //     target becomes opaque so lower children (`ghost`) remain hidden!
    let wh_dh = run(ovl.lookup(&rc, &root, "whited_lower_dir")).unwrap().handle;
    run(ovl.unlink(&rc, &wh_dh, "ghost")).unwrap();
    let pu2 = run(ovl.mkdir(&rc, &root, "pure_upper_2", 0o755)).unwrap().handle;
    write_file_raw(&ovl, &pu2, "fresh", 0o644, b"u2");
    run(ovl.rename(
        &rc,
        &root,
        "pure_upper_2",
        &root,
        "whited_lower_dir",
        RenameFlags::empty(),
    ))
    .unwrap();
    let replaced2 = run(ovl.lookup(&rc, &root, "whited_lower_dir")).unwrap().handle;
    assert_eq!(run(ovl.lookup(&rc, &replaced2, "ghost")), Err(Errno::ENOENT));
    assert_eq!(
        read_all_handle(&ovl, &run(ovl.lookup(&rc, &replaced2, "fresh")).unwrap().handle),
        b"u2"
    );

    // 4. Unprivileged cross-dir rename of a pure-upper directory without WRITE on src_dir -> EACCES!
    let parent_a = run(ovl.mkdir(&rc, &root, "pa", 0o777)).unwrap().handle;
    let parent_b = run(ovl.mkdir(&rc, &root, "pb", 0o777)).unwrap().handle;
    // Owned by root with mode 0o555 (no WRITE for uid=1000).
    let readonly_sub = run(ovl.mkdir(&rc, &parent_a, "ro_sub", 0o555)).unwrap().handle;
    let _ = readonly_sub;
    let alice = user_cred(1000, 1000);
    assert_eq!(
        run(ovl.rename(&alice, &parent_a, "ro_sub", &parent_b, "moved", RenameFlags::empty())),
        Err(Errno::EACCES)
    );

    // 5. Rename lower symlinks (dangling & pointing to locked base path) without dereferencing!
    run(ovl.rename(&rc, &root, "sym_dangle", &root, "sym_dangle_2", RenameFlags::empty())).unwrap();
    assert_eq!(
        run(ovl.read_link(&rc, &run(ovl.lookup(&rc, &root, "sym_dangle_2")).unwrap().handle))
            .unwrap(),
        "/no/such/file"
    );
    run(ovl.rename(&rc, &root, "sym_locked", &root, "sym_locked_2", RenameFlags::empty())).unwrap();
    assert_eq!(
        run(ovl.read_link(&rc, &run(ovl.lookup(&rc, &root, "sym_locked_2")).unwrap().handle))
            .unwrap(),
        "/etc/os-trust"
    );

    // 6. `unlink_if`: matching NodeId unlinks & leaves whiteout; stale NodeId fails ESTALE
    //    without deleting newer file!
    let e_orig = run(ovl.lookup(&rc, &root, "target_file")).unwrap();
    run(ovl.unlink_if(&rc, &root, "target_file", e_orig.handle.node)).unwrap();
    assert_eq!(run(ovl.lookup(&rc, &root, "target_file")), Err(Errno::ENOENT));
    // Recreate at same path (gets fresh synthetic NodeId).
    write_file_raw(&ovl, &root, "target_file", 0o644, b"v1-new");
    let e_new = run(ovl.lookup(&rc, &root, "target_file")).unwrap();
    assert_ne!(e_orig.handle.node, e_new.handle.node);
    // Stale NodeId fails ESTALE and preserves v1-new!
    assert_eq!(
        run(ovl.unlink_if(&rc, &root, "target_file", e_orig.handle.node)),
        Err(Errno::ESTALE)
    );
    assert_eq!(read_all_handle(&ovl, &e_new.handle), b"v1-new");
    let _ = src_dir;
}

// ============================================================================
// Suite 6: RO enforcement, volatile policy, and mount option fuzzing
// ============================================================================

#[test]
fn overlayfs_ro_enforcement_volatile_and_mount_option_fuzz() {
    let rc = root_cred();
    let lower = memfs("ro-lower");
    let lf = write_file_raw(&*lower, &lower.root(), "file.txt", 0o644, b"immutable");
    run(lower.setxattr(&rc, &lf, "user.k", b"v", XattrFlags::empty())).unwrap();
    run(lower.mkdir(&rc, &lower.root(), "sub", 0o755)).unwrap();

    let ovl_ro = OverlayFs::new_ro(
        vec![make_layer(&lower, lower.root(), "base")],
        OverlayConfig::default(),
    )
    .unwrap();
    let root = ovl_ro.root();
    let fh = run(ovl_ro.lookup(&rc, &root, "file.txt")).unwrap();
    let dh = run(ovl_ro.lookup(&rc, &root, "sub")).unwrap();

    // 1. RO overlay: `O_PATH | O_TRUNC | O_CREAT` MUST succeed without EROFS!
    let path_opts = OpenOptions::from_flags(O_PATH | O_TRUNC | O_CREAT).unwrap();
    let path_fd = run(ovl_ro.open(&rc, &fh.handle, &path_opts)).unwrap();
    run(ovl_ro.release(&path_fd)).unwrap();
    let mut raw_path_opts = OpenOptions::new();
    raw_path_opts.path(true).truncate(true).create(true);
    let path_fd2 = run(ovl_ro.open(&rc, &fh.handle, &raw_path_opts)).unwrap();
    run(ovl_ro.release(&path_fd2)).unwrap();

    // All write-oriented open flags fail EROFS.
    for flags in [
        O_RDONLY | O_TRUNC,
        O_RDONLY | O_CREAT,
        O_WRONLY,
        O_RDWR,
    ] {
        let opts = OpenOptions::from_flags(flags).unwrap();
        assert_eq!(
            run(ovl_ro.open(&rc, &fh.handle, &opts)),
            Err(Errno::EROFS),
            "RO open with flags={flags:#x} must return EROFS"
        );
    }

    // All mutating FS operations on RO overlay fail EROFS.
    let ro_fd = run(ovl_ro.open(&rc, &fh.handle, &OpenOptions::from_flags(O_RDONLY).unwrap())).unwrap();
    assert_eq!(run(ovl_ro.set_len(&ro_fd, 0)), Err(Errno::EROFS));
    assert_eq!(
        run(ovl_ro.write_at(&ro_fd, b"x", WriteAt::Offset(0))),
        Err(Errno::EROFS)
    );
    run(ovl_ro.release(&ro_fd)).unwrap();

    assert_eq!(
        run(ovl_ro.setattr(&rc, &fh.handle, &SetAttr { mode: Some(0o600), ..SetAttr::default() })),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl_ro.setxattr(&rc, &fh.handle, "user.a", b"1", XattrFlags::empty())),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl_ro.removexattr(&rc, &fh.handle, "user.k")),
        Err(Errno::EROFS)
    );
    assert_eq!(
        run(ovl_ro.create(&rc, &root, "n", 0o644, &OpenOptions::from_flags(O_WRONLY | O_CREAT).unwrap())),
        Err(Errno::EROFS)
    );
    assert_eq!(run(ovl_ro.mkdir(&rc, &root, "nd", 0o755)), Err(Errno::EROFS));
    assert_eq!(run(ovl_ro.unlink(&rc, &root, "file.txt")), Err(Errno::EROFS));
    assert_eq!(
        run(ovl_ro.unlink_if(&rc, &root, "file.txt", fh.handle.node)),
        Err(Errno::EROFS)
    );
    assert_eq!(run(ovl_ro.rmdir(&rc, &root, "sub")), Err(Errno::EROFS));
    assert_eq!(
        run(ovl_ro.rename(&rc, &root, "file.txt", &root, "f2", RenameFlags::empty())),
        Err(Errno::EROFS)
    );
    assert_eq!(run(ovl_ro.link(&rc, &fh.handle, &root, "hl")), Err(Errno::EROFS));
    assert_eq!(run(ovl_ro.symlink(&rc, &root, "s", "/x")), Err(Errno::EROFS));
    assert_eq!(run(ovl_ro.mknod(&rc, &root, "p", 0o640, "")), Err(Errno::EROFS));
    assert_eq!(run(ovl_ro.mksock(&rc, &root, "sk", 0o660)), Err(Errno::EROFS));

    // 2. `OverlayFs::new_rw` with a `WriterModel::Immutable` upper -> EROFS!
    let imm_backing = memfs("imm-backing");
    let imm_u = run(imm_backing.mkdir(&rc, &imm_backing.root(), "u", 0o755))
        .unwrap()
        .handle;
    let imm_w = run(imm_backing.mkdir(&rc, &imm_backing.root(), "w", 0o755))
        .unwrap()
        .handle;
    let imm_ovl = Rc::new(
        OverlayFs::new_ro(
            vec![make_layer(&imm_backing, imm_backing.root(), "imm")],
            OverlayConfig::default(),
        )
        .unwrap(),
    );
    assert_eq!(imm_ovl.capabilities().writer_model, WriterModel::Immutable);
    let imm_u_h = run(imm_ovl.lookup(&rc, &imm_ovl.root(), "u")).unwrap().handle;
    let imm_w_h = run(imm_ovl.lookup(&rc, &imm_ovl.root(), "w")).unwrap().handle;
    assert_eq!(
        OverlayFs::new_rw(
            vec![make_layer(&lower, lower.root(), "base")],
            OverlayUpper {
                fs: imm_ovl as Rc<dyn Filesystem>,
                upper_root: imm_u_h,
                work_root: imm_w_h,
            },
            OverlayConfig {
                allow_volatile_upper: true,
                ..OverlayConfig::default()
            },
        )
        .err(),
        Some(Errno::EROFS)
    );
    let _ = (imm_u, imm_w, dh);

    // 3. `parse_overlay_mount_options` exact boundaries + 500-iter PRNG fuzz.
    // Exact NAME_MAX = 255 vs 256.
    let comp_255 = "a".repeat(NAME_MAX);
    let comp_256 = "a".repeat(NAME_MAX + 1);
    assert!(parse_overlay_mount_options(&format!("lowerdir=/{comp_255}")).is_ok());
    assert_eq!(
        parse_overlay_mount_options(&format!("lowerdir=/{comp_256}")),
        Err(Errno::ENAMETOOLONG)
    );

    // Exact PATH_MAX = 4096 vs 4097 (build using 200-byte valid components).
    let mut path_4096 = String::new();
    while path_4096.len() + 201 <= PATH_MAX {
        path_4096.push('/');
        path_4096.push_str(&"b".repeat(200));
    }
    let rem = PATH_MAX - path_4096.len();
    assert!(rem >= 2);
    path_4096.push('/');
    path_4096.push_str(&"c".repeat(rem - 1));
    assert_eq!(path_4096.len(), PATH_MAX);
    let path_4097 = format!("{path_4096}x");
    assert_eq!(path_4097.len(), PATH_MAX + 1);
    assert!(parse_overlay_mount_options(&format!("lowerdir={path_4096}")).is_ok());
    assert_eq!(
        parse_overlay_mount_options(&format!("lowerdir={path_4097}")),
        Err(Errno::EINVAL)
    );

    // Exact MAX_OVERLAY_LOWERS (64) ok vs 65 err.
    let lowers_64 = (0..MAX_OVERLAY_LOWERS)
        .map(|i| format!("/l{i}"))
        .collect::<Vec<_>>()
        .join(":");
    assert_eq!(
        parse_overlay_mount_options(&format!("lowerdir={lowers_64}"))
            .unwrap()
            .lowerdirs
            .len(),
        MAX_OVERLAY_LOWERS
    );
    assert_eq!(
        parse_overlay_mount_options(&format!("lowerdir={lowers_64}:/extra")),
        Err(Errno::EINVAL)
    );

    // Explicit adversarial option strings.
    for bad in [
        "",
        "volatile",
        "lowerdir=/a,volatile",
        "lowerdir=/a,upperdir=/,workdir=/w",
        "lowerdir=/a,upperdir=/u,workdir=/",
        "lowerdir=/a,upperdir=/u,upperdir=/u2,workdir=/w",
        "lowerdir=/a,upperdir=/u,workdir=/w,workdir=/w2",
        "lowerdir=/a,lowerdir=/b",
        "lowerdir=/a::/b",
        "lowerdir=relative",
        "lowerdir=/a/./b",
        "lowerdir=/a/../b",
        "lowerdir=/a,upperdir=/u",
        "lowerdir=/a,workdir=/w",
        "lowerdir=/a,upperdir=/u,workdir=/u/sub",
    ] {
        assert_eq!(
            parse_overlay_mount_options(bad),
            Err(Errno::EINVAL),
            "bad mount opts `{bad:?}` must fail EINVAL"
        );
    }
    // Control bytes 0x01..=0x1f, 0x7f, and NUL rejected.
    for ctrl in (0u8..=0x1f).chain(std::iter::once(0x7f)) {
        let s = format!("lowerdir=/a{}b", ctrl as char);
        assert_eq!(parse_overlay_mount_options(&s), Err(Errno::EINVAL));
    }

    // 500-iter PRNG fuzz over `parse_overlay_mount_options`.
    let seed = 0x0975_F022u64;
    let mut rng = SplitMix64::new(seed);
    let tokens = [
        "lowerdir=",
        "upperdir=",
        "workdir=",
        "volatile",
        ",",
        ":",
        "/",
        "a",
        "..",
        ".",
        "=",
        "\n",
        "\x7f",
    ];
    for iter in 0..500usize {
        let mut s = String::new();
        let pieces = rng.next_usize(12) + 1;
        for _ in 0..pieces {
            s.push_str(tokens[rng.next_usize(tokens.len())]);
        }
        if let Ok(parsed) = parse_overlay_mount_options(&s) {
            assert!(
                !parsed.lowerdirs.is_empty() && parsed.lowerdirs.len() <= MAX_OVERLAY_LOWERS,
                "seed={seed:#x} iter={iter}: invalid lowerdirs count"
            );
            assert_eq!(parsed.upperdir.is_some(), parsed.workdir.is_some());
        }
    }

    // 4. `Vfs::mount` volatile overlay policy toggle (`false` -> EROFS, `true` -> Ok).
    {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
        let root_fs = memfs("vfs-root");
        let vfs = run(Vfs::boot(
            "inst-vol-test",
            Rc::new(MountBacking::new(root_fs, FsType::TmpFs)),
            "root",
            factory,
        ))
        .unwrap();
        for dir in ["/base", "/run", "/mnt"] {
            run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
        }
        run(vfs.mount(1, "tmpfs", "/base", Some("tmpfs"), 0, None)).unwrap();
        run(vfs.mount(1, "tmpfs", "/run", Some("tmpfs"), 0, None)).unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/run/u", 0o755)).unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/run/w", 0o755)).unwrap();

        assert!(!vfs.volatile_overlay_allowed());
        assert_eq!(
            run(vfs.mount(
                1,
                "overlay",
                "/mnt",
                Some("overlay"),
                0,
                Some("lowerdir=/base,upperdir=/run/u,workdir=/run/w"),
            )),
            Err(Errno::EROFS)
        );
        vfs.set_volatile_overlay_allowed(true);
        run(vfs.mount(
            1,
            "overlay",
            "/mnt",
            Some("overlay"),
            0,
            Some("lowerdir=/base,upperdir=/run/u,workdir=/run/w"),
        ))
        .unwrap();
        run(vfs.umount2(1, "/mnt", 0)).unwrap();
    }

    // 5. `default_locked_base_paths_for_target` normalization checks.
    assert_eq!(
        default_locked_base_paths_for_target("///"),
        default_locked_base_paths_for_target("/")
    );
    assert_eq!(
        default_locked_base_paths_for_target("/etc///"),
        default_locked_base_paths_for_target("/etc")
    );
    assert_eq!(
        default_locked_base_paths_for_target("/sysroot//etc/./"),
        default_locked_base_paths_for_target("/etc")
    );
    assert_eq!(
        default_locked_base_paths_for_target("/usr/lib/../"),
        default_locked_base_paths_for_target("/usr")
    );
    assert!(default_locked_base_paths_for_target("/etc/sub").is_empty());
    assert!(default_locked_base_paths_for_target("/tmp").is_empty());
}

// ============================================================================
// Suite 7: POSIX deadlock cycles, carve_locks, walk(), and setattr_open
// ============================================================================

/// Thin wrapper around `MemFs` counting `read_at` calls so we can prove `setattr_open(size: Some(0))`
/// skips copying lower data!
struct CountingReadFs {
    inner: Rc<MemFs>,
    read_calls: Cell<u64>,
}

impl CountingReadFs {
    fn new(inner: Rc<MemFs>) -> Self {
        Self {
            inner,
            read_calls: Cell::new(0),
        }
    }
}

impl Filesystem for CountingReadFs {
    fn id(&self) -> &FsId { self.inner.id() }
    fn capabilities(&self) -> FsCapabilities { self.inner.capabilities() }
    fn root(&self) -> Handle { self.inner.root() }
    fn lookup<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        self.inner.lookup(cred, dir, name)
    }
    fn walk<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, names: &'a [String]) -> BoxFuture<'a, Walked> {
        self.inner.walk(cred, dir, names)
    }
    fn parent<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Option<(Entry, String)>> {
        self.inner.parent(cred, handle)
    }
    fn metadata<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        self.inner.metadata(cred, handle)
    }
    fn setattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, attr: &'a SetAttr) -> BoxFuture<'a, Metadata> {
        self.inner.setattr(cred, handle, attr)
    }
    fn read_dir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        self.inner.read_dir(cred, dir)
    }
    fn read_dir_page<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, cookie: u64, max: usize) -> BoxFuture<'a, DirPage> {
        self.inner.read_dir_page(cred, dir, cookie, max)
    }
    fn read_link<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, String> {
        self.inner.read_link(cred, handle)
    }
    fn create<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16, opts: &'a OpenOptions) -> BoxFuture<'a, (Entry, OpenRef)> {
        self.inner.create(cred, dir, name, mode, opts)
    }
    fn mkdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16) -> BoxFuture<'a, Entry> {
        self.inner.mkdir(cred, dir, name, mode)
    }
    fn mknod<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16, rdev: &'a str) -> BoxFuture<'a, Entry> {
        self.inner.mknod(cred, dir, name, mode, rdev)
    }
    fn mksock<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, mode: u16) -> BoxFuture<'a, Entry> {
        self.inner.mksock(cred, dir, name, mode)
    }
    fn symlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str, target: &'a str) -> BoxFuture<'a, Entry> {
        self.inner.symlink(cred, dir, name, target)
    }
    fn link<'a>(&'a self, cred: &'a Cred, src: &'a Handle, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        self.inner.link(cred, src, dir, name)
    }
    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.inner.unlink(cred, dir, name)
    }
    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.inner.rmdir(cred, dir, name)
    }
    fn rename<'a>(&'a self, cred: &'a Cred, fd: &'a Handle, f: &'a str, td: &'a Handle, t: &'a str, fl: RenameFlags) -> BoxFuture<'a, ()> {
        self.inner.rename(cred, fd, f, td, t, fl)
    }
    fn getxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, name: &'a str) -> BoxFuture<'a, Vec<u8>> {
        self.inner.getxattr(cred, handle, name)
    }
    fn setxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, name: &'a str, val: &'a [u8], fl: XattrFlags) -> BoxFuture<'a, ()> {
        self.inner.setxattr(cred, handle, name, val, fl)
    }
    fn listxattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Vec<String>> {
        self.inner.listxattr(cred, handle)
    }
    fn removexattr<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        self.inner.removexattr(cred, handle, name)
    }
    fn statfs<'a>(&'a self, cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        self.inner.statfs(cred)
    }
    fn open<'a>(&'a self, cred: &'a Cred, handle: &'a Handle, opts: &'a OpenOptions) -> BoxFuture<'a, OpenRef> {
        self.inner.open(cred, handle, opts)
    }
    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        self.inner.open_metadata(open)
    }
    fn read_at<'a>(&'a self, open: &'a OpenRef, buf: &'a mut [u8], offset: u64) -> BoxFuture<'a, usize> {
        self.read_calls.set(self.read_calls.get() + 1);
        self.inner.read_at(open, buf, offset)
    }
    fn write_at<'a>(&'a self, open: &'a OpenRef, buf: &'a [u8], at: WriteAt) -> BoxFuture<'a, Written> {
        self.inner.write_at(open, buf, at)
    }
    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        self.inner.set_len(open, size)
    }
    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.inner.sync_all(open)
    }
    fn sync_data<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.inner.sync_data(open)
    }
    fn lock<'a>(&'a self, open: &'a OpenRef, fam: LockFamily, kind: LockKind, range: LockRange) -> BoxFuture<'a, ()> {
        self.inner.lock(open, fam, kind, range)
    }
    fn try_lock<'a>(&'a self, open: &'a OpenRef, fam: LockFamily, kind: LockKind, range: LockRange) -> BoxFuture<'a, ()> {
        self.inner.try_lock(open, fam, kind, range)
    }
    fn unlock<'a>(&'a self, open: &'a OpenRef, fam: LockFamily, range: LockRange) -> BoxFuture<'a, ()> {
        self.inner.unlock(open, fam, range)
    }
    fn test_lock<'a>(&'a self, open: &'a OpenRef, kind: LockKind, range: LockRange) -> BoxFuture<'a, Option<Conflict>> {
        self.inner.test_lock(open, kind, range)
    }
    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        self.inner.release(open)
    }
}

#[test]
fn overlayfs_locks_deadlock_walk_and_setattr_open() {
    let rc = root_cred();
    let lower_mem = memfs("lock-lower");
    write_file_raw(&*lower_mem, &lower_mem.root(), "a", 0o644, b"file-a");
    write_file_raw(&*lower_mem, &lower_mem.root(), "b", 0o644, b"file-b");
    write_file_raw(&*lower_mem, &lower_mem.root(), "c", 0o644, b"file-c");
    write_file_raw(&*lower_mem, &lower_mem.root(), "big_lower", 0o644, &vec![0xABu8; 32 * 1024]);
    let wdir = run(lower_mem.mkdir(&rc, &lower_mem.root(), "wdir", 0o755))
        .unwrap()
        .handle;
    run(lower_mem.symlink(&rc, &wdir, "sym", "/elsewhere")).unwrap();
    write_file_raw(&*lower_mem, &wdir, "plain", 0o644, b"p");

    let lower = Rc::new(CountingReadFs::new(lower_mem));
    let (_ufs, upper) = make_upper("lock-upper");

    let ovl = OverlayFs::new_rw(
        vec![OverlayLayer {
            fs: Rc::clone(&lower) as Rc<dyn Filesystem>,
            root: lower.root(),
            label: "base".into(),
        }],
        upper,
        OverlayConfig {
            allow_volatile_upper: true,
            ..OverlayConfig::default()
        },
    )
    .unwrap();
    let root = ovl.root();
    let ha = run(ovl.lookup(&rc, &root, "a")).unwrap().handle;
    let hb = run(ovl.lookup(&rc, &root, "b")).unwrap().handle;
    let hc = run(ovl.lookup(&rc, &root, "c")).unwrap().handle;

    let rw = OpenOptions::from_flags(O_RDWR).unwrap();
    let ro = OpenOptions::from_flags(O_RDONLY).unwrap();
    let wo = OpenOptions::from_flags(O_WRONLY).unwrap();
    let po = OpenOptions::from_flags(O_PATH).unwrap();

    let p1 = Some(0x1000_0000_0001u64);
    let p2 = Some(0x1000_0000_0002u64);
    let p3 = Some(0x1000_0000_0003u64);

    // 1. 2-owner POSIX deadlock cycle (P1 holds A, P2 holds B, P1 waits B, P2 tries A -> EDEADLK).
    {
        let a1 = run(ovl.open(&rc, &ha, &rw)).unwrap();
        let b1 = run(ovl.open(&rc, &hb, &rw)).unwrap();
        let a2 = run(ovl.open(&rc, &ha, &rw)).unwrap();
        let b2 = run(ovl.open(&rc, &hb, &rw)).unwrap();

        run(with_posix_lock_owner(
            p1,
            ovl.lock(&a1, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ))
        .unwrap();
        run(with_posix_lock_owner(
            p2,
            ovl.lock(&b2, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ))
        .unwrap();

        // P1 waits for B (returns Pending, queued in `waiters`).
        let mut p1_wait_b = Box::pin(with_posix_lock_owner(
            p1,
            ovl.lock(&b1, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ));
        assert!(matches!(poll_once(p1_wait_b.as_mut()), Poll::Pending));

        // P2 attempts to lock A -> cycle P2 -> P1 -> P2 detected -> EDEADLK!
        let p2_dead = run(with_posix_lock_owner(
            p2,
            ovl.lock(&a2, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ));
        assert_eq!(p2_dead, Err(Errno::EDEADLK));

        // Once P2 unlocks B, P1's waiter succeeds!
        run(with_posix_lock_owner(
            p2,
            ovl.unlock(&b2, LockFamily::Posix, LockRange::WHOLE),
        ))
        .unwrap();
        assert_eq!(poll_once(p1_wait_b.as_mut()), Poll::Ready(Ok(())));
        drop(p1_wait_b);

        run(with_posix_lock_owner(
            p1,
            ovl.unlock(&a1, LockFamily::Posix, LockRange::WHOLE),
        ))
        .unwrap();
        run(with_posix_lock_owner(
            p1,
            ovl.unlock(&b1, LockFamily::Posix, LockRange::WHOLE),
        ))
        .unwrap();
        for f in [a1, b1, a2, b2] {
            run(ovl.release(&f)).unwrap();
        }
    }

    // 2. 3-owner POSIX deadlock cycle (P1->A, P2->B, P3->C; P1 waits B, P2 waits C, P3 tries A -> EDEADLK)
    //    AND non-cycle diamond waits succeed once blocker unlocks!
    {
        let a1 = run(ovl.open(&rc, &ha, &rw)).unwrap();
        let b1 = run(ovl.open(&rc, &hb, &rw)).unwrap();
        let b2 = run(ovl.open(&rc, &hb, &rw)).unwrap();
        let c2 = run(ovl.open(&rc, &hc, &rw)).unwrap();
        let c3 = run(ovl.open(&rc, &hc, &rw)).unwrap();
        let a3 = run(ovl.open(&rc, &ha, &rw)).unwrap();

        run(with_posix_lock_owner(
            p1,
            ovl.lock(&a1, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ))
        .unwrap();
        run(with_posix_lock_owner(
            p2,
            ovl.lock(&b2, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ))
        .unwrap();
        run(with_posix_lock_owner(
            p3,
            ovl.lock(&c3, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ))
        .unwrap();

        let mut w1 = Box::pin(with_posix_lock_owner(
            p1,
            ovl.lock(&b1, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ));
        assert!(matches!(poll_once(w1.as_mut()), Poll::Pending));

        let mut w2 = Box::pin(with_posix_lock_owner(
            p2,
            ovl.lock(&c2, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
        ));
        assert!(matches!(poll_once(w2.as_mut()), Poll::Pending));

        // 3-hop cycle P3 -> P1 -> P2 -> P3 -> EDEADLK!
        assert_eq!(
            run(with_posix_lock_owner(
                p3,
                ovl.lock(&a3, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE),
            )),
            Err(Errno::EDEADLK)
        );

        // Non-cycle diamond release: P3 unlocks C -> P2 wakes and gets C -> P2 unlocks B -> P1 gets B!
        run(with_posix_lock_owner(
            p3,
            ovl.unlock(&c3, LockFamily::Posix, LockRange::WHOLE),
        ))
        .unwrap();
        assert_eq!(poll_once(w2.as_mut()), Poll::Ready(Ok(())));
        run(with_posix_lock_owner(
            p2,
            ovl.unlock(&b2, LockFamily::Posix, LockRange::WHOLE),
        ))
        .unwrap();
        assert_eq!(poll_once(w1.as_mut()), Poll::Ready(Ok(())));
        drop(w1);
        drop(w2);

        run(with_posix_lock_owner(p1, ovl.unlock(&a1, LockFamily::Posix, LockRange::WHOLE))).unwrap();
        run(with_posix_lock_owner(p1, ovl.unlock(&b1, LockFamily::Posix, LockRange::WHOLE))).unwrap();
        run(with_posix_lock_owner(p2, ovl.unlock(&c2, LockFamily::Posix, LockRange::WHOLE))).unwrap();
        for f in [a1, b1, b2, c2, c3, a3] {
            run(ovl.release(&f)).unwrap();
        }
    }

    // 3. `carve_locks`: split on middle unlock + partial downgrade to Shared.
    {
        let f1 = run(ovl.open(&rc, &ha, &rw)).unwrap();
        let f2 = run(ovl.open(&rc, &ha, &rw)).unwrap();
        let r = |start: u64, end: u64| LockRange::new(start, Some(end)).unwrap();

        run(with_posix_lock_owner(
            p1,
            ovl.try_lock(&f1, LockFamily::Posix, LockKind::Exclusive, r(0, 100)),
        ))
        .unwrap();
        // Unlock middle [30..60).
        run(with_posix_lock_owner(
            p1,
            ovl.unlock(&f1, LockFamily::Posix, r(30, 60)),
        ))
        .unwrap();

        // [0..30) and [60..100) still conflict; [30..60) is free!
        assert!(
            run(with_posix_lock_owner(
                p2,
                ovl.test_lock(&f2, LockKind::Shared, r(0, 30)),
            ))
            .unwrap()
            .is_some()
        );
        assert!(
            run(with_posix_lock_owner(
                p2,
                ovl.test_lock(&f2, LockKind::Exclusive, r(30, 60)),
            ))
            .unwrap()
            .is_none()
        );
        assert!(
            run(with_posix_lock_owner(
                p2,
                ovl.test_lock(&f2, LockKind::Shared, r(60, 100)),
            ))
            .unwrap()
            .is_some()
        );

        // Downgrade [20..80) to Shared (covers [20..30) + free [30..60) + [60..80)).
        run(with_posix_lock_owner(
            p1,
            ovl.try_lock(&f1, LockFamily::Posix, LockKind::Shared, r(20, 80)),
        ))
        .unwrap();
        // [0..20) Exclusive -> blocks Shared.
        assert!(
            run(with_posix_lock_owner(
                p2,
                ovl.test_lock(&f2, LockKind::Shared, r(0, 20)),
            ))
            .unwrap()
            .is_some()
        );
        // [20..80) Shared -> allows Shared, blocks Exclusive.
        assert!(
            run(with_posix_lock_owner(
                p2,
                ovl.test_lock(&f2, LockKind::Shared, r(20, 80)),
            ))
            .unwrap()
            .is_none()
        );
        assert!(
            run(with_posix_lock_owner(
                p2,
                ovl.test_lock(&f2, LockKind::Exclusive, r(20, 80)),
            ))
            .unwrap()
            .is_some()
        );
        // [80..100) Exclusive -> blocks Shared.
        assert!(
            run(with_posix_lock_owner(
                p2,
                ovl.test_lock(&f2, LockKind::Shared, r(80, 100)),
            ))
            .unwrap()
            .is_some()
        );

        run(with_posix_lock_owner(p1, ovl.unlock(&f1, LockFamily::Posix, LockRange::WHOLE))).unwrap();
        run(ovl.release(&f1)).unwrap();
        run(ovl.release(&f2)).unwrap();
    }

    // 4. Invalid lock arguments.
    {
        let fd_path = run(ovl.open(&rc, &ha, &po)).unwrap();
        let fd_ro = run(ovl.open(&rc, &ha, &ro)).unwrap();
        let fd_wo = run(ovl.open(&rc, &ha, &wo)).unwrap();
        let sub_range = LockRange::new(0, Some(10)).unwrap();

        assert_eq!(
            run(ovl.try_lock(&fd_path, LockFamily::Flock, LockKind::Shared, LockRange::WHOLE)),
            Err(Errno::EBADF)
        );
        assert_eq!(
            run(ovl.try_lock(&fd_path, LockFamily::Posix, LockKind::Shared, LockRange::WHOLE)),
            Err(Errno::EBADF)
        );
        assert_eq!(
            run(ovl.try_lock(&fd_ro, LockFamily::Flock, LockKind::Shared, sub_range)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            run(ovl.try_lock(&fd_ro, LockFamily::Posix, LockKind::Exclusive, LockRange::WHOLE)),
            Err(Errno::EBADF)
        );
        assert_eq!(
            run(ovl.try_lock(&fd_wo, LockFamily::Posix, LockKind::Shared, LockRange::WHOLE)),
            Err(Errno::EBADF)
        );

        for f in [fd_path, fd_ro, fd_wo] {
            run(ovl.release(&f)).unwrap();
        }
    }

    // 5. `walk()` stops cleanly at Stop::Symlink, Stop::NotDirectory, Stop::Missing.
    {
        let w1 = run(ovl.walk(
            &rc,
            &root,
            &["wdir".into(), "sym".into(), "after".into()],
        ))
        .unwrap();
        assert_eq!(w1.stop, Some(Stop::Symlink(1)));
        assert_eq!(w1.entries.len(), 2);

        let w2 = run(ovl.walk(
            &rc,
            &root,
            &["wdir".into(), "plain".into(), "child".into()],
        ))
        .unwrap();
        assert_eq!(w2.stop, Some(Stop::NotDirectory(1)));
        assert_eq!(w2.entries.len(), 2);

        let w3 = run(ovl.walk(
            &rc,
            &root,
            &["wdir".into(), "nope".into(), "more".into()],
        ))
        .unwrap();
        assert_eq!(w3.stop, Some(Stop::Missing(1)));
        assert_eq!(w3.entries.len(), 1);
    }

    // 6. `setattr_open`: mismatched OpenRef -> EBADF, size > FILE_MAX -> EFBIG,
    //    RO fd with size: Some(_) -> EINVAL, and size: Some(0) skips lower data copy!
    {
        let fd_a = run(ovl.open(&rc, &ha, &rw)).unwrap();
        let fd_b = run(ovl.open(&rc, &hb, &rw)).unwrap();
        let fd_a_ro = run(ovl.open(&rc, &ha, &ro)).unwrap();

        // Mismatched OpenRef (handle A with open B) -> EBADF.
        assert_eq!(
            run(ovl.setattr_open(
                &rc,
                &ha,
                &fd_b,
                &SetAttr {
                    mode: Some(0o600),
                    ..SetAttr::default()
                },
            )),
            Err(Errno::EBADF)
        );

        // size > FILE_MAX -> EFBIG.
        assert_eq!(
            run(ovl.setattr_open(
                &rc,
                &ha,
                &fd_a,
                &SetAttr {
                    size: Some(FILE_MAX + 1),
                    ..SetAttr::default()
                },
            )),
            Err(Errno::EFBIG)
        );

        // RO fd with size: Some(_) -> EINVAL.
        assert_eq!(
            run(ovl.setattr_open(
                &rc,
                &ha,
                &fd_a_ro,
                &SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                },
            )),
            Err(Errno::EINVAL)
        );

        run(ovl.release(&fd_a)).unwrap();
        run(ovl.release(&fd_b)).unwrap();
        run(ovl.release(&fd_a_ro)).unwrap();

        // `size: Some(0)` on lower-only 32 KiB file skips lower data copy (`read_calls == 0`)!
        let big_h = run(ovl.lookup(&rc, &root, "big_lower")).unwrap().handle;
        lower.read_calls.set(0);
        let trunc_meta = run(ovl.setattr(
            &rc,
            &big_h,
            &SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        ))
        .unwrap();
        assert_eq!(trunc_meta.size, 0);
        assert_eq!(
            lower.read_calls.get(),
            0,
            "setattr(size: Some(0)) on lower file must skip copying lower data!"
        );
        assert!(read_all_handle(&ovl, &big_h).is_empty());
    }
}
