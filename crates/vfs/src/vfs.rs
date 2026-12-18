//! Unified portable VFS coordinator (`Vfs`), process context management, mount/namespace/`chroot`
//! syscalls, and `#!` shebang + `PATH` executable resolver (`docs/architecture/contract.md` §2–§5).

use crate::context::{PathAnchor, SharedFdTable, SharedFsContext};
use crate::memfs::{Clock, MemFs};
use crate::mount::{
    FsType, MountAttachment, MountBacking, MountEntry, MountFlags, MountId, MountPin, MountSlot,
    NamespaceId,
};
use crate::fs::anon_inodes::{
    AnonInodeFile, EpollFd, EventFd, IoUringFd, PidFd, SignalFd, TimerFd,
};
use crate::fs::pipefs::PipeChannel;
use crate::fs::sockfs::SocketTransport;
use crate::fs::KernMounts;
use crate::namespace::MountNamespace;
use crate::procfs::{ProcBridge, ProcCallerInfo, ProcMetaSnapshot, ProcTargetInfo};
use crate::stat::stat as to_abi_stat;
use crate::walk::{
    MagicResolved, ParentResolution, StartAnchor, WalkFlags, WalkResult, ensure_searchable, walk,
    walk_parent,
};
use crate::{
    Access, BoxFuture, Cred, DirEntry, Entry, Fd, FileRef, FileType, Filesystem, Handle, Metadata,
    NodeId, OpenOptions, ReleaseQueue, RenameFlags, Result, SeekFrom, SetAttr, XattrFlags,
};
use abi::Errno;
use abi::contract::{mount_flags, statfs_flags, umount_flags, unshare_flags};
use os_core::inode;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll};

/// Linux `O_CLOEXEC` open flag (`02000000`).
pub const O_CLOEXEC: u32 = 0o2_000_000;

/// Maximum `#!` shebang recursion depth (`MAX_BINPRM_RECURSION = 4` on Linux).
pub const MAX_SHEBANG_DEPTH: usize = 4;
const BINPRM_BUF_SIZE: usize = 256;

/// Result of instantiating a filesystem driver for `mount(2)`.
pub struct MountedFs {
    pub backing: Rc<MountBacking>,
    pub root: Handle,
    pub root_in_fs: String,
}

/// Factory creating new [`MountedFs`] instances for `mount(source, target, fstype, flags, data)`.
pub trait FilesystemFactory {
    fn mount_fs<'a>(
        &'a self,
        cred: &'a Cred,
        fstype: FsType,
        source: &'a str,
        flags: MountFlags,
        data: Option<&'a str>,
    ) -> BoxFuture<'a, MountedFs>;
}

type CustomMounter = Box<dyn Fn(&Cred, &str, MountFlags, Option<&str>) -> Result<MountedFs>>;
type AsyncSystemMounter =
    Rc<dyn Fn(Cred, String, MountFlags, Option<String>) -> BoxFuture<'static, MountedFs>>;

/// Ready-to-use [`FilesystemFactory`] supporting `tmpfs` (with `mode=`, `uid=`, `gid=`, `size=`)
/// out of the box plus pluggable sync/async system mounters and per-user grants (`opfs`, `hostfs`,
/// `helperfs`, `sharefs`, `image`).
pub struct DefaultFilesystemFactory {
    next_id: Cell<u64>,
    clock: Rc<dyn Fn() -> (u64, u32)>,
    system_mounters: RefCell<HashMap<FsType, CustomMounter>>,
    async_system_mounters: RefCell<HashMap<FsType, AsyncSystemMounter>>,
    user_grants: RefCell<HashMap<(u32, FsType, String), CustomMounter>>,
}

impl Default for DefaultFilesystemFactory {
    fn default() -> Self {
        Self::new(Rc::new(|| (0, 0)))
    }
}

impl DefaultFilesystemFactory {
    pub fn new(clock: Rc<dyn Fn() -> (u64, u32)>) -> Self {
        Self {
            next_id: Cell::new(1),
            clock,
            system_mounters: RefCell::new(HashMap::new()),
            async_system_mounters: RefCell::new(HashMap::new()),
            user_grants: RefCell::new(HashMap::new()),
        }
    }

    pub fn register_system_mounter(
        &self,
        fstype: FsType,
        mounter: impl Fn(&Cred, &str, MountFlags, Option<&str>) -> Result<MountedFs> + 'static,
    ) {
        self.system_mounters
            .borrow_mut()
            .insert(fstype, Box::new(mounter));
    }

    /// Register an asynchronous system mounter (e.g. `FsType::Cowfs` opening browser/native
    /// `HeadStore`/`PackStore` volumes or `/dev/loopN` `.cowpack` archives).
    pub fn register_async_system_mounter(
        &self,
        fstype: FsType,
        mounter: impl Fn(Cred, String, MountFlags, Option<String>) -> BoxFuture<'static, MountedFs>
        + 'static,
    ) {
        self.async_system_mounters
            .borrow_mut()
            .insert(fstype, Rc::new(mounter));
    }

    pub fn register_user_grant(
        &self,
        uid: u32,
        fstype: FsType,
        source: impl Into<String>,
        mounter: impl Fn(&Cred, &str, MountFlags, Option<&str>) -> Result<MountedFs> + 'static,
    ) {
        self.user_grants
            .borrow_mut()
            .insert((uid, fstype, source.into()), Box::new(mounter));
    }

    fn make_clock(&self) -> Clock {
        let c = Rc::clone(&self.clock);
        Box::new(move || c())
    }
}

impl FilesystemFactory for DefaultFilesystemFactory {
    fn mount_fs<'a>(
        &'a self,
        cred: &'a Cred,
        fstype: FsType,
        source: &'a str,
        flags: MountFlags,
        data: Option<&'a str>,
    ) -> BoxFuture<'a, MountedFs> {
        Box::pin(async move {
            if cred.identity.id != 0 {
                let grants = self.user_grants.borrow();
                let Some(mounter) = grants.get(&(cred.identity.id, fstype, source.to_string()))
                else {
                    return Err(Errno::EACCES);
                };
                return mounter(cred, source, flags, data);
            }

            let async_mounter = self.async_system_mounters.borrow().get(&fstype).cloned();
            if let Some(mounter) = async_mounter {
                return mounter(
                    cred.clone(),
                    source.to_string(),
                    flags,
                    data.map(str::to_owned),
                )
                .await;
            }

            if let Some(mounter) = self.system_mounters.borrow().get(&fstype) {
                return mounter(cred, source, flags, data);
            }

            match fstype {
                FsType::TmpFs => {
                    let seq = self.next_id.get();
                    self.next_id.set(seq + 1);
                    let fs = Rc::new(MemFs::from_mount_options(
                        crate::FsId(format!("tmpfs:{seq}")),
                        seq,
                        cred,
                        data,
                        self.make_clock(),
                    )?);
                    let root = fs.root();
                    let backing = Rc::new(MountBacking::new(fs, FsType::TmpFs));
                    Ok(MountedFs {
                        backing,
                        root,
                        root_in_fs: "/".to_string(),
                    })
                }
                FsType::RamFs => {
                    let seq = self.next_id.get();
                    self.next_id.set(seq + 1);
                    let fs = Rc::new(MemFs::new(
                        crate::FsId(format!("ramfs:{seq}")),
                        seq,
                        cred.identity.id,
                        cred.identity.group,
                        0o755,
                        self.make_clock(),
                    ));
                    let root = fs.root();
                    let backing = Rc::new(MountBacking::new(fs, FsType::RamFs));
                    Ok(MountedFs {
                        backing,
                        root,
                        root_in_fs: "/".to_string(),
                    })
                }
                FsType::SysFs => {
                    let seq = self.next_id.get();
                    self.next_id.set(seq + 1);
                    let (sec, nsec) = (self.clock)();
                    let fs = Rc::new(crate::fs::sysfs::new_sysfs(
                        crate::FsId(format!("sysfs:{seq}")),
                        crate::Timespec { sec, nsec },
                        crate::fs::sysfs::DefaultSysFsProvider,
                    ));
                    let root = fs.root();
                    let backing = Rc::new(MountBacking::new(fs, FsType::SysFs));
                    Ok(MountedFs {
                        backing,
                        root,
                        root_in_fs: "/".to_string(),
                    })
                }
                FsType::Cgroup2 => {
                    let seq = self.next_id.get();
                    self.next_id.set(seq + 1);
                    let (sec, nsec) = (self.clock)();
                    let fs = Rc::new(crate::fs::cgroupfs::CgroupFs::new(
                        crate::FsId(format!("cgroup2:{seq}")),
                        crate::Timespec { sec, nsec },
                        Rc::new(crate::fs::cgroupfs::InMemoryCgroupBridge::new()),
                    ));
                    let root = fs.root();
                    let backing = Rc::new(MountBacking::new(fs, FsType::Cgroup2));
                    Ok(MountedFs {
                        backing,
                        root,
                        root_in_fs: "/".to_string(),
                    })
                }
                FsType::Mqueue => {
                    let seq = self.next_id.get();
                    self.next_id.set(seq + 1);
                    let (sec, nsec) = (self.clock)();
                    let fs = Rc::new(crate::fs::mqueue::MqueueFs::new(
                        crate::FsId(format!("mqueue:{seq}")),
                        crate::Timespec { sec, nsec },
                    ));
                    let root = fs.root();
                    let backing = Rc::new(MountBacking::new(fs, FsType::Mqueue));
                    Ok(MountedFs {
                        backing,
                        root,
                        root_in_fs: "/".to_string(),
                    })
                }
                FsType::SecurityFs => {
                    let seq = self.next_id.get();
                    self.next_id.set(seq + 1);
                    let (sec, nsec) = (self.clock)();
                    let fs = Rc::new(crate::fs::securityfs::new_securityfs(
                        crate::FsId(format!("securityfs:{seq}")),
                        crate::Timespec { sec, nsec },
                    ));
                    let root = fs.root();
                    let backing = Rc::new(MountBacking::new(fs, FsType::SecurityFs));
                    Ok(MountedFs {
                        backing,
                        root,
                        root_in_fs: "/".to_string(),
                    })
                }
                FsType::DebugFs => {
                    let seq = self.next_id.get();
                    self.next_id.set(seq + 1);
                    let (sec, nsec) = (self.clock)();
                    let fs = Rc::new(crate::fs::debugfs::new_debugfs(
                        crate::FsId(format!("debugfs:{seq}")),
                        crate::Timespec { sec, nsec },
                        None,
                    ));
                    let root = fs.root();
                    let backing = Rc::new(MountBacking::new(fs, FsType::DebugFs));
                    Ok(MountedFs {
                        backing,
                        root,
                        root_in_fs: "/".to_string(),
                    })
                }
                FsType::Cowfs => {
                    crate::vblk::CowfsMountOptions::parse(data)?;
                    if crate::vblk::is_non_block_tree_source(source) {
                        return Err(Errno::ENOTBLK);
                    }
                    Err(Errno::ENODEV)
                }
                _ => Err(Errno::ENODEV),
            }
        })
    }
}

/// Resolved executable image and rewritten `argv` returned by [`Vfs::resolve_exec`].
pub struct ResolvedExec {
    pub file: FileRef,
    pub pin: MountPin,
    pub entry: Entry,
    pub argv: Vec<String>,
    pub resolved_path: String,
    pub nosuid: bool,
    pub header: Vec<u8>,
}

pub type ProcSnapshotHook = Rc<dyn Fn(u32) -> Option<ProcMetaSnapshot>>;
pub type ProcListHook = Rc<dyn Fn() -> Vec<u32>>;
pub type ProcThreadsHook = Rc<dyn Fn(u32) -> Vec<u32>>;
pub type UptimeHook = Rc<dyn Fn() -> u64>;
pub type CmdlineHook = Rc<dyn Fn() -> String>;

/// Pluggable local cgroup v2 `io.max` pacing and `io.stat` accounting hook invoked once at the
/// VFS read/write boundary, strictly attributed to the submitting task `pid` (never double-charged
/// across stacked `OverlayFs`/`dm-crypt`/partition/`CowFs` layers).
pub trait VfsIoHook {
    fn pace_io<'a>(
        &'a self,
        pid: u32,
        dev_key: &'a str,
        is_write: bool,
        bytes: u64,
        nonblock: bool,
    ) -> BoxFuture<'a, ()>;

    fn record_io(&self, pid: u32, dev_key: &str, is_write: bool, bytes: u64);
}

fn io_device_key_for_file(file: &FileRef) -> Option<String> {
    if file.is_pseudo() || file.file_type() == Some(FileType::CharDevice) {
        return None;
    }
    let pin = file.mount_pin()?;
    match pin.fstype() {
        FsType::Proc
        | FsType::SysFs
        | FsType::Cgroup2
        | FsType::SecurityFs
        | FsType::DebugFs
        | FsType::Mqueue
        | FsType::DevTmpFs
        | FsType::PipeFs
        | FsType::SockFs
        | FsType::NsFs
        | FsType::AnonInodeFs => return None,
        _ => {}
    }
    let fs_id = pin.fs().id();
    let raw = fs_id.0.as_str();
    if let Some(rest) = raw.strip_prefix("vd") {
        if let Some((disk_s, part_s)) = rest.split_once('p') {
            if let (Ok(disk), Ok(part)) = (disk_s.parse::<u32>(), part_s.parse::<u32>()) {
                return Some(format!("254:{}", disk.saturating_mul(129).saturating_add(part)));
            }
        } else if let Ok(disk) = rest.parse::<u32>() {
            return Some(format!("254:{}", disk.saturating_mul(129)));
        }
    }
    if let Some(rest) = raw.strip_prefix("dm-")
        && let Ok(minor) = rest.parse::<u32>()
    {
        return Some(format!("253:{minor}"));
    }
    if pin.fstype() == FsType::Cowfs {
        let base = raw.split(['#', '@']).next().unwrap_or(raw);
        if matches!(base, "cowfs:root" | "root" | "vd0" | "rootfs") {
            return Some("254:0".to_string());
        }
        return Some(format!(
            "254:{}",
            crate::mount::minor_for_fs_id(&crate::FsId(base.to_string()))
        ));
    }
    Some(format!("0:{}", crate::mount::minor_for_fs_id(fs_id)))
}

pub struct ProcessCtx {
    pub pid: u32,
    pub ppid: u32,
    pub cred: Cred,
    pub mnt_ns: Rc<RefCell<MountNamespace>>,
    pub fs_ctx: SharedFsContext,
    pub fds: SharedFdTable,
    pub snapshot: Option<ProcMetaSnapshot>,
}

struct VfsInner {
    instance_id: String,
    next_mount_id: Cell<u64>,
    next_ns_id: Cell<u64>,
    active_pid: Cell<Option<u32>>,
    releases: ReleaseQueue,
    kern_mounts: KernMounts,
    factory: Rc<dyn FilesystemFactory>,
    system_ns: Rc<RefCell<MountNamespace>>,
    namespaces: RefCell<HashMap<NamespaceId, Weak<RefCell<MountNamespace>>>>,
    processes: RefCell<BTreeMap<u32, ProcessCtx>>,
    proc_snapshot: RefCell<Option<ProcSnapshotHook>>,
    proc_list: RefCell<Option<ProcListHook>>,
    proc_threads: RefCell<Option<ProcThreadsHook>>,
    uptime_clock: RefCell<Option<UptimeHook>>,
    cmdline: RefCell<Option<CmdlineHook>>,
    io_hook: RefCell<Option<Rc<dyn VfsIoHook>>>,
    volatile_overlay_allowed: Cell<bool>,
}

impl VfsInner {
    fn alloc_mount_id(&self) -> MountId {
        let id = self.next_mount_id.get();
        self.next_mount_id.set(id + 1);
        MountId(id)
    }

    fn alloc_ns_id(&self) -> NamespaceId {
        let id = self.next_ns_id.get();
        self.next_ns_id.set(id + 1);
        NamespaceId(id)
    }

    fn register_namespace(&self, ns: &Rc<RefCell<MountNamespace>>) {
        let id = ns.borrow().id();
        let mut map = self.namespaces.borrow_mut();
        map.retain(|_, w| w.strong_count() > 0);
        map.insert(id, Rc::downgrade(ns));
    }
}

impl ProcBridge for VfsInner {
    fn instance_id(&self) -> String {
        self.instance_id.clone()
    }

    fn current_caller(&self) -> Option<ProcCallerInfo> {
        let pid = self.active_pid.get()?;
        let procs = self.processes.borrow();
        let proc_ctx = procs.get(&pid)?;
        let root = proc_ctx.fs_ctx.borrow().root.clone();
        let ns_root = proc_ctx.mnt_ns.borrow().root_anchor();
        let is_at_ns_root = root.same_anchor(&ns_root);
        Some(ProcCallerInfo {
            pid,
            root,
            is_at_ns_root,
        })
    }

    fn local_pids(&self) -> Vec<u32> {
        let mut pids: std::collections::BTreeSet<u32> =
            self.processes.borrow().keys().copied().collect();
        if let Some(list) = self.proc_list.borrow().as_ref() {
            pids.extend(list());
        }
        pids.into_iter().collect()
    }

    fn process_info(&self, pid: u32) -> Option<ProcTargetInfo> {
        let snapshot_hook = self.proc_snapshot.borrow().clone();
        let hook_snap = snapshot_hook.as_ref().and_then(|hook| hook(pid));
        let procs = self.processes.borrow();
        if let Some(p) = procs.get(&pid) {
            let ctx = p.fs_ctx.borrow();
            let snapshot = hook_snap.or_else(|| p.snapshot.clone());
            return Some(ProcTargetInfo {
                pid: p.pid,
                uid: p.cred.identity.id,
                gid: p.cred.identity.group,
                mnt_ns: Rc::clone(&p.mnt_ns),
                root: ctx.root.clone(),
                cwd: ctx.cwd.clone(),
                fds: p.fds.clone(),
                snapshot,
            });
        }
        // Zombies (or processes in `LocalProcessTable` whose VFS FDs/mount pins were already
        // released on exit) still render `/proc/<pid>/{status,stat,cmdline,cgroup}` until reaped.
        let snap = hook_snap?;
        let sys_root = self.system_ns.borrow().root_anchor();
        Some(ProcTargetInfo {
            pid,
            uid: snap.uid,
            gid: snap.gid,
            mnt_ns: Rc::clone(&self.system_ns),
            root: sys_root.clone(),
            cwd: sys_root,
            fds: SharedFdTable::new(),
            snapshot: Some(snap),
        })
    }

    fn namespace_by_id(&self, id: NamespaceId) -> Option<Rc<RefCell<MountNamespace>>> {
        if self.system_ns.borrow().id() == id {
            return Some(Rc::clone(&self.system_ns));
        }
        self.namespaces.borrow().get(&id).and_then(Weak::upgrade)
    }

    fn uptime_secs(&self) -> u64 {
        self.uptime_clock
            .borrow()
            .as_ref()
            .map_or(0, |clock| clock())
    }

    fn thread_ids(&self, pid: u32) -> Vec<u32> {
        if let Some(hook) = self.proc_threads.borrow().as_ref() {
            let tids = hook(pid);
            if !tids.is_empty() {
                return tids;
            }
        }
        vec![pid]
    }

    fn cmdline(&self) -> String {
        self.cmdline
            .borrow()
            .as_ref()
            .map_or_else(String::new, |hook| hook())
    }
}

struct WithCallerPid<'a, F> {
    active_pid: &'a Cell<Option<u32>>,
    pid: u32,
    fut: Pin<Box<F>>,
}

struct ActivePidGuard<'a> {
    cell: &'a Cell<Option<u32>>,
    prev: Option<u32>,
}

impl Drop for ActivePidGuard<'_> {
    fn drop(&mut self) {
        self.cell.set(self.prev);
    }
}

impl<F: Future> Future for WithCallerPid<'_, F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let prev = self.active_pid.replace(Some(self.pid));
        let _guard = ActivePidGuard {
            cell: self.active_pid,
            prev,
        };
        self.fut.as_mut().poll(cx)
    }
}

/// Instance-level VFS coordinator.
#[derive(Clone)]
pub struct Vfs {
    inner: Rc<VfsInner>,
}

#[derive(Clone)]
struct SubmountSpec {
    original_id: MountId,
    parent_id: MountId,
    mountpoint: Handle,
    mp_parent_node: Option<NodeId>,
    mp_parent_handle: Option<Handle>,
    mp_name: Option<String>,
    backing: Rc<MountBacking>,
    root: Handle,
    root_open: FileRef,
    root_in_fs: String,
    source: String,
    flags: MountFlags,
    locked_flags: u64,
    owner_uid: Option<u32>,
    allow_other: bool,
}

#[derive(Clone, Copy)]
enum MoveSourceExpectation {
    Any,
    RootOnly(Option<MountId>),
    Exact(MountId),
}

impl Vfs {
    /// Boot a new [`Vfs`] instance with `root_backing` mounted at `"/"` in `system_ns` (`NamespaceId(1)`),
    /// and register PID 1 (`Cred::root()`).
    pub async fn boot(
        instance_id: impl Into<String>,
        root_backing: Rc<MountBacking>,
        root_source: impl Into<String>,
        factory: Rc<dyn FilesystemFactory>,
    ) -> Result<Self> {
        let releases = ReleaseQueue::new();
        let root_cred = Cred::root();
        let root_handle = root_backing.fs.root();
        let mut path_opts = OpenOptions::new();
        path_opts.path(true);
        let root_open_ref = root_backing
            .fs
            .open(&root_cred, &root_handle, &path_opts)
            .await?;
        let root_open = FileRef::new_with_provider(
            Rc::clone(&root_backing.fs),
            Rc::clone(&root_backing.provider),
            None,
            root_open_ref,
            root_handle.clone(),
            root_cred.clone(),
            &path_opts,
            &releases,
        );

        let ns_id = NamespaceId(1);
        let root_slot = MountSlot::new(
            MountId(1),
            ns_id,
            root_handle.node,
            root_backing,
            MountFlags::default(),
            0,
            None,
        );
        let root_entry = MountEntry {
            slot: root_slot,
            parent: None,
            root: root_handle,
            root_open,
            root_in_fs: "/".to_string(),
            source: root_source.into(),
        };
        let system_ns = Rc::new(RefCell::new(MountNamespace::new(ns_id, root_entry)));
        let init_anchor = system_ns.borrow().root_anchor();
        let init_ctx = SharedFsContext::new(
            init_anchor.clone(),
            init_anchor,
            os_core::permissions::UMASK,
        );
        let mut processes = BTreeMap::new();
        processes.insert(
            1,
            ProcessCtx {
                pid: 1,
                ppid: 0,
                cred: root_cred,
                mnt_ns: Rc::clone(&system_ns),
                fs_ctx: init_ctx,
                fds: SharedFdTable::new(),
                snapshot: None,
            },
        );
        let mut namespaces = HashMap::new();
        namespaces.insert(ns_id, Rc::downgrade(&system_ns));

        let kern_mounts = KernMounts::new(Rc::new(|| (0, 0)));
        Ok(Self {
            inner: Rc::new(VfsInner {
                instance_id: instance_id.into(),
                next_mount_id: Cell::new(2),
                next_ns_id: Cell::new(2),
                active_pid: Cell::new(None),
                releases,
                kern_mounts,
                factory,
                system_ns,
                namespaces: RefCell::new(namespaces),
                processes: RefCell::new(processes),
                proc_snapshot: RefCell::new(None),
                proc_list: RefCell::new(None),
                proc_threads: RefCell::new(None),
                uptime_clock: RefCell::new(None),
                cmdline: RefCell::new(None),
                io_hook: RefCell::new(None),
                volatile_overlay_allowed: Cell::new(false),
            }),
        })
    }

    /// Configure whether `mount -t overlay` may attach a writable volatile `upperdir=`/`workdir=`.
    /// Defaults to `false` (fail-closed `EROFS` on non-volatile boots per Phase 4 / `R2-B5`).
    pub fn set_volatile_overlay_allowed(&self, allowed: bool) {
        self.inner.volatile_overlay_allowed.set(allowed);
    }

    /// Install a local cgroup v2 `io.max` pacing and `io.stat` accounting hook on VFS reads/writes.
    pub fn set_io_hook(&self, hook: Rc<dyn VfsIoHook>) {
        *self.inner.io_hook.borrow_mut() = Some(hook);
    }

    /// Return `(dev_key, nonblock)` for a process's open file descriptor when it targets a
    /// paceable non-pseudo filesystem/device, or `None` for pseudo/virtual/char files.
    pub fn io_device_for_fd(&self, pid: u32, fd: Fd) -> Result<Option<(String, bool)>> {
        let (_, _, _, fds) = self.snapshot_proc(pid)?;
        let file = fds.borrow().get(fd)?;
        Ok(io_device_key_for_file(&file).map(|dev| (dev, file.is_nonblock())))
    }

    /// Returns `true` when writable volatile `overlay` mounts (`upperdir=`) are permitted.
    pub fn volatile_overlay_allowed(&self) -> bool {
        self.inner.volatile_overlay_allowed.get()
    }

    /// Resolve `target` strictly without following intermediate or terminal symlinks and return
    /// its canonical absolute path relative to the caller's mount namespace root (`R2-B5`).
    pub async fn resolve_canonical_mount_target(&self, pid: u32, target: &str) -> Result<String> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let (dst_pin, dst_entry, dst_last_step) = self
                .walk_mount_target_no_symlinks(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    &StartAnchor::AtFdCwd,
                    target,
                    false,
                    false,
                )
                .await?;
            let dst_last_step = self
                .resolve_fallback_last_step(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    &StartAnchor::AtFdCwd,
                    target,
                    &dst_pin,
                    &dst_entry,
                    dst_last_step,
                )
                .await;
            let ns_root = ns.borrow().root_anchor();
            self.canonical_mount_target_path(
                &cred,
                &ns,
                &ns_root,
                &dst_pin,
                &dst_entry,
                &dst_last_step,
            )
            .await
        })
        .await
    }

    async fn canonical_mount_target_path(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        root_anchor: &PathAnchor,
        dst_pin: &MountPin,
        dst_entry: &Entry,
        dst_last_step: &Option<(MountPin, Handle, String)>,
    ) -> Result<String> {
        if dst_entry.metadata.is_dir() {
            return self
                .canonical_path_to_root(
                    cred,
                    ns,
                    root_anchor,
                    dst_pin.clone(),
                    dst_entry.handle.clone(),
                )
                .await;
        }
        let (parent_pin, parent_handle, leaf_name) = dst_last_step.as_ref().ok_or(Errno::ENOENT)?;
        let parent_path = self
            .canonical_path_to_root(
                cred,
                ns,
                root_anchor,
                parent_pin.clone(),
                parent_handle.clone(),
            )
            .await?;
        if parent_path == "/" {
            Ok(format!("/{leaf_name}"))
        } else {
            Ok(format!("{parent_path}/{leaf_name}"))
        }
    }

    /// Reject non-overlay mounts that directly overwrite or shadow immutable system base paths
    /// (`R2-B5` / `R3-B1`), while preserving Stage 1 `/sysroot` and `/usr` setup prior to `switch_root`.
    fn check_non_overlay_mount_target_policy(
        ns: &Rc<RefCell<MountNamespace>>,
        effective_target: &str,
        dst_pin: &MountPin,
        dst_entry: &Entry,
        allow_stage1_root_move: bool,
    ) -> Result<()> {
        if crate::overlayfs::is_locked_base_mount_target(effective_target)
            || dst_pin.fs().is_locked_base_handle(&dst_entry.handle)
        {
            return Err(Errno::EPERM);
        }
        let is_switched = ns.borrow().is_root_switched();
        if allow_stage1_root_move && !is_switched && effective_target == "/" {
            return Ok(());
        }
        if !is_switched
            && matches!(effective_target, "/sysroot" | "/sysroot/usr" | "/usr")
        {
            return Ok(());
        }
        if crate::overlayfs::target_shadows_locked_base_path(effective_target)
            || !dst_pin
                .fs()
                .locked_base_paths_under(&dst_entry.handle)
                .is_empty()
        {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    pub fn instance_id(&self) -> &str {
        &self.inner.instance_id
    }

    pub fn system_namespace(&self) -> Rc<RefCell<MountNamespace>> {
        Rc::clone(&self.inner.system_ns)
    }

    pub fn releases(&self) -> &ReleaseQueue {
        &self.inner.releases
    }

    /// Kernel-internal (`kern_mount`) pseudo-filesystems (`pipefs`, `sockfs`, `nsfs`, `anon_inodefs`).
    pub fn kern_mounts(&self) -> &KernMounts {
        &self.inner.kern_mounts
    }

    /// Allocate a POSIX pipe pair `(read_fd, write_fd)` in `pid`'s `FdTable` backed by internal
    /// `pipefs` (`PIPEFS_MAGIC`, shared `(st_dev, st_ino)`, `S_IFIFO`), matching Linux `pipe2(2)`.
    pub fn pipe(&self, pid: u32, cloexec: bool, nonblock: bool) -> Result<(Fd, Fd)> {
        self.pipe_with_channel(pid, PipeChannel::new(), cloexec, nonblock)
    }

    /// Allocate a `pipefs`-backed pipe pair `(read_fd, write_fd)` attached to a custom
    /// [`PipeChannel`] (e.g. carrying a browser `SockArena` fast-path slot).
    pub fn pipe_with_channel(
        &self,
        pid: u32,
        channel: Rc<PipeChannel>,
        cloexec: bool,
        nonblock: bool,
    ) -> Result<(Fd, Fd)> {
        let (cred, _, _, fds) = self.snapshot_proc(pid)?;
        let (r_file, w_file) = FileRef::new_pipe_pair(
            Rc::clone(&self.inner.kern_mounts.pipefs),
            channel,
            cred,
            nonblock,
            &self.inner.releases,
        );
        let mut tbl = fds.borrow_mut();
        let rfd = tbl.insert(r_file, cloexec)?;
        match tbl.insert(w_file, cloexec) {
            Ok(wfd) => Ok((rfd, wfd)),
            Err(e) => {
                let _ = tbl.take(rfd);
                Err(e)
            }
        }
    }

    /// Allocate a socket descriptor in `pid`'s `FdTable` backed by internal `sockfs`
    /// (`SOCKFS_MAGIC`, `S_IFSOCK`, `socket:[<ino>]`), matching Linux `sock_alloc_file`.
    pub fn alloc_socket_fd(
        &self,
        pid: u32,
        transport: SocketTransport,
        cloexec: bool,
        nonblock: bool,
    ) -> Result<Fd> {
        let (cred, _, _, fds) = self.snapshot_proc(pid)?;
        let file = FileRef::new_socket(
            Rc::clone(&self.inner.kern_mounts.sockfs),
            transport,
            cred,
            nonblock,
            &self.inner.releases,
        );
        fds.borrow_mut().insert(file, cloexec)
    }

    /// Allocate an anonymous kernel inode descriptor in `pid`'s `FdTable` backed by internal
    /// `anon_inodefs` (`ANON_INODE_FS_MAGIC`, `anon_inode:<label>`).
    pub fn alloc_anon_inode_fd(
        &self,
        pid: u32,
        anon: AnonInodeFile,
        access: Access,
        cloexec: bool,
        nonblock: bool,
    ) -> Result<Fd> {
        let (cred, _, _, fds) = self.snapshot_proc(pid)?;
        let file = FileRef::new_anon_inode(
            Rc::clone(&self.inner.kern_mounts.anon_inodefs),
            anon,
            access,
            cred,
            nonblock,
            &self.inner.releases,
        );
        fds.borrow_mut().insert(file, cloexec)
    }

    /// Create an `anon_inodefs`-backed Linux `eventfd(2)` descriptor (`anon_inode:[eventfd]`).
    pub fn eventfd(
        &self,
        pid: u32,
        initval: u64,
        semaphore: bool,
        cloexec: bool,
        nonblock: bool,
    ) -> Result<(Fd, Rc<EventFd>)> {
        let ev = EventFd::new(initval, semaphore);
        let fd = self.alloc_anon_inode_fd(
            pid,
            Rc::clone(&ev).into_file(),
            Access::ReadWrite,
            cloexec,
            nonblock,
        )?;
        Ok((fd, ev))
    }

    /// Create an `anon_inodefs`-backed Linux `timerfd_create(2)` descriptor (`anon_inode:[timerfd]`).
    pub fn timerfd(
        &self,
        pid: u32,
        clock_id: u32,
        now_ns: Rc<dyn Fn() -> u64>,
        cloexec: bool,
        nonblock: bool,
    ) -> Result<(Fd, Rc<TimerFd>)> {
        let tfd = TimerFd::new(clock_id, now_ns);
        let fd = self.alloc_anon_inode_fd(
            pid,
            Rc::clone(&tfd).into_file(),
            Access::Read,
            cloexec,
            nonblock,
        )?;
        Ok((fd, tfd))
    }

    /// Create an `anon_inodefs`-backed Linux `signalfd(2)` descriptor (`anon_inode:[signalfd]`).
    pub fn signalfd(
        &self,
        pid: u32,
        mask: u64,
        cloexec: bool,
        nonblock: bool,
    ) -> Result<(Fd, Rc<SignalFd>)> {
        let sfd = SignalFd::new(mask);
        let fd = self.alloc_anon_inode_fd(
            pid,
            Rc::clone(&sfd).into_file(),
            Access::Read,
            cloexec,
            nonblock,
        )?;
        Ok((fd, sfd))
    }

    /// Create an `anon_inodefs`-backed Linux `epoll_create1(2)` descriptor (`anon_inode:[eventpoll]`).
    pub fn epoll_create(&self, pid: u32, cloexec: bool) -> Result<(Fd, Rc<EpollFd>)> {
        let ep = EpollFd::new();
        let fd = self.alloc_anon_inode_fd(
            pid,
            Rc::clone(&ep).into_file(),
            Access::ReadWrite,
            cloexec,
            false,
        )?;
        Ok((fd, ep))
    }

    /// Create an `anon_inodefs`-backed Linux `pidfd_open(2)` descriptor (`anon_inode:[pidfd]`).
    pub fn pidfd_open(
        &self,
        pid: u32,
        target_pid: u32,
        cloexec: bool,
        nonblock: bool,
    ) -> Result<(Fd, Rc<PidFd>)> {
        if target_pid == 0 {
            return Err(Errno::EINVAL);
        }
        let pfd = PidFd::new(target_pid);
        let fd = self.alloc_anon_inode_fd(
            pid,
            Rc::clone(&pfd).into_file(),
            Access::Read,
            cloexec,
            nonblock,
        )?;
        Ok((fd, pfd))
    }

    /// Create an `anon_inodefs`-backed Linux `io_uring` descriptor (`anon_inode:[io_uring]`).
    pub fn io_uring_fd(
        &self,
        pid: u32,
        ring_id: u64,
        on_close: Option<Rc<dyn Fn(u64)>>,
    ) -> Result<(Fd, Rc<IoUringFd>)> {
        let ufd = IoUringFd::new(ring_id, on_close);
        let fd = self.alloc_anon_inode_fd(
            pid,
            Rc::clone(&ufd).into_file(),
            Access::ReadWrite,
            true,
            false,
        )?;
        Ok((fd, ufd))
    }

    pub fn proc_bridge(&self) -> Weak<dyn ProcBridge> {
        let rc: Rc<dyn ProcBridge> = self.inner.clone();
        Rc::downgrade(&rc)
    }

    /// Install a dynamic metadata snapshot hook (e.g., querying `LocalProcessTable`) so `/proc`
    /// renders process metadata 100% locally with `hidepid=invisible`.
    pub fn set_proc_snapshot_hook(&self, hook: ProcSnapshotHook) {
        *self.inner.proc_snapshot.borrow_mut() = Some(hook);
    }

    /// Install a dynamic PID listing hook (e.g., querying `LocalProcessTable`) so `/proc`
    /// enumerates live and zombie processes 100% locally.
    pub fn set_proc_list_hook(&self, hook: ProcListHook) {
        *self.inner.proc_list.borrow_mut() = Some(hook);
    }

    /// Install a dynamic thread-list hook (`tgid -> live TIDs`) for `/proc/<pid>/task` and `Threads:`.
    pub fn set_proc_threads_hook(&self, hook: ProcThreadsHook) {
        *self.inner.proc_threads.borrow_mut() = Some(hook);
    }

    /// Install an instance uptime clock (seconds since boot) for local `/proc/uptime` rendering.
    pub fn set_uptime_hook(&self, hook: UptimeHook) {
        *self.inner.uptime_clock.borrow_mut() = Some(hook);
    }

    /// Install a dynamic kernel command-line hook for `/proc/cmdline` rendering.
    pub fn set_cmdline_hook(&self, hook: CmdlineHook) {
        *self.inner.cmdline.borrow_mut() = Some(hook);
    }

    /// Set a static kernel command line rendered at `/proc/cmdline`.
    pub fn set_cmdline(&self, cmdline: impl Into<String>) {
        let line = cmdline.into();
        self.set_cmdline_hook(Rc::new(move || line.clone()));
    }

    /// Attach or update a static `ProcMetaSnapshot` on a specific process context.
    pub fn set_process_snapshot(&self, pid: u32, snapshot: Option<ProcMetaSnapshot>) -> Result<()> {
        let mut procs = self.inner.processes.borrow_mut();
        let proc_ctx = procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        proc_ctx.snapshot = snapshot;
        Ok(())
    }

    /// Mint a private clone of `ns` (used by login session creation and `CLONE_NEWNS`).
    pub fn clone_namespace(
        &self,
        ns: &Rc<RefCell<MountNamespace>>,
    ) -> (Rc<RefCell<MountNamespace>>, HashMap<MountId, Rc<MountSlot>>) {
        let new_ns_id = self.inner.alloc_ns_id();
        let (cloned, map) = ns
            .borrow()
            .clone_private(new_ns_id, || self.inner.alloc_mount_id());
        let rc = Rc::new(RefCell::new(cloned));
        self.inner.register_namespace(&rc);
        (rc, map)
    }

    /// Spawn/register a new top-level process in `Vfs` (defaulting to `system_ns` and its `"/"`).
    pub fn spawn_process(
        &self,
        pid: u32,
        ppid: u32,
        cred: Cred,
        mnt_ns: Option<Rc<RefCell<MountNamespace>>>,
        root: Option<PathAnchor>,
        cwd: Option<PathAnchor>,
    ) -> Result<()> {
        let mut procs = self.inner.processes.borrow_mut();
        if procs.contains_key(&pid) {
            return Err(Errno::EEXIST);
        }
        let ns = mnt_ns.unwrap_or_else(|| Rc::clone(&self.inner.system_ns));
        self.inner.register_namespace(&ns);
        let default_anchor = ns.borrow().root_anchor();
        let root_anchor = root.unwrap_or_else(|| default_anchor.clone());
        let cwd_anchor = cwd.unwrap_or(default_anchor);
        let umask = cred.umask;
        procs.insert(
            pid,
            ProcessCtx {
                pid,
                ppid,
                cred,
                mnt_ns: ns,
                fs_ctx: SharedFsContext::new(root_anchor, cwd_anchor, umask),
                fds: SharedFdTable::new(),
                snapshot: None,
            },
        );
        Ok(())
    }

    /// Fork `parent_pid` into `child_pid` honoring `CLONE_FS`, `CLONE_FILES`, and `CLONE_NEWNS`.
    pub fn fork_process(&self, parent_pid: u32, child_pid: u32, clone_flags: u32) -> Result<()> {
        let clean = unshare_flags::accepted_unshare(clone_flags)?;
        if clean & unshare_flags::CLONE_NEWNS != 0 && clean & unshare_flags::CLONE_FS != 0 {
            // Linux `clone(2)`: `CLONE_NEWNS` and `CLONE_FS` cannot be specified together.
            return Err(Errno::EINVAL);
        }
        let mut procs = self.inner.processes.borrow_mut();
        if procs.contains_key(&child_pid) {
            return Err(Errno::EEXIST);
        }
        let parent = procs.get(&parent_pid).ok_or(Errno::ESRCH)?;
        if clean & unshare_flags::CLONE_NEWNS != 0 && parent.cred.identity.id != 0 {
            return Err(Errno::EPERM);
        }

        let share_fs = clean & unshare_flags::CLONE_FS != 0;
        let share_files = clean & unshare_flags::CLONE_FILES != 0;
        let cred = parent.cred.clone();
        let fs_ctx = parent.fs_ctx.fork_clone(share_fs);
        let fds = parent.fds.fork_clone(share_files);
        let mnt_ns = if clean & unshare_flags::CLONE_NEWNS != 0 {
            let (new_ns, map) = self.clone_namespace(&parent.mnt_ns);
            let pin_map: HashMap<MountId, MountPin> =
                map.into_iter().map(|(k, slot)| (k, slot.pin())).collect();
            {
                let mut ctx = fs_ctx.borrow_mut();
                ctx.root.remap_pin(&pin_map);
                ctx.cwd.remap_pin(&pin_map);
            }
            new_ns
        } else {
            Rc::clone(&parent.mnt_ns)
        };

        procs.insert(
            child_pid,
            ProcessCtx {
                pid: child_pid,
                ppid: parent_pid,
                cred,
                mnt_ns,
                fs_ctx,
                fds,
                snapshot: None,
            },
        );
        Ok(())
    }

    /// `execve` preservation: unshares `CLONE_FS` and `CLONE_FILES` if shared, keeps `mnt_ns`,
    /// `root`, `cwd`, and `umask` intact, and closes `FD_CLOEXEC` descriptors.
    pub async fn exec_preserve(&self, pid: u32) -> Result<()> {
        let (caller_uid, fds) = {
            let mut procs = self.inner.processes.borrow_mut();
            let proc_ctx = procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            proc_ctx.fs_ctx.unshare();
            proc_ctx.fds.unshare();
            (proc_ctx.cred.identity.id, proc_ctx.fds.clone())
        };
        fds.close_on_exec().await;
        let _ = self.inner.releases.flush_scoped(caller_uid, &[]).await;
        Ok(())
    }

    pub fn set_cred(&self, pid: u32, cred: Cred) -> Result<()> {
        let mut procs = self.inner.processes.borrow_mut();
        let proc_ctx = procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        proc_ctx.cred = cred;
        Ok(())
    }

    pub fn set_umask(&self, pid: u32, umask: u16) -> Result<u16> {
        let mut procs = self.inner.processes.borrow_mut();
        let proc_ctx = procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        let masked = umask & 0o777;
        proc_ctx.cred.umask = masked;
        let prev = {
            let mut ctx = proc_ctx.fs_ctx.borrow_mut();
            let old = ctx.umask;
            ctx.umask = masked;
            old
        };
        Ok(prev)
    }

    pub async fn exit_process(&self, pid: u32) -> Result<()> {
        let removed = self.inner.processes.borrow_mut().remove(&pid);
        let Some(proc_ctx) = removed else {
            return Err(Errno::ESRCH);
        };
        let caller_uid = proc_ctx.cred.identity.id;
        let mut providers = Vec::new();
        {
            let ctx = proc_ctx.fs_ctx.borrow();
            providers.push(Rc::as_ptr(ctx.root.pin.provider()));
            providers.push(Rc::as_ptr(ctx.cwd.pin.provider()));
        }
        if !proc_ctx.fds.is_shared() {
            proc_ctx.fds.close_all().await;
        }
        drop(proc_ctx);
        let _ = self
            .inner
            .releases
            .flush_scoped(caller_uid, &providers)
            .await;
        Ok(())
    }

    /// Retire and drop all non-system mount namespaces and detach all non-PID-1 process handles,
    /// leaving `system_ns` and PID 1 intact (Stage 2 `soft-reboot` cutover primitive).
    ///
    /// Returns the number of live non-system mount namespaces retired.
    pub fn retire_non_system_namespaces(&self) -> usize {
        let sys_ns_id = self.inner.system_ns.borrow().id();

        let mut doomed_ns: BTreeMap<NamespaceId, Rc<RefCell<MountNamespace>>> = BTreeMap::new();
        {
            let map = self.inner.namespaces.borrow();
            for (&id, weak) in map.iter() {
                if id != sys_ns_id
                    && let Some(rc) = weak.upgrade()
                {
                    doomed_ns.insert(id, rc);
                }
            }
        }

        let removed_procs: Vec<ProcessCtx> = {
            let mut procs = self.inner.processes.borrow_mut();
            if let Some(p1) = procs.get_mut(&1) {
                p1.fs_ctx.unshare();
                p1.fds.unshare();
                if !Rc::ptr_eq(&p1.mnt_ns, &self.inner.system_ns) {
                    let p1_ns_id = p1.mnt_ns.borrow().id();
                    if p1_ns_id != sys_ns_id {
                        doomed_ns.insert(p1_ns_id, Rc::clone(&p1.mnt_ns));
                    }
                    p1.mnt_ns = Rc::clone(&self.inner.system_ns);
                    let sys_root = self.inner.system_ns.borrow().root_anchor();
                    let mut ctx = p1.fs_ctx.borrow_mut();
                    ctx.root = sys_root.clone();
                    ctx.cwd = sys_root;
                }
            }
            let non_init_pids: Vec<u32> = procs.keys().copied().filter(|&pid| pid != 1).collect();
            let mut removed = Vec::with_capacity(non_init_pids.len());
            for pid in non_init_pids {
                if let Some(p) = procs.remove(&pid) {
                    let ns_id = p.mnt_ns.borrow().id();
                    if ns_id != sys_ns_id {
                        doomed_ns
                            .entry(ns_id)
                            .or_insert_with(|| Rc::clone(&p.mnt_ns));
                    }
                    removed.push(p);
                }
            }
            removed
        };

        // Drop non-PID-1 process handles first so MountPins and FdTables release before
        // retired namespaces tear down their MountEntries and MountBackings.
        drop(removed_procs);

        let retired = doomed_ns.len();
        for ns in doomed_ns.into_values() {
            ns.borrow_mut().retire_all_mounts();
        }
        {
            let mut map = self.inner.namespaces.borrow_mut();
            map.retain(|&id, _| id == sys_ns_id);
            map.entry(sys_ns_id)
                .or_insert_with(|| Rc::downgrade(&self.inner.system_ns));
        }
        retired
    }

    /// Close all open file descriptors `fd > 2` on `pid` (preserving stdin/stdout/stderr `0..=2`)
    /// and flush `self.releases()` so no old-root open file descriptions survive soft-reboot cutover.
    pub async fn close_non_stdio_fds(&self, pid: u32) -> Result<usize> {
        let fds = {
            let mut procs = self.inner.processes.borrow_mut();
            let proc_ctx = procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            proc_ctx.fds.unshare();
            proc_ctx.fds.clone()
        };
        let doomed: Vec<FileRef> = {
            let mut tbl = fds.borrow_mut();
            let high_fds: Vec<Fd> = tbl.fds().filter(|&fd| fd > 2).collect();
            let mut taken = Vec::with_capacity(high_fds.len());
            for fd in high_fds {
                if let Ok(file) = tbl.take(fd) {
                    taken.push(file);
                }
            }
            taken
        };
        let closed = doomed.len();
        for file in doomed {
            let _ = file.close().await;
        }
        let _ = self.inner.releases.flush().await;
        Ok(closed)
    }

    /// A host service grant applies only to a direct child with an unrestricted inherited root.
    pub fn check_service_child(&self, parent: u32, child: u32) -> Result<()> {
        let processes = self.inner.processes.borrow();
        let p = processes.get(&parent).ok_or(Errno::ESRCH)?;
        let c = processes.get(&child).ok_or(Errno::ESRCH)?;
        if parent == child
            || c.ppid != parent
            || [p, c].iter().any(|p| {
                !p.fs_ctx
                    .borrow()
                    .root
                    .same_anchor(&p.mnt_ns.borrow().root_anchor())
            })
        {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    pub fn install_service_namespace(
        &self,
        parent: u32,
        child: u32,
        ns: Rc<RefCell<MountNamespace>>,
    ) -> Result<()> {
        self.check_service_child(parent, child)?;
        let mut processes = self.inner.processes.borrow_mut();
        let child = processes.get_mut(&child).ok_or(Errno::ESRCH)?;
        let root = ns.borrow().root_anchor();
        child.fs_ctx.unshare();
        let mut ctx = child.fs_ctx.borrow_mut();
        ctx.root = root.clone();
        ctx.cwd = root;
        child.mnt_ns = ns;
        Ok(())
    }

    pub fn process_cred(&self, pid: u32) -> Result<Cred> {
        self.inner
            .processes
            .borrow()
            .get(&pid)
            .map(|p| p.cred.clone())
            .ok_or(Errno::ESRCH)
    }

    pub fn process_namespace(&self, pid: u32) -> Result<Rc<RefCell<MountNamespace>>> {
        let procs = self.inner.processes.borrow();
        let p = procs.get(&pid).ok_or(Errno::ESRCH)?;
        Ok(Rc::clone(&p.mnt_ns))
    }

    pub fn process_fs_context(&self, pid: u32) -> Result<SharedFsContext> {
        let procs = self.inner.processes.borrow();
        let p = procs.get(&pid).ok_or(Errno::ESRCH)?;
        Ok(p.fs_ctx.clone())
    }

    pub fn process_fds(&self, pid: u32) -> Result<SharedFdTable> {
        let procs = self.inner.processes.borrow();
        let p = procs.get(&pid).ok_or(Errno::ESRCH)?;
        Ok(p.fds.clone())
    }

    fn snapshot_proc(
        &self,
        pid: u32,
    ) -> Result<(
        Cred,
        Rc<RefCell<MountNamespace>>,
        SharedFsContext,
        SharedFdTable,
    )> {
        let procs = self.inner.processes.borrow();
        let p = procs.get(&pid).ok_or(Errno::ESRCH)?;
        let mut cred = p.cred.clone();
        cred.umask = p.fs_ctx.borrow().umask;
        Ok((cred, Rc::clone(&p.mnt_ns), p.fs_ctx.clone(), p.fds.clone()))
    }

    fn with_caller<'a, F>(&'a self, pid: u32, fut: F) -> WithCallerPid<'a, F>
    where
        F: Future,
    {
        WithCallerPid {
            active_pid: &self.inner.active_pid,
            pid,
            fut: Box::pin(fut),
        }
    }

    async fn open_path_ref(
        &self,
        cred: &Cred,
        backing: &Rc<MountBacking>,
        owner_uid: Option<u32>,
        handle: &Handle,
    ) -> Result<FileRef> {
        let mut opts = OpenOptions::new();
        opts.path(true);
        let open = backing
            .provider
            .guard_future(false, backing.fs.open(cred, handle, &opts))
            .await?;
        Ok(FileRef::new_with_provider(
            Rc::clone(&backing.fs),
            Rc::clone(&backing.provider),
            owner_uid,
            open,
            handle.clone(),
            cred.clone(),
            &opts,
            &self.inner.releases,
        ))
    }

    async fn make_anchor(&self, cred: &Cred, pin: MountPin, handle: Handle) -> Result<PathAnchor> {
        let open = self
            .open_path_ref(cred, pin.backing(), pin.owner_uid(), &handle)
            .await?;
        Ok(PathAnchor { pin, handle, open })
    }

    /// Resolve a mount target path component-by-component without following any symlink (neither
    /// intermediate nor final, `#134` R3-H13), holding each pinned directory `PathAnchor` across
    /// steps so concurrent userspace renames cannot race between a pre-check and `Vfs::mount`.
    #[allow(clippy::too_many_arguments)]
    async fn walk_mount_target_no_symlinks(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        ctx: &crate::context::FsContext,
        fds: &impl crate::walk::FdLookup,
        start: &StartAnchor,
        target: &str,
        must_be_dir: bool,
        symlink_as_enotdir: bool,
    ) -> Result<(MountPin, Entry, Option<(MountPin, Handle, String)>)> {
        self.walk_mount_target_no_symlinks_inner(
            cred,
            ns,
            ctx,
            fds,
            start,
            target,
            must_be_dir,
            symlink_as_enotdir,
            false,
        )
        .await
    }

    /// Resolve a `umount2(..., UMOUNT_NOFOLLOW)` target without following any intermediate
    /// (`ELOOP`) or terminal (`EINVAL`) symlink (`#134` R4-H20), descending onto the topmost
    /// final mount with `WalkFlags::UMOUNT_FINAL` so root/owners can still unmount revoked mounts.
    async fn walk_umount_target_no_symlinks(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        ctx: &crate::context::FsContext,
        fds: &impl crate::walk::FdLookup,
        start: &StartAnchor,
        target: &str,
    ) -> Result<(MountPin, Entry, Option<(MountPin, Handle, String)>)> {
        self.walk_mount_target_no_symlinks_inner(
            cred, ns, ctx, fds, start, target, false, false, true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn walk_mount_target_no_symlinks_inner(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        ctx: &crate::context::FsContext,
        fds: &impl crate::walk::FdLookup,
        start: &StartAnchor,
        target: &str,
        must_be_dir: bool,
        symlink_as_enotdir: bool,
        umount_final: bool,
    ) -> Result<(MountPin, Entry, Option<(MountPin, Handle, String)>)> {
        if target.is_empty() {
            return Err(Errno::ENOENT);
        }
        if target.contains('\0') {
            return Err(Errno::EINVAL);
        }
        if target.len() > abi::PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        let bridge: &dyn ProcBridge = &*self.inner;
        let trailing_slash = target.ends_with('/');
        let comps: Vec<&str> = target.split('/').filter(|s| !s.is_empty()).collect();
        let start_from_root = target.starts_with('/') || matches!(start, StartAnchor::Root);
        if comps.is_empty() {
            let root_flags = if umount_final {
                WalkFlags::UMOUNT_FINAL
            } else {
                WalkFlags::EMPTY
            };
            let root_res = walk(
                cred,
                ns,
                ctx,
                fds,
                Some(bridge),
                &StartAnchor::Root,
                "/",
                root_flags,
            )
            .await?;
            let WalkResult::Found {
                pin,
                entry,
                magic,
                last_step,
            } = root_res
            else {
                return Err(Errno::ENOENT);
            };
            if magic.is_some() || entry.metadata.is_symlink() {
                return Err(if umount_final {
                    Errno::EINVAL
                } else if symlink_as_enotdir {
                    Errno::ENOTDIR
                } else {
                    Errno::ELOOP
                });
            }
            if (must_be_dir || trailing_slash) && !entry.metadata.is_dir() {
                return Err(Errno::ENOTDIR);
            }
            return Ok((pin, entry, last_step));
        }
        let mut owned_anchor: Option<PathAnchor> = None;
        for (idx, seg) in comps.iter().enumerate() {
            let is_last = idx + 1 == comps.len();
            let step_anchor = if let Some(ref a) = owned_anchor {
                StartAnchor::Anchor(a.clone())
            } else if start_from_root {
                StartAnchor::Root
            } else {
                start.clone()
            };
            let step_flags = if is_last && umount_final {
                WalkFlags::UMOUNT_FINAL
            } else {
                WalkFlags::EMPTY
            };
            let step_res = walk(
                cred,
                ns,
                ctx,
                fds,
                Some(bridge),
                &step_anchor,
                seg,
                step_flags,
            )
            .await;
            // Release the cloned `FileRef` held by `step_anchor` immediately so closing
            // `owned_anchor` below releases the directory handle synchronously instead of
            // queuing deferred driver releases (R4-L8).
            drop(step_anchor);
            let resolved = match step_res {
                Ok(r) => r,
                Err(e) => {
                    if let Some(prev) = owned_anchor.take() {
                        let _ = prev.open.close().await;
                    }
                    return Err(e);
                }
            };
            let WalkResult::Found {
                pin,
                entry,
                magic,
                last_step,
            } = resolved
            else {
                if let Some(prev) = owned_anchor.take() {
                    let _ = prev.open.close().await;
                }
                return Err(Errno::ENOENT);
            };
            if magic.is_some() || entry.metadata.is_symlink() {
                if let Some(prev) = owned_anchor.take() {
                    let _ = prev.open.close().await;
                }
                return Err(if is_last && umount_final {
                    Errno::EINVAL
                } else if is_last && symlink_as_enotdir {
                    Errno::ENOTDIR
                } else {
                    Errno::ELOOP
                });
            }
            if is_last {
                if let Some(prev) = owned_anchor.take() {
                    let _ = prev.open.close().await;
                }
                if (must_be_dir || trailing_slash) && !entry.metadata.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                return Ok((pin, entry, last_step));
            }
            if !entry.metadata.is_dir() {
                if let Some(prev) = owned_anchor.take() {
                    let _ = prev.open.close().await;
                }
                return Err(Errno::ENOTDIR);
            }
            let next_anchor = match self.make_anchor(cred, pin, entry.handle).await {
                Ok(a) => a,
                Err(e) => {
                    if let Some(prev) = owned_anchor.take() {
                        let _ = prev.open.close().await;
                    }
                    return Err(e);
                }
            };
            if let Some(prev) = owned_anchor.replace(next_anchor) {
                let _ = prev.open.close().await;
            }
        }
        unreachable!("comps is non-empty")
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_fallback_last_step(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        ctx: &crate::context::FsContext,
        fds: &impl crate::walk::FdLookup,
        anchor: &StartAnchor,
        target_path: &str,
        dst_pin: &MountPin,
        dst_entry: &Entry,
        last_step: Option<(MountPin, Handle, String)>,
    ) -> Option<(MountPin, Handle, String)> {
        if last_step.is_some() || dst_entry.handle.node == dst_pin.root_node() {
            return last_step;
        }
        let bridge: &dyn ProcBridge = &*self.inner;
        if let Ok(ParentResolution::Child(t)) =
            walk_parent(cred, ns, ctx, fds, Some(bridge), anchor, target_path).await
            && t.parent_pin.id() == dst_pin.id()
            && let Ok(looked) = t
                .parent_pin
                .guard_op(
                    cred,
                    false,
                    false,
                    t.parent_pin.fs().lookup(cred, &t.parent.handle, &t.name),
                )
                .await
            && looked.handle.node == dst_entry.handle.node
        {
            return Some((t.parent_pin, t.parent.handle, t.name));
        }
        None
    }

    async fn build_attachment(
        &self,
        cred: &Cred,
        dst_pin: MountPin,
        dst_entry: &Entry,
        last_step: Option<(MountPin, Handle, String)>,
    ) -> Result<MountAttachment> {
        let mountpoint_open = self
            .open_path_ref(
                cred,
                dst_pin.backing(),
                dst_pin.owner_uid(),
                &dst_entry.handle,
            )
            .await?;
        let (mp_parent_node, mp_parent_handle, mp_name) =
            if dst_entry.handle.node == dst_pin.root_node() {
                (None, None, None)
            } else if let Some((step_pin, step_parent, step_name)) = last_step
                && step_pin.id() == dst_pin.id()
            {
                (Some(step_parent.node), Some(step_parent), Some(step_name))
            } else if dst_entry.metadata.is_dir()
                && let Some((parent_entry, name)) = dst_pin
                    .guard_op(
                        cred,
                        false,
                        false,
                        dst_pin.fs().parent(cred, &dst_entry.handle),
                    )
                    .await?
            {
                (
                    Some(parent_entry.handle.node),
                    Some(parent_entry.handle),
                    Some(name),
                )
            } else {
                (None, None, None)
            };
        Ok(MountAttachment {
            parent_pin: dst_pin,
            mountpoint: dst_entry.handle.clone(),
            mountpoint_open,
            mp_parent_node,
            mp_parent_handle,
            mp_name,
        })
    }

    async fn close_detached_entry(entry: MountEntry) {
        if let Some(att) = entry.parent {
            let _ = att.mountpoint_open.close().await;
        }
        let _ = entry.root_open.close().await;
    }

    async fn commit_mount_entry(
        &self,
        ns: &Rc<RefCell<MountNamespace>>,
        entry: MountEntry,
    ) -> Result<MountId> {
        let res = ns.borrow_mut().try_attach(entry);
        match res {
            Ok(id) => Ok(id),
            Err(boxed) => {
                let (err, entry) = *boxed;
                Self::close_detached_entry(entry).await;
                Err(err)
            }
        }
    }

    /// Programmatically attach `backing` inside `ns` at `target_path` (resolved from `ns` root).
    /// Used at kernel boot (`/usr`, `/proc`, `/dev`, `/dev/pts`, `/mnt/local`, `/mnt/shared`,
    /// `/opt/private`) and by the user mount service (`owner_uid = Some(uid)`).
    #[allow(clippy::too_many_arguments)]
    pub async fn mount_on_namespace(
        &self,
        ns: &Rc<RefCell<MountNamespace>>,
        cred: &Cred,
        backing: Rc<MountBacking>,
        subroot: Option<(Handle, String)>,
        source: &str,
        target_path: &str,
        flags: MountFlags,
        locked_flags: u64,
        owner_uid: Option<u32>,
    ) -> Result<MountId> {
        self.inner.register_namespace(ns);
        let ns_root = ns.borrow().root_anchor();
        let temp_ctx = crate::context::FsContext {
            root: ns_root.clone(),
            cwd: ns_root,
            umask: cred.umask,
        };
        let empty_fds = crate::FdTable::new();
        let (dst_pin, dst_entry, last_step) = self
            .walk_mount_target_no_symlinks(
                cred,
                ns,
                &temp_ctx,
                &empty_fds,
                &StartAnchor::Root,
                target_path,
                owner_uid.is_some(),
                owner_uid.is_some(),
            )
            .await?;

        if let Some(uid) = owner_uid
            && (!dst_entry.metadata.is_dir() || dst_entry.metadata.uid != uid)
        {
            return Err(Errno::EPERM);
        }

        let (root_handle, root_in_fs) =
            subroot.unwrap_or_else(|| (backing.fs.root(), "/".to_string()));
        let root_meta = backing.fs.metadata(cred, &root_handle).await?;
        if root_meta.is_dir() != dst_entry.metadata.is_dir() {
            return Err(Errno::ENOTDIR);
        }

        let last_step = self
            .resolve_fallback_last_step(
                cred,
                ns,
                &temp_ctx,
                &empty_fds,
                &StartAnchor::Root,
                target_path,
                &dst_pin,
                &dst_entry,
                last_step,
            )
            .await;

        let root_open = match self
            .open_path_ref(cred, &backing, owner_uid, &root_handle)
            .await
        {
            Ok(f) => f,
            Err(e) => return Err(e),
        };
        let att = match self
            .build_attachment(cred, dst_pin, &dst_entry, last_step)
            .await
        {
            Ok(a) => a,
            Err(e) => {
                let _ = root_open.close().await;
                return Err(e);
            }
        };
        let ns_id = ns.borrow().id();
        let mount_id = self.inner.alloc_mount_id();
        let slot = MountSlot::new(
            mount_id,
            ns_id,
            root_handle.node,
            backing,
            flags,
            locked_flags,
            owner_uid,
        );
        let entry = MountEntry {
            slot,
            parent: Some(att),
            root: root_handle,
            root_open,
            root_in_fs,
            source: source.to_string(),
        };
        self.commit_mount_entry(ns, entry).await
    }

    /// Programmatically unmount a non-root mountpoint directly on `ns` (used when a
    /// cloned session namespace replaces inherited boot tmpfs carriers such as `/mnt/local`).
    pub async fn unmount_on_namespace(
        &self,
        ns: &Rc<RefCell<MountNamespace>>,
        cred: &Cred,
        target_path: &str,
    ) -> Result<()> {
        let ns_root = ns.borrow().root_anchor();
        let temp_ctx = crate::context::FsContext {
            root: ns_root.clone(),
            cwd: ns_root,
            umask: cred.umask,
        };
        let empty_fds = crate::FdTable::new();
        let bridge: &dyn ProcBridge = &*self.inner;
        let resolved = walk(
            cred,
            ns,
            &temp_ctx,
            &empty_fds,
            Some(bridge),
            &StartAnchor::Root,
            target_path,
            WalkFlags::UMOUNT_FINAL | WalkFlags::FOLLOW_LAST,
        )
        .await?;
        let WalkResult::Found { pin, entry, .. } = resolved else {
            return Err(Errno::ENOENT);
        };
        let target_id = pin.id();
        let root_node = pin.root_node();
        drop(pin);
        if entry.handle.node != root_node
            || !ns.borrow().contains_mount(target_id)
            || target_id == ns.borrow().root_mount_id()
        {
            return Err(Errno::EINVAL);
        }
        let removed = ns.borrow_mut().unmount_ordinary(target_id)?;
        drop(removed);
        Ok(())
    }

    async fn sync_dir_if_needed(
        &self,
        cred: &Cred,
        pin: &MountPin,
        dir_handle: &Handle,
    ) -> Result<()> {
        let eff = pin.effective_flags();
        if !(eff.synchronous || eff.dirsync) {
            return Ok(());
        }
        pin.guard_op(cred, true, false, pin.fs().sync_handle(cred, dir_handle))
            .await?;
        pin.backing().record_sync();
        Ok(())
    }

    async fn sync_object_if_needed(
        &self,
        cred: &Cred,
        pin: &MountPin,
        handle: &Handle,
    ) -> Result<()> {
        if !pin.effective_flags().synchronous {
            return Ok(());
        }
        pin.guard_op(cred, true, false, pin.fs().sync_handle(cred, handle))
            .await?;
        pin.backing().record_sync();
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Working directory & root syscalls: getcwd, chdir, fchdir, chroot
    // -------------------------------------------------------------------------

    /// Walk upward from `(start_pin, start_handle)` across mount boundaries to `root_anchor`,
    /// returning the canonical absolute path relative to `root_anchor` (or `Err(Errno::ENOENT)` if
    /// detached/outside `root_anchor`, `Err(Errno::ELOOP)` if ancestry exceeds 4096 hops).
    async fn canonical_path_to_root(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        root_anchor: &PathAnchor,
        mut cur_pin: MountPin,
        mut cur_handle: Handle,
    ) -> Result<String> {
        let mut cur_ns = if ns.borrow().id() == cur_pin.ns_id() {
            Rc::clone(ns)
        } else {
            self.inner
                .namespace_by_id(cur_pin.ns_id())
                .unwrap_or_else(|| Rc::clone(ns))
        };
        let mut components: Vec<String> = Vec::new();
        for _ in 0..4096 {
            cur_pin.guard_enter(cred)?;
            if root_anchor.same_location(&cur_pin, cur_handle.node) {
                let path = if components.is_empty() {
                    "/".to_string()
                } else {
                    components.reverse();
                    format!("/{}", components.join("/"))
                };
                if path.len() > abi::PATH_MAX {
                    return Err(Errno::ENAMETOOLONG);
                }
                return Ok(path);
            }

            let mut mount_hops = 0usize;
            while cur_handle.node == cur_pin.root_node() {
                mount_hops += 1;
                if mount_hops > 4096 {
                    return Err(Errno::ELOOP);
                }
                if root_anchor.same_location(&cur_pin, cur_handle.node) {
                    let path = if components.is_empty() {
                        "/".to_string()
                    } else {
                        components.reverse();
                        format!("/{}", components.join("/"))
                    };
                    if path.len() > abi::PATH_MAX {
                        return Err(Errno::ENAMETOOLONG);
                    }
                    return Ok(path);
                }
                if cur_pin.is_detached() {
                    if let Some((p_pin, mp_handle, _, _)) =
                        cur_pin.detached_mount_parent(cur_pin.id())
                    {
                        cur_pin = p_pin;
                        cur_handle = mp_handle;
                        continue;
                    }
                    // Detached mount root (`umount2(MNT_DETACH)`) -> ENOENT (`unmount-cwd`).
                    return Err(Errno::ENOENT);
                }
                if cur_ns.borrow().id() != cur_pin.ns_id()
                    && let Some(found) = self.inner.namespace_by_id(cur_pin.ns_id())
                {
                    cur_ns = found;
                }
                let parent_step = cur_ns
                    .borrow()
                    .entry(cur_pin.id())
                    .and_then(|e| e.parent.as_ref())
                    .map(|att| (att.parent_pin.clone(), att.mountpoint.clone()));
                match parent_step {
                    Some((p_pin, mp_handle)) => {
                        cur_pin = p_pin;
                        cur_handle = mp_handle;
                    }
                    // Reached namespace `/` without hitting `ctx.root` -> outside `chroot` (`ENOENT`).
                    None => return Err(Errno::ENOENT),
                }
            }

            cur_pin.guard_enter(cred)?;
            if root_anchor.same_location(&cur_pin, cur_handle.node) {
                let path = if components.is_empty() {
                    "/".to_string()
                } else {
                    components.reverse();
                    format!("/{}", components.join("/"))
                };
                if path.len() > abi::PATH_MAX {
                    return Err(Errno::ENAMETOOLONG);
                }
                return Ok(path);
            }

            match cur_pin
                .guard_op(cred, false, false, cur_pin.fs().parent(cred, &cur_handle))
                .await?
            {
                Some((parent_entry, name)) => {
                    components.push(name);
                    cur_handle = parent_entry.handle;
                }
                None => return Err(Errno::ENOENT),
            }
        }
        Err(Errno::ELOOP)
    }

    pub async fn getcwd(&self, pid: u32) -> Result<String> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, _) = self.snapshot_proc(pid)?;
            let (root_anchor, cwd_anchor) = {
                let ctx = fs_ctx.borrow();
                (ctx.root.clone(), ctx.cwd.clone())
            };

            cwd_anchor.pin.guard_enter(&cred)?;

            // Verify `cwd` has not been unlinked (`cwd-remove` -> ENOENT even if cwd == root).
            let cwd_meta = cwd_anchor
                .pin
                .guard_op(
                    &cred,
                    false,
                    false,
                    cwd_anchor.pin.fs().metadata(&cred, &cwd_anchor.handle),
                )
                .await?;
            if cwd_meta.nlink == 0 {
                return Err(Errno::ENOENT);
            }

            self.canonical_path_to_root(
                &cred,
                &ns,
                &root_anchor,
                cwd_anchor.pin,
                cwd_anchor.handle,
            )
            .await
        })
        .await
    }

    pub async fn chdir(&self, pid: u32, path: &str) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &StartAnchor::AtFdCwd,
                path,
                WalkFlags::FOLLOW_LAST | WalkFlags::MUST_BE_DIR,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            let mut searchable = false;
            ensure_searchable(&cred, &pin, &entry.handle, &mut searchable).await?;
            let new_cwd = self.make_anchor(&cred, pin, entry.handle).await?;
            let old_prov = {
                let mut ctx = fs_ctx.borrow_mut();
                let old = Rc::as_ptr(ctx.cwd.pin.provider());
                ctx.cwd = new_cwd;
                old
            };
            let _ = self
                .inner
                .releases
                .flush_scoped(cred.identity.id, &[old_prov])
                .await;
            Ok(())
        })
        .await
    }

    pub async fn fchdir(&self, pid: u32, fd: Fd) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            if file.is_pseudo() {
                return Err(Errno::ENOTDIR);
            }
            let pin = file.mount_pin().ok_or(Errno::EBADF)?.clone();
            let meta = file.metadata_as(&cred).await?;
            if !meta.is_dir() {
                return Err(Errno::ENOTDIR);
            }
            let mut searchable = false;
            ensure_searchable(&cred, &pin, file.handle(), &mut searchable).await?;
            let new_cwd = self.make_anchor(&cred, pin, file.handle().clone()).await?;
            let old_prov = {
                let mut ctx = fs_ctx.borrow_mut();
                let old = Rc::as_ptr(ctx.cwd.pin.provider());
                ctx.cwd = new_cwd;
                old
            };
            let _ = self
                .inner
                .releases
                .flush_scoped(cred.identity.id, &[old_prov])
                .await;
            Ok(())
        })
        .await
    }

    /// `chroot(2)`: walks `path` (`FOLLOW_LAST | MUST_BE_DIR`) and checks `X_OK` search permission
    /// FIRST, then enforces `cred.identity.id == 0` (`EPERM`), matching Linux `ksys_chroot`.
    /// Replaces ONLY `FsContext.root` — never alters `cwd`, `fds`, or `mnt_ns`.
    pub async fn chroot(&self, pid: u32, path: &str) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &StartAnchor::AtFdCwd,
                path,
                WalkFlags::FOLLOW_LAST | WalkFlags::MUST_BE_DIR,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            let mut searchable = false;
            ensure_searchable(&cred, &pin, &entry.handle, &mut searchable).await?;
            if cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let new_root = self.make_anchor(&cred, pin, entry.handle).await?;
            let old_prov = {
                let mut ctx = fs_ctx.borrow_mut();
                let old = Rc::as_ptr(ctx.root.pin.provider());
                ctx.root = new_root;
                old
            };
            let _ = self
                .inner
                .releases
                .flush_scoped(cred.identity.id, &[old_prov])
                .await;
            Ok(())
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Mount, umount2, unshare, setns, statfs, fstatfs
    // -------------------------------------------------------------------------

    async fn compute_root_in_fs(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        src_pin: &MountPin,
        src_entry: &Entry,
        src_last_step: Option<(MountPin, Handle, String)>,
    ) -> Result<String> {
        let base_root_in_fs = ns
            .borrow()
            .entry(src_pin.id())
            .map(|e| e.root_in_fs.clone())
            .unwrap_or_else(|| "/".to_string());
        if src_entry.handle.node == src_pin.root_node() {
            return Ok(base_root_in_fs);
        }

        let mut segments: Vec<String> = Vec::new();
        let mut cur_handle = if src_entry.metadata.is_dir() {
            src_entry.handle.clone()
        } else if let Some((step_pin, parent_handle, file_name)) = src_last_step
            && step_pin.id() == src_pin.id()
        {
            segments.push(file_name);
            parent_handle
        } else {
            return Ok(base_root_in_fs);
        };

        while cur_handle.node != src_pin.root_node() {
            match src_pin
                .guard_op(cred, false, false, src_pin.fs().parent(cred, &cur_handle))
                .await?
            {
                Some((parent_entry, name)) => {
                    segments.push(name);
                    cur_handle = parent_entry.handle;
                }
                None => break,
            }
        }
        segments.reverse();
        let rel = segments.join("/");
        if base_root_in_fs == "/" {
            Ok(format!("/{rel}"))
        } else {
            Ok(format!("{}/{rel}", base_root_in_fs.trim_end_matches('/')))
        }
    }

    async fn snapshot_submounts_under(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        src_pin: &MountPin,
        src_entry: &Entry,
    ) -> Result<Vec<SubmountSpec>> {
        if !src_entry.metadata.is_dir() {
            return Ok(Vec::new());
        }

        #[derive(Clone)]
        struct RawChild {
            id: MountId,
            mp_handle: Handle,
            mp_parent_node: Option<NodeId>,
            mp_parent_handle: Option<Handle>,
            mp_name: Option<String>,
            slot: Rc<MountSlot>,
            root: Handle,
            root_open: FileRef,
            root_in_fs: String,
            source: String,
        }

        let by_parent: HashMap<MountId, Vec<RawChild>> = {
            let ns_ref = ns.borrow();
            let mut map: HashMap<MountId, Vec<RawChild>> = HashMap::new();
            let mut parent_ids: Vec<MountId> = ns_ref.mounts().keys().copied().collect();
            parent_ids.sort_by_key(|id| id.0);
            for p_id in parent_ids {
                for child_id in ns_ref.direct_children_of(p_id) {
                    if let Some(ce) = ns_ref.entry(child_id)
                        && let Some(att) = &ce.parent
                    {
                        map.entry(p_id).or_default().push(RawChild {
                            id: child_id,
                            mp_handle: att.mountpoint.clone(),
                            mp_parent_node: att.mp_parent_node,
                            mp_parent_handle: att.mp_parent_handle.clone(),
                            mp_name: att.mp_name.clone(),
                            slot: Rc::clone(&ce.slot),
                            root: ce.root.clone(),
                            root_open: ce.root_open.clone(),
                            root_in_fs: ce.root_in_fs.clone(),
                            source: ce.source.clone(),
                        });
                    }
                }
            }
            map
        };

        struct SubmountQueueItem {
            cur_id: MountId,
            cur_slot: Rc<MountSlot>,
            boundary_node: NodeId,
            is_initial_src: bool,
        }

        let mut out = Vec::new();
        let mut queue: std::collections::VecDeque<SubmountQueueItem> =
            std::collections::VecDeque::new();
        queue.push_back(SubmountQueueItem {
            cur_id: src_pin.id(),
            cur_slot: Rc::clone(src_pin.slot()),
            boundary_node: src_entry.handle.node,
            is_initial_src: true,
        });

        while let Some(SubmountQueueItem {
            cur_id,
            cur_slot,
            boundary_node,
            is_initial_src,
        }) = queue.pop_front()
        {
            let Some(children) = by_parent.get(&cur_id) else {
                continue;
            };
            for child in children {
                let mut inside = false;
                if child.mp_handle.node == boundary_node {
                    // On `src_pin` itself, `walk(FOLLOW_LAST)` already stepped to the topmost mount
                    // at `src_entry`, so only strict descendants inside `src_entry` lie beneath it.
                    if !is_initial_src {
                        inside = true;
                    }
                } else {
                    cur_slot.check_owner(cred)?;
                    let mut probe = child.mp_handle.clone();
                    let mut used_parent_fallback = false;
                    loop {
                        if probe.node == boundary_node {
                            inside = true;
                            break;
                        }
                        if probe.node == cur_slot.root_node {
                            break;
                        }
                        match cur_slot
                            .guard_op(cred, false, false, cur_slot.backing.fs.parent(cred, &probe))
                            .await
                        {
                            Ok(Some((p_entry, _))) => {
                                probe = p_entry.handle;
                            }
                            Ok(None) => break,
                            Err(Errno::ENOTDIR) if !used_parent_fallback => {
                                // R4-M25 (#134): Regular-file mountpoints return `ENOTDIR` from
                                // `fs.parent(file)` (e.g. MemFS); continue ancestry resolution from
                                // the recorded parent directory handle.
                                used_parent_fallback = true;
                                if let Some(ref ph) = child.mp_parent_handle {
                                    probe = ph.clone();
                                } else if child.mp_parent_node == Some(boundary_node) {
                                    inside = true;
                                    break;
                                } else {
                                    break;
                                }
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
                if !inside {
                    continue;
                }
                child.slot.backing.provider.check_health()?;
                out.push(SubmountSpec {
                    original_id: child.id,
                    parent_id: cur_id,
                    mountpoint: child.mp_handle.clone(),
                    mp_parent_node: child.mp_parent_node,
                    mp_parent_handle: child.mp_parent_handle.clone(),
                    mp_name: child.mp_name.clone(),
                    backing: Rc::clone(&child.slot.backing),
                    root: child.root.clone(),
                    root_open: child.root_open.clone(),
                    root_in_fs: child.root_in_fs.clone(),
                    source: child.source.clone(),
                    flags: child.slot.flags(),
                    locked_flags: child.slot.locked_flags(),
                    owner_uid: child.slot.owner_uid,
                    allow_other: child.slot.allow_other(),
                });
                if child.slot.allow_other()
                    || child
                        .slot
                        .owner_uid
                        .is_none_or(|owner| owner == cred.identity.id)
                {
                    queue.push_back(SubmountQueueItem {
                        cur_id: child.id,
                        cur_slot: Rc::clone(&child.slot),
                        boundary_node: child.root.node,
                        is_initial_src: false,
                    });
                }
            }
        }
        Ok(out)
    }

    pub async fn mount(
        &self,
        pid: u32,
        source: &str,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> Result<()> {
        self.mount_returning_id(pid, source, target, fstype, flags, data)
            .await
            .map(|_| ())
    }

    /// Execute a mount transaction and return the exact affected [`MountId`] directly from the
    /// transaction (`#134` R5-H13): the newly allocated root `MountId` for `MS_BIND` and new
    /// filesystem mounts, `src_pin.id()` for `MS_MOVE`, and `pin.id()` for `MS_REMOUNT` and
    /// propagation-only `MS_PRIVATE`.
    pub async fn mount_returning_id(
        &self,
        pid: u32,
        source: &str,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> Result<MountId> {
        self.mount_returning_ids(pid, source, target, fstype, flags, data)
            .await
            .map(|ids| ids[0])
    }

    /// Execute a mount transaction and return all affected/allocated [`MountId`]s directly from the
    /// transaction (`#134` R6-H10): `[bind_id, cloned_child_ids...]` for `MS_BIND | MS_REC`, and a
    /// single-element `[id]` for all other mount, bind, move, remount, and `MS_PRIVATE` branches.
    pub async fn mount_returning_ids(
        &self,
        pid: u32,
        source: &str,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> Result<Vec<MountId>> {
        self.mount_returning_ids_inner(
            pid,
            source,
            target,
            fstype,
            flags,
            data,
            MoveSourceExpectation::Any,
        )
        .await
    }

    /// Execute an `MS_MOVE` transaction while atomically enforcing `expected_root_source` when the
    /// resolved target is the mount namespace root (`/`), strictly before `switch_root_move`
    /// mutates the namespace (`#134` R6-B1).
    ///
    /// Returns `Err(Errno::EINVAL)` if `flags` is not an `MS_MOVE` transaction. When the resolved
    /// target is the namespace root, returns `Err(Errno::EACCES)` if `expected_root_source` is
    /// `None` or disagrees with the resolved source mount's [`MountId`]. Non-root `MS_MOVE`
    /// targets execute normally.
    pub async fn move_mount_root_expected(
        &self,
        pid: u32,
        source: &str,
        target: &str,
        flags: u64,
        expected_root_source: Option<MountId>,
    ) -> Result<MountId> {
        let clean_with_priv = mount_flags::accepted(flags)?;
        let clean = clean_with_priv & !mount_flags::MS_PRIVATE;
        if clean & mount_flags::MS_MOVE == 0
            || clean & (mount_flags::MS_REMOUNT | mount_flags::MS_BIND) != 0
        {
            return Err(Errno::EINVAL);
        }
        self.mount_returning_ids_inner(
            pid,
            source,
            target,
            None,
            flags,
            None,
            MoveSourceExpectation::RootOnly(expected_root_source),
        )
        .await
        .map(|ids| ids[0])
    }

    /// Execute an `MS_MOVE` transaction while atomically verifying `src_pin.id() == expected_source`
    /// under the mount namespace borrow strictly before moving (`#134` R7-H11).
    ///
    /// Returns `Err(Errno::EINVAL)` if `flags` is not an `MS_MOVE` transaction, and
    /// `Err(Errno::EACCES)` if the resolved source mount's [`MountId`] disagrees with
    /// `expected_source` (for both non-root carrier moves and root `/` promotion).
    pub async fn move_mount_expected_source(
        &self,
        pid: u32,
        source: &str,
        target: &str,
        flags: u64,
        expected_source: MountId,
    ) -> Result<MountId> {
        let clean_with_priv = mount_flags::accepted(flags)?;
        let clean = clean_with_priv & !mount_flags::MS_PRIVATE;
        if clean & mount_flags::MS_MOVE == 0
            || clean & (mount_flags::MS_REMOUNT | mount_flags::MS_BIND) != 0
        {
            return Err(Errno::EINVAL);
        }
        self.mount_returning_ids_inner(
            pid,
            source,
            target,
            None,
            flags,
            None,
            MoveSourceExpectation::Exact(expected_source),
        )
        .await
        .map(|ids| ids[0])
    }

    /// Stage 2 PID 1 cycle-free `soft-reboot` root-switch transition.
    ///
    /// Resolves `nextroot_path` (e.g. `"/run/nextroot"`) as a distinct mountpoint in `system_ns`,
    /// detaches `nextroot_id` from its current parent (e.g. `/run`) BEFORE moving any mount in
    /// `preserve_mounts` (preventing mount-tree cycles), moves each currently mounted path in
    /// `preserve_mounts` (skipping unmounted entries cleanly) onto `nextroot_id`, promotes
    /// `nextroot_id` to namespace root, re-anchors PID 1's `root` and `cwd` to the new root,
    /// unmounts + drops the old `/` + old `/usr` + old `sysext`/`confext` overlay subtree, and
    /// flushes `self.releases()`.
    pub async fn soft_reboot_move(
        &self,
        nextroot_path: &str,
        preserve_mounts: &[&str],
    ) -> Result<MountId> {
        let norm_nextroot = normalize_soft_reboot_path(nextroot_path)?;
        let mut norm_preserves = Vec::with_capacity(preserve_mounts.len());
        let mut seen_paths = HashSet::with_capacity(preserve_mounts.len());
        for raw in preserve_mounts {
            let norm = normalize_soft_reboot_path(raw)?;
            if seen_paths.insert(norm.clone()) {
                norm_preserves.push(norm);
            }
        }

        self.with_caller(1, async move {
            let (cred, ns, fds) = {
                let procs = self.inner.processes.borrow();
                let p1 = procs.get(&1).ok_or(Errno::ESRCH)?;
                if p1.cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                if !Rc::ptr_eq(&p1.mnt_ns, &self.inner.system_ns) {
                    return Err(Errno::EINVAL);
                }
                let mut root_cred = p1.cred.clone();
                root_cred.umask = 0;
                (root_cred, Rc::clone(&p1.mnt_ns), p1.fds.clone())
            };

            let (start_gen, old_root_id, old_root_anchor) = {
                let ns_ref = ns.borrow();
                (
                    ns_ref.generation(),
                    ns_ref.root_mount_id(),
                    ns_ref.root_anchor(),
                )
            };
            let old_walk_ctx = crate::context::FsContext {
                root: old_root_anchor.clone(),
                cwd: old_root_anchor,
                umask: 0,
            };

            // 1. Resolve `nextroot_path` strictly (no symlinks) and verify it is a distinct mountpoint.
            let (nextroot_pin, nextroot_entry, _) = self
                .walk_mount_target_no_symlinks(
                    &cred,
                    &ns,
                    &old_walk_ctx,
                    &fds,
                    &StartAnchor::AtFdCwd,
                    &norm_nextroot,
                    true,
                    false,
                )
                .await?;
            let nextroot_id = nextroot_pin.id();
            if nextroot_entry.handle.node != nextroot_pin.root_node()
                || nextroot_id == old_root_id
                || !ns.borrow().contains_mount(nextroot_id)
            {
                return Err(Errno::EINVAL);
            }

            let nextroot_anchor = {
                let ns_ref = ns.borrow();
                let e = ns_ref.entry(nextroot_id).ok_or(Errno::ENOENT)?;
                PathAnchor {
                    pin: e.slot.pin(),
                    handle: e.root.clone(),
                    open: e.root_open.clone(),
                }
            };
            let nextroot_walk_ctx = crate::context::FsContext {
                root: nextroot_anchor.clone(),
                cwd: nextroot_anchor,
                umask: 0,
            };

            // 2. Resolve each requested `preserve_mounts` entry on the old root, skipping
            //    unmounted paths or entries already inside `nextroot_id`.
            let mut candidates: Vec<(String, MountId, bool)> = Vec::new();
            let mut seen_src_ids: HashSet<MountId> = HashSet::new();
            for path in &norm_preserves {
                match self
                    .walk_mount_target_no_symlinks(
                        &cred,
                        &ns,
                        &old_walk_ctx,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        path,
                        false,
                        false,
                    )
                    .await
                {
                    Ok((src_pin, src_entry, _)) => {
                        let src_id = src_pin.id();
                        if src_entry.handle.node != src_pin.root_node() || src_id == old_root_id {
                            continue;
                        }
                        if ns.borrow().is_mount_ancestor(nextroot_id, src_id) {
                            continue;
                        }
                        if seen_src_ids.insert(src_id) {
                            candidates.push((path.clone(), src_id, src_entry.metadata.is_dir()));
                        }
                    }
                    Err(Errno::ENOENT | Errno::ENOTDIR) => continue,
                    Err(e) => return Err(e),
                }
            }

            // Omit descendant candidates whose mount-tree ancestor is already moving
            // (moving `/dev` automatically carries `/dev/pts`).
            let all_candidate_ids: Vec<MountId> = candidates.iter().map(|(_, id, _)| *id).collect();
            {
                let ns_ref = ns.borrow();
                candidates.retain(|(_, id, _)| {
                    !all_candidate_ids
                        .iter()
                        .any(|&anc| anc != *id && ns_ref.is_mount_ancestor(anc, *id))
                });
            }

            // 3. Pre-resolve target mountpoints inside `nextroot_id` and pre-build every
            //    `MountAttachment` BEFORE mutating `system_ns` so failures remain atomic.
            let mut preserve_moves: Vec<(MountId, MountAttachment)> =
                Vec::with_capacity(candidates.len());
            for (path, src_id, src_is_dir) in candidates {
                let target_res = self
                    .walk_mount_target_no_symlinks(
                        &cred,
                        &ns,
                        &nextroot_walk_ctx,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        &path,
                        false,
                        false,
                    )
                    .await;
                let (dst_pin, dst_entry, dst_last_step) = match target_res {
                    Ok(v) => v,
                    Err(e) => {
                        close_attachments(preserve_moves.into_iter().map(|(_, a)| a)).await;
                        return Err(e);
                    }
                };
                if dst_entry.metadata.is_dir() != src_is_dir {
                    close_attachments(preserve_moves.into_iter().map(|(_, a)| a)).await;
                    return Err(Errno::ENOTDIR);
                }
                let dst_last_step = self
                    .resolve_fallback_last_step(
                        &cred,
                        &ns,
                        &nextroot_walk_ctx,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        &path,
                        &dst_pin,
                        &dst_entry,
                        dst_last_step,
                    )
                    .await;
                let att = match self
                    .build_attachment(&cred, dst_pin, &dst_entry, dst_last_step)
                    .await
                {
                    Ok(a) => a,
                    Err(e) => {
                        close_attachments(preserve_moves.into_iter().map(|(_, a)| a)).await;
                        return Err(e);
                    }
                };
                preserve_moves.push((src_id, att));
            }

            // Drop local pins on the old root before executing the atomic pivot.
            drop(old_walk_ctx);
            drop(nextroot_walk_ctx);
            drop(nextroot_pin);

            // 4. Atomic, cycle-free pivot inside `system_ns` (sync block keeps RefMut off await points).
            let pivot_res = {
                let mut ns_mut = ns.borrow_mut();
                if ns_mut.generation() != start_gen {
                    Err((
                        Errno::EAGAIN,
                        preserve_moves.into_iter().map(|(_, a)| a).collect(),
                    ))
                } else {
                    match ns_mut.soft_reboot_move(nextroot_id, preserve_moves) {
                        Ok(old_atts) => Ok((old_atts, ns_mut.root_anchor())),
                        Err(boxed) => Err(*boxed),
                    }
                }
            };
            let (old_attachments, new_root_anchor) = match pivot_res {
                Ok(pair) => pair,
                Err((err, unused_atts)) => {
                    close_attachments(unused_atts).await;
                    return Err(err);
                }
            };

            // 5. Release old attachment `parent_pin`s and re-anchor PID 1's `root` & `cwd` to the
            //    new root so `DetachedGroup` drops old `/`, old `/usr`, and old overlays immediately.
            let old_opens: Vec<FileRef> = old_attachments
                .into_iter()
                .map(|att| att.mountpoint_open)
                .collect();
            {
                let mut procs = self.inner.processes.borrow_mut();
                if let Some(p1) = procs.get_mut(&1) {
                    p1.fs_ctx.unshare();
                    let mut ctx = p1.fs_ctx.borrow_mut();
                    ctx.root = new_root_anchor.clone();
                    ctx.cwd = new_root_anchor;
                }
            }
            for open in old_opens {
                let _ = open.close().await;
            }
            let _ = self.inner.releases.flush().await;
            Ok(nextroot_id)
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn mount_returning_ids_inner(
        &self,
        pid: u32,
        source: &str,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
        expected_move_source: MoveSourceExpectation,
    ) -> Result<Vec<MountId>> {
        self.with_caller(pid, async move {
            let clean_with_priv = mount_flags::accepted(flags)?;
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;

            // Propagation-only `--make-private` (`MS_PRIVATE [| MS_REC]` with no other action):
            let non_priv = clean_with_priv & !mount_flags::MS_PRIVATE;
            if clean_with_priv & mount_flags::MS_PRIVATE != 0
                && (non_priv == 0 || non_priv == mount_flags::MS_REC)
                && fstype.is_none_or(str::is_empty)
            {
                let (pin, entry, _) = self
                    .walk_mount_target_no_symlinks(
                        &cred,
                        &ns,
                        &ctx_snap,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        target,
                        false,
                        false,
                    )
                    .await?;
                if entry.handle.node != pin.root_node() {
                    return Err(Errno::EINVAL);
                }
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                return Ok(vec![pin.id()]);
            }

            let clean = non_priv;

            // 1. `MS_REMOUNT` (including `MS_REMOUNT | MS_BIND` and recursive `MS_REC`)
            if clean & mount_flags::MS_REMOUNT != 0 {
                if clean & mount_flags::MS_MOVE != 0 {
                    return Err(Errno::EINVAL);
                }
                let (pin, entry, _) = self
                    .walk_mount_target_no_symlinks(
                        &cred,
                        &ns,
                        &ctx_snap,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        target,
                        false,
                        false,
                    )
                    .await?;
                if entry.handle.node != pin.root_node() {
                    return Err(Errno::EINVAL);
                }
                if let Some(owner) = pin.owner_uid() {
                    if cred.identity.id != owner && !(pin.allow_other() && cred.identity.id == 0) {
                        return Err(Errno::EACCES);
                    }
                    if owner != 0
                        && ((clean & mount_flags::MS_NOSUID == 0)
                            || (clean & mount_flags::MS_NODEV == 0))
                    {
                        return Err(Errno::EPERM);
                    }
                } else if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }

                // Enforce locked ceiling flags (`MS_NOSUID`, `MS_NODEV`, `ceiling_rdonly`, `ceiling_noexec`).
                if (!clean) & pin.locked_flags() != 0 {
                    return Err(Errno::EPERM);
                }

                let new_flags = MountFlags::from_accepted(clean);
                let is_rec_bind_remount = (clean & mount_flags::MS_BIND != 0)
                    && (clean & mount_flags::MS_REC != 0);
                let descendant_pins: Vec<MountPin> = if is_rec_bind_remount {
                    let ns_ref = ns.borrow();
                    ns_ref
                        .collect_subtree_postorder(pin.id())
                        .into_iter()
                        .filter(|&id| id != pin.id())
                        .filter_map(|id| ns_ref.entry(id).map(|e| e.slot.pin()))
                        .collect()
                } else {
                    Vec::new()
                };
                if new_flags.rdonly
                    && !pin.effective_rdonly()
                    && (pin.writable_opens() > 0 || pin.in_flight_writes() > 0)
                {
                    return Err(Errno::EBUSY);
                }
                for child in &descendant_pins {
                    if let Some(owner) = child.owner_uid() {
                        if cred.identity.id != owner
                            && !(cred.identity.id == 0 && (new_flags.rdonly || child.allow_other()))
                        {
                            return Err(Errno::EACCES);
                        }
                        if !new_flags.rdonly
                            && owner != 0
                            && ((clean & mount_flags::MS_NOSUID == 0)
                                || (clean & mount_flags::MS_NODEV == 0))
                        {
                            return Err(Errno::EPERM);
                        }
                    } else if cred.identity.id != 0 {
                        return Err(Errno::EPERM);
                    }
                    if !new_flags.rdonly && (!clean) & child.locked_flags() != 0 {
                        return Err(Errno::EPERM);
                    }
                    if new_flags.rdonly
                        && !child.effective_rdonly()
                        && (child.writable_opens() > 0 || child.in_flight_writes() > 0)
                    {
                        return Err(Errno::EBUSY);
                    }
                }
                if pin.fstype() == FsType::Cowfs
                    && data.is_some_and(|opts| opts.split(',').any(|opt| opt == "refresh"))
                {
                    pin.backing()
                        .cowfs_volume_device()
                        .ok_or(Errno::EINVAL)?
                        .refresh_ro()
                        .await?;
                }
                let root_flags = if (clean & mount_flags::MS_BIND != 0) && new_flags.rdonly {
                    // R4-M24 (#134): When tightening a bind mount read-only, preserve inherited
                    // unlocked restrictions (such as `noexec`/`nosuid`/`nodev`/`nosymfollow`).
                    let mut rf = pin.flags();
                    rf.rdonly = true;
                    rf.nosuid |= new_flags.nosuid;
                    rf.nodev |= new_flags.nodev;
                    rf.noexec |= new_flags.noexec;
                    rf.nosymfollow |= new_flags.nosymfollow;
                    rf.synchronous |= new_flags.synchronous;
                    rf.dirsync |= new_flags.dirsync;
                    rf.nodiratime |= new_flags.nodiratime;
                    rf.lazytime |= new_flags.lazytime;
                    if clean & mount_flags::MS_NOATIME != 0 {
                        rf.atime = crate::mount::AtimeMode::Noatime;
                    } else if clean & mount_flags::MS_STRICTATIME != 0 {
                        rf.atime = crate::mount::AtimeMode::Strictatime;
                    }
                    rf
                } else {
                    new_flags
                };
                pin.slot().set_flags(root_flags);
                for child in &descendant_pins {
                    // R3-H15 / R4-M24 (#134): Propagate `rdonly` state and strictly tighter flags
                    // recursively across every cloned child submount while preserving each child's
                    // existing per-slot restrictions.
                    let mut cf = child.flags();
                    cf.rdonly = new_flags.rdonly;
                    cf.nosuid |= new_flags.nosuid;
                    cf.nodev |= new_flags.nodev;
                    cf.noexec |= new_flags.noexec;
                    cf.nosymfollow |= new_flags.nosymfollow;
                    cf.synchronous |= new_flags.synchronous;
                    cf.dirsync |= new_flags.dirsync;
                    cf.nodiratime |= new_flags.nodiratime;
                    cf.lazytime |= new_flags.lazytime;
                    if clean & mount_flags::MS_NOATIME != 0 {
                        cf.atime = crate::mount::AtimeMode::Noatime;
                    } else if clean & mount_flags::MS_STRICTATIME != 0 {
                        cf.atime = crate::mount::AtimeMode::Strictatime;
                    }
                    child.slot().set_flags(cf);
                }
                ns.borrow_mut().bump_generation();
                return Ok(vec![pin.id()]);
            }

            // 2. `MS_BIND` (`| MS_REC`)
            if clean & mount_flags::MS_BIND != 0 {
                let generation = ns.borrow().generation();
                if clean & mount_flags::MS_MOVE != 0 {
                    return Err(Errno::EINVAL);
                }
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let src_res = walk(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    Some(bridge),
                    &StartAnchor::AtFdCwd,
                    source,
                    WalkFlags::FOLLOW_LAST,
                )
                .await?;
                let WalkResult::Found {
                    pin: src_pin,
                    entry: src_entry,
                    last_step: src_last_step,
                    ..
                } = src_res
                else {
                    return Err(Errno::ENOENT);
                };

                let (dst_pin, dst_entry, dst_last_step) = self
                    .walk_mount_target_no_symlinks(
                        &cred,
                        &ns,
                        &ctx_snap,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        target,
                        false,
                        false,
                    )
                    .await?;

                if src_entry.metadata.is_dir() != dst_entry.metadata.is_dir() {
                    return Err(Errno::ENOTDIR);
                }

                // Pre-snapshot recursive submounts BEFORE attaching root bind mount so
                // `mount --rbind /dir /dir/sub` terminates cleanly!
                let rec_submounts = if clean & mount_flags::MS_REC != 0 {
                    self.snapshot_submounts_under(&cred, &ns, &src_pin, &src_entry)
                        .await?
                } else {
                    Vec::new()
                };

                let dst_last_step = self
                    .resolve_fallback_last_step(
                        &cred,
                        &ns,
                        &ctx_snap,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        target,
                        &dst_pin,
                        &dst_entry,
                        dst_last_step,
                    )
                    .await;
                let ns_root = ns.borrow().root_anchor();
                let effective_target = self
                    .canonical_mount_target_path(
                        &cred,
                        &ns,
                        &ns_root,
                        &dst_pin,
                        &dst_entry,
                        &dst_last_step,
                    )
                    .await?;
                Self::check_non_overlay_mount_target_policy(
                    &ns,
                    &effective_target,
                    &dst_pin,
                    &dst_entry,
                    false,
                )?;
                let root_in_fs = self
                    .compute_root_in_fs(&cred, &ns, &src_pin, &src_entry, src_last_step)
                    .await?;
                let src_source = ns
                    .borrow()
                    .entry(src_pin.id())
                    .map(|e| e.source.clone())
                    .unwrap_or_else(|| src_pin.fstype().as_str().to_string());

                let root_open = self
                    .open_path_ref(
                        &cred,
                        src_pin.backing(),
                        src_pin.owner_uid(),
                        &src_entry.handle,
                    )
                    .await?;
                let att = match self
                    .build_attachment(&cred, dst_pin, &dst_entry, dst_last_step)
                    .await
                {
                    Ok(a) => a,
                    Err(e) => {
                        let _ = root_open.close().await;
                        return Err(e);
                    }
                };

                let ns_id = ns.borrow().id();
                let bind_id = self.inner.alloc_mount_id();
                let mut created_ids = vec![bind_id];
                let req_bind_flags = MountFlags::from_accepted(clean);
                let apply_bind_flags = |flags: &mut MountFlags| {
                    // R3-H15 / R4-H20 (#134): Apply `MS_RDONLY` and all requested restrictive
                    // mount flags atomically to the bind root and every cloned child submount
                    // before publishing, while preserving all inherited restrictions.
                    flags.rdonly |= req_bind_flags.rdonly;
                    flags.nosuid |= req_bind_flags.nosuid;
                    flags.nodev |= req_bind_flags.nodev;
                    flags.noexec |= req_bind_flags.noexec;
                    flags.nosymfollow |= req_bind_flags.nosymfollow;
                    flags.synchronous |= req_bind_flags.synchronous;
                    flags.dirsync |= req_bind_flags.dirsync;
                    flags.nodiratime |= req_bind_flags.nodiratime;
                    flags.lazytime |= req_bind_flags.lazytime;
                    if clean & mount_flags::MS_NOATIME != 0 {
                        flags.atime = crate::mount::AtimeMode::Noatime;
                    } else if clean & mount_flags::MS_STRICTATIME != 0 {
                        flags.atime = crate::mount::AtimeMode::Strictatime;
                    }
                };
                let mut root_bind_flags = src_pin.flags();
                apply_bind_flags(&mut root_bind_flags);
                let bind_slot = MountSlot::new(
                    bind_id,
                    ns_id,
                    src_entry.handle.node,
                    Rc::clone(src_pin.backing()),
                    root_bind_flags,
                    src_pin.locked_flags(),
                    src_pin.owner_uid(),
                );
                bind_slot.set_allow_other(src_pin.allow_other());
                let mut parents = HashMap::from([(src_pin.id(), bind_slot.pin())]);
                let root_bind = MountEntry {
                    slot: bind_slot,
                    parent: Some(att),
                    root: src_entry.handle.clone(),
                    root_open,
                    root_in_fs,
                    source: src_source,
                };
                let mut staged = std::collections::VecDeque::from([root_bind]);
                let publish = async {
                    // Bind slots share the underlying filesystem. Its pinned mountpoint
                    // handles identify even covered entries in a stack unambiguously.
                    for sub in rec_submounts {
                        let parent = parents.get(&sub.parent_id).ok_or(Errno::ESTALE)?;
                        let mountpoint_open = self
                            .open_path_ref(
                                &cred,
                                parent.backing(),
                                parent.owner_uid(),
                                &sub.mountpoint,
                            )
                            .await?;
                        let child_att = MountAttachment {
                            parent_pin: parent.clone(),
                            mountpoint: sub.mountpoint,
                            mountpoint_open,
                            mp_parent_node: sub.mp_parent_node,
                            mp_parent_handle: sub.mp_parent_handle,
                            mp_name: sub.mp_name,
                        };
                        let mut sub_flags = sub.flags;
                        apply_bind_flags(&mut sub_flags);
                        let child_id = self.inner.alloc_mount_id();
                        let slot = MountSlot::new(
                            child_id,
                            ns_id,
                            sub.root.node,
                            sub.backing,
                            sub_flags,
                            sub.locked_flags,
                            sub.owner_uid,
                        );
                        slot.set_allow_other(sub.allow_other);
                        parents.insert(sub.original_id, slot.pin());
                        created_ids.push(child_id);
                        staged.push_back(MountEntry {
                            slot,
                            parent: Some(child_att),
                            root: sub.root,
                            root_open: sub.root_open,
                            root_in_fs: sub.root_in_fs,
                            source: sub.source,
                        });
                    }
                    {
                        let mut live = ns.borrow_mut();
                        if live.generation() != generation {
                            return Err(Errno::EAGAIN);
                        }
                        for entry in &staged {
                            entry.slot.backing.provider.check_health()?;
                        }
                        let root = staged.pop_front().expect("the bind root was staged first");
                        if let Err(failed) = live.try_attach(root) {
                            let (err, entry) = *failed;
                            staged.push_front(entry);
                            return Err(err);
                        }
                        for child in staged.drain(..) {
                            live.attach(child);
                        }
                    }
                    Ok(())
                }
                .await;
                if let Err(err) = publish {
                    for entry in staged.into_iter().rev() {
                        Self::close_detached_entry(entry).await;
                    }
                    return Err(err);
                }
                let _ = self
                    .inner
                    .releases
                    .flush_scoped(cred.identity.id, &[])
                    .await;
                return Ok(created_ids);
            }

            // 3. `MS_MOVE` (including `switch_root` move onto `"/"`)
            if clean & mount_flags::MS_MOVE != 0 {
                if cred.identity.id != 0 {
                    return Err(Errno::EPERM);
                }
                let src_res = walk(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    Some(bridge),
                    &StartAnchor::AtFdCwd,
                    source,
                    WalkFlags::FOLLOW_LAST,
                )
                .await?;
                let WalkResult::Found {
                    pin: src_pin,
                    entry: src_entry,
                    ..
                } = src_res
                else {
                    return Err(Errno::ENOENT);
                };

                let ns_root_id = {
                    let ns_ref = ns.borrow();
                    let root_id = ns_ref.root_mount_id();
                    if src_entry.handle.node != src_pin.root_node()
                        || src_pin.id() == root_id
                        || ctx_snap.root.same_location(&src_pin, src_entry.handle.node)
                        || !ns_ref.contains_mount(src_pin.id())
                    {
                        return Err(Errno::EINVAL);
                    }
                    if let MoveSourceExpectation::Exact(expected) = expected_move_source
                        && src_pin.id() != expected
                    {
                        return Err(Errno::EACCES);
                    }
                    root_id
                };

                let (dst_pin, dst_entry, dst_last_step) = self
                    .walk_mount_target_no_symlinks(
                        &cred,
                        &ns,
                        &ctx_snap,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        target,
                        false,
                        false,
                    )
                    .await?;

                if src_entry.metadata.is_dir() != dst_entry.metadata.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                if ns.borrow().is_mount_ancestor(src_pin.id(), dst_pin.id()) {
                    return Err(Errno::EINVAL);
                }

                let is_ns_root_target =
                    dst_pin.id() == ns_root_id && dst_entry.handle.node == dst_pin.root_node();
                if is_ns_root_target {
                    // Contract §5: `MS_MOVE` onto `/` is strictly reserved for PID 1's one-time
                    // Stage 1 `switch_root` transition off the initial tmpfs/ramfs root.
                    if pid != 1 {
                        return Err(Errno::EPERM);
                    }
                    let stage1_tmpfs_root = {
                        let ns_ref = ns.borrow();
                        !ns_ref.is_root_switched()
                            && matches!(
                                ns_ref.root_entry().slot.backing.fstype,
                                FsType::TmpFs | FsType::RamFs
                            )
                    };
                    if !stage1_tmpfs_root {
                        return Err(Errno::EINVAL);
                    }
                    let detached = {
                        let mut ns_mut = ns.borrow_mut();
                        match expected_move_source {
                            MoveSourceExpectation::Any => {}
                            MoveSourceExpectation::RootOnly(expected_opt)
                                if expected_opt != Some(src_pin.id()) =>
                            {
                                return Err(Errno::EACCES);
                            }
                            MoveSourceExpectation::Exact(expected)
                                if src_pin.id() != expected =>
                            {
                                return Err(Errno::EACCES);
                            }
                            MoveSourceExpectation::RootOnly(_)
                            | MoveSourceExpectation::Exact(_) => {}
                        }
                        ns_mut.switch_root_move(src_pin.id())?
                    };
                    drop(detached);
                } else {
                    let dst_last_step = self
                        .resolve_fallback_last_step(
                            &cred,
                            &ns,
                            &ctx_snap,
                            &fds,
                            &StartAnchor::AtFdCwd,
                            target,
                            &dst_pin,
                            &dst_entry,
                            dst_last_step,
                        )
                        .await;
                    let ns_root = ns.borrow().root_anchor();
                    let effective_target = self
                        .canonical_mount_target_path(
                            &cred,
                            &ns,
                            &ns_root,
                            &dst_pin,
                            &dst_entry,
                            &dst_last_step,
                        )
                        .await?;
                    Self::check_non_overlay_mount_target_policy(
                        &ns,
                        &effective_target,
                        &dst_pin,
                        &dst_entry,
                        false,
                    )?;
                    let new_att = self
                        .build_attachment(&cred, dst_pin, &dst_entry, dst_last_step)
                        .await?;
                    let move_res = {
                        let mut ns_mut = ns.borrow_mut();
                        if let MoveSourceExpectation::Exact(expected) = expected_move_source
                            && src_pin.id() != expected
                        {
                            Err(Box::new((Errno::EACCES, new_att)))
                        } else {
                            ns_mut.try_move_mount(src_pin.id(), new_att)
                        }
                    };
                    if let Err(boxed) = move_res {
                        let (err, failed_att) = *boxed;
                        let _ = failed_att.mountpoint_open.close().await;
                        return Err(err);
                    }
                }
                let _ = self
                    .inner
                    .releases
                    .flush_scoped(cred.identity.id, &[])
                    .await;
                return Ok(vec![src_pin.id()]);
            }

            // 4. New filesystem mount (`fstype` required)
            let fstype_str = fstype.filter(|s| !s.is_empty()).ok_or(Errno::EINVAL)?;
            let kind = FsType::parse(fstype_str)?;
            if kind == FsType::Overlay {
                return Ok(vec![
                    self.mount_overlay_from_options(pid, target, flags, data.unwrap_or(""))
                        .await?,
                ]);
            }
            let is_unpriv = cred.identity.id != 0;
            let (dst_pin, dst_entry, dst_last_step) = self
                .walk_mount_target_no_symlinks(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    &StartAnchor::AtFdCwd,
                    target,
                    true,
                    is_unpriv,
                )
                .await?;
            let dst_last_step = self
                .resolve_fallback_last_step(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    &StartAnchor::AtFdCwd,
                    target,
                    &dst_pin,
                    &dst_entry,
                    dst_last_step,
                )
                .await;
            let ns_root = ns.borrow().root_anchor();
            let effective_target = self
                .canonical_mount_target_path(
                    &cred,
                    &ns,
                    &ns_root,
                    &dst_pin,
                    &dst_entry,
                    &dst_last_step,
                )
                .await?;
            Self::check_non_overlay_mount_target_policy(
                &ns,
                &effective_target,
                &dst_pin,
                &dst_entry,
                false,
            )?;

            let mut mnt_flags = MountFlags::from_accepted(clean);
            let mut locked_flags = 0u64;
            let owner_uid = if !is_unpriv {
                None
            } else {
                if !kind.is_user_mountable()
                    || !dst_entry.metadata.is_dir()
                    || dst_entry.metadata.uid != cred.identity.id
                {
                    return Err(Errno::EPERM);
                }
                mnt_flags.nosuid = true;
                mnt_flags.nodev = true;
                locked_flags |= mount_flags::MS_NOSUID | mount_flags::MS_NODEV;
                Some(cred.identity.id)
            };

            let resolved_source;
            let mut device_mount_guard: Option<Box<dyn std::any::Any>> = None;
            let device_source = if kind == FsType::Cowfs
                && !source.starts_with("volume:")
                && !source.starts_with("snapshot:")
                && !source.is_empty()
                && !source
                    .split_once(':')
                    .is_some_and(|(prefix, _)| !prefix.contains('/'))
            {
                let WalkResult::Found { pin, entry, .. } = walk(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    Some(bridge),
                    &StartAnchor::AtFdCwd,
                    source,
                    WalkFlags::FOLLOW_LAST,
                )
                .await?
                else {
                    return Err(Errno::ENOENT);
                };
                if pin.fstype() != FsType::DevTmpFs
                    || pin.effective_flags().nodev
                    || entry.metadata.file_type != FileType::CharDevice
                {
                    return Err(Errno::ENOTBLK);
                }
                let rdev = entry.metadata.rdev.as_deref().ok_or(Errno::ENOTBLK)?;
                resolved_source = if let Some(tag) = crate::vblk::mount_tag(rdev) {
                    format!("/dev/{tag}")
                } else if let Some(idx) = crate::loopdev::parse_loop_rdev(rdev) {
                    format!("/dev/loop{idx}")
                } else if let Some(name) = crate::dmcrypt::parse_dm_rdev(rdev) {
                    let cowfs_opts = crate::vblk::CowfsMountOptions::parse(data)?;
                    let want_writable = !mnt_flags.rdonly && !cowfs_opts.ro;
                    device_mount_guard =
                        pin.fs().acquire_device_mount_guard(rdev, want_writable)?;
                    format!("/dev/mapper/{name}")
                } else {
                    return Err(Errno::ENOTBLK);
                };
                &resolved_source
            } else {
                source
            };
            let mounted = self
                .inner
                .factory
                .mount_fs(&cred, kind, device_source, mnt_flags, data)
                .await?;
            if let Some(guard) = device_mount_guard {
                mounted.backing.add_release_guard(guard);
            }
            let root_open = self
                .open_path_ref(&cred, &mounted.backing, owner_uid, &mounted.root)
                .await?;
            let att = match self
                .build_attachment(&cred, dst_pin, &dst_entry, dst_last_step)
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    let _ = root_open.close().await;
                    return Err(e);
                }
            };

            let ns_id = ns.borrow().id();
            let mount_id = self.inner.alloc_mount_id();
            let mounted_prov = Rc::as_ptr(&mounted.backing.provider);
            let slot = MountSlot::new(
                mount_id,
                ns_id,
                mounted.root.node,
                mounted.backing,
                mnt_flags,
                locked_flags,
                owner_uid,
            );
            let src_label = if source.is_empty() {
                kind.as_str().to_string()
            } else {
                source.to_string()
            };
            self.commit_mount_entry(
                &ns,
                MountEntry {
                    slot,
                    parent: Some(att),
                    root: mounted.root,
                    root_open,
                    root_in_fs: mounted.root_in_fs,
                    source: src_label,
                },
            )
            .await?;
            let _ = self
                .inner
                .releases
                .flush_scoped(cred.identity.id, &[mounted_prov])
                .await;
            Ok(vec![mount_id])
        })
        .await
    }

    /// Mount an [`crate::overlayfs::OverlayFs`] from Linux-style `-o` mount options
    /// (`lowerdir=a:b[,upperdir=u,workdir=w]`).
    ///
    /// Resolves `target`, every `lowerdir`, `upperdir`, and `workdir` strictly via
    /// `walk_mount_target_no_symlinks` (zero intermediate or terminal symlink following), enforces
    /// same-filesystem non-overlapping `FsType::TmpFs` backing for volatile read-write upper
    /// layers, pins all backing mounts via [`MountBacking::add_release_guard`], locks `MS_RDONLY`
    /// on read-only overlays, and applies default immutable base paths for system targets.
    pub async fn mount_overlay_from_options(
        &self,
        pid: u32,
        target: &str,
        flags: u64,
        data: &str,
    ) -> Result<MountId> {
        self.with_caller(pid, async move {
            let clean_with_priv = mount_flags::accepted(flags)?;
            let clean = clean_with_priv & !mount_flags::MS_PRIVATE;
            if clean
                & (mount_flags::MS_REMOUNT
                    | mount_flags::MS_BIND
                    | mount_flags::MS_MOVE
                    | mount_flags::MS_REC)
                != 0
            {
                return Err(Errno::EINVAL);
            }

            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            if cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            let ctx_snap = fs_ctx.borrow().clone();
            let opts = crate::overlayfs::parse_overlay_mount_options(data)?;

            let (dst_pin, dst_entry, dst_last_step) = self
                .walk_mount_target_no_symlinks(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    &StartAnchor::AtFdCwd,
                    target,
                    true,
                    false,
                )
                .await?;
            let dst_last_step = self
                .resolve_fallback_last_step(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    &StartAnchor::AtFdCwd,
                    target,
                    &dst_pin,
                    &dst_entry,
                    dst_last_step,
                )
                .await;

            // Canonicalize the resolved mountpoint relative to the mount namespace root before
            // enforcing locked-target, volatile-overlay, and default base-path lock policies
            // (`B6` / `R2-B5`), defeating relative (`.`, `../etc`), aliased (`//etc`, `/etc/.`,
            // `/etc/./os-release`), `"/"`, and chroot-bypass spellings.
            let ns_root = ns.borrow().root_anchor();
            let effective_target = self
                .canonical_mount_target_path(
                    &cred,
                    &ns,
                    &ns_root,
                    &dst_pin,
                    &dst_entry,
                    &dst_last_step,
                )
                .await?;
            if crate::overlayfs::is_locked_base_mount_target(&effective_target)
                || dst_pin.fs().is_locked_base_handle(&dst_entry.handle)
            {
                return Err(Errno::EPERM);
            }
            if opts.upperdir.is_some() && !self.volatile_overlay_allowed() {
                return Err(Errno::EROFS);
            }
            if effective_target == "/" && ns.borrow().is_root_switched() {
                return Err(Errno::EPERM);
            }
            let inherited_locked = dst_pin.fs().locked_base_paths_under(&dst_entry.handle);
            let shadows_locked = crate::overlayfs::target_shadows_locked_base_path(&effective_target)
                || !inherited_locked.is_empty();

            let mut pins: Vec<MountPin> = Vec::with_capacity(opts.lowerdirs.len() + 2);
            let mut layers: Vec<crate::overlayfs::OverlayLayer> =
                Vec::with_capacity(opts.lowerdirs.len());
            for lower_path in &opts.lowerdirs {
                let (l_pin, l_entry, _) = self
                    .walk_mount_target_no_symlinks(
                        &cred,
                        &ns,
                        &ctx_snap,
                        &fds,
                        &StartAnchor::Root,
                        lower_path,
                        true,
                        false,
                    )
                    .await?;
                let l_fs = Rc::clone(l_pin.fs());
                for prev in &layers {
                    if crate::overlayfs::handles_overlap(&l_fs, &prev.root, &l_entry.handle).await?
                    {
                        return Err(Errno::EINVAL);
                    }
                }
                layers.push(crate::overlayfs::OverlayLayer {
                    fs: l_fs,
                    root: l_entry.handle,
                    label: lower_path.clone(),
                });
                pins.push(l_pin);
            }

            // R3-B1: Whenever an overlay mounts onto an ancestor that shadows immutable base
            // paths (e.g. `/etc`, `/usr`, `/usr/lib`, `/etc/os`, `/sysroot/etc`, or an already
            // mounted OverlayFs carrying locked base paths), the bottom-most lower layer MUST be
            // the exact underlying mounted target directory `(dst_pin.fs().id(), dst_entry.handle.node)`.
            if shadows_locked {
                let base = layers.last().ok_or(Errno::EINVAL)?;
                if base.fs.id() != dst_pin.fs().id() || base.root.node != dst_entry.handle.node {
                    return Err(Errno::EPERM);
                }
            }

            let upper_opt = match (&opts.upperdir, &opts.workdir) {
                (Some(upper_path), Some(work_path)) => {
                    let (u_pin, u_entry, _) = self
                        .walk_mount_target_no_symlinks(
                            &cred,
                            &ns,
                            &ctx_snap,
                            &fds,
                            &StartAnchor::Root,
                            upper_path,
                            true,
                            false,
                        )
                        .await?;
                    let (w_pin, w_entry, _) = self
                        .walk_mount_target_no_symlinks(
                            &cred,
                            &ns,
                            &ctx_snap,
                            &fds,
                            &StartAnchor::Root,
                            work_path,
                            true,
                            false,
                        )
                        .await?;
                    // Require same leaf volatile `tmpfs` backing — never persistent or stacked.
                    if u_pin.fs().id() != w_pin.fs().id()
                        || u_pin.fstype() != FsType::TmpFs
                        || w_pin.fstype() != FsType::TmpFs
                        || u_pin.fs().stack_depth() != 0
                    {
                        return Err(Errno::EINVAL);
                    }
                    if u_pin.effective_rdonly() || w_pin.effective_rdonly() {
                        return Err(Errno::EROFS);
                    }
                    let u_fs = Rc::clone(u_pin.fs());
                    if crate::overlayfs::handles_overlap(&u_fs, &u_entry.handle, &w_entry.handle)
                        .await?
                    {
                        return Err(Errno::EINVAL);
                    }
                    for layer in &layers {
                        if crate::overlayfs::handles_overlap(&u_fs, &layer.root, &u_entry.handle)
                            .await?
                            || crate::overlayfs::handles_overlap(&u_fs, &layer.root, &w_entry.handle)
                                .await?
                        {
                            return Err(Errno::EINVAL);
                        }
                    }
                    pins.push(u_pin);
                    pins.push(w_pin);
                    Some(crate::overlayfs::OverlayUpper {
                        fs: u_fs,
                        upper_root: u_entry.handle,
                        work_root: w_entry.handle,
                    })
                }
                (None, None) => None,
                _ => return Err(Errno::EINVAL),
            };

            let mut locked_base_paths = opts.locked_base_paths;
            for p in crate::overlayfs::default_locked_base_paths_for_target(&effective_target) {
                if !locked_base_paths.contains(&p) {
                    locked_base_paths.push(p);
                }
            }
            for p in inherited_locked {
                if !locked_base_paths.contains(&p) {
                    locked_base_paths.push(p);
                }
            }

            let mut mnt_flags = MountFlags::from_accepted(clean);
            let mut locked_flags = 0u64;
            let overlay_fs: Rc<dyn Filesystem> = match upper_opt {
                Some(upper) => {
                    let config = crate::overlayfs::OverlayConfig {
                        locked_base_paths,
                        max_lowers: crate::overlayfs::MAX_OVERLAY_LOWERS,
                        allow_volatile_upper: true,
                    };
                    Rc::new(crate::overlayfs::OverlayFs::new_rw(layers, upper, config)?)
                }
                None => {
                    mnt_flags.rdonly = true;
                    locked_flags |= mount_flags::MS_RDONLY;
                    let config = crate::overlayfs::OverlayConfig {
                        locked_base_paths,
                        max_lowers: crate::overlayfs::MAX_OVERLAY_LOWERS,
                        allow_volatile_upper: false,
                    };
                    Rc::new(crate::overlayfs::OverlayFs::new_ro(layers, config)?)
                }
            };

            let overlay_fstype = FsType::Overlay;
            let backing = Rc::new(MountBacking::new(Rc::clone(&overlay_fs), overlay_fstype));
            backing.add_release_guard(Box::new(pins));

            let root_handle = overlay_fs.root();
            let root_open = self
                .open_path_ref(&cred, &backing, None, &root_handle)
                .await?;
            let att = match self
                .build_attachment(&cred, dst_pin, &dst_entry, dst_last_step)
                .await
            {
                Ok(a) => a,
                Err(e) => {
                    let _ = root_open.close().await;
                    return Err(e);
                }
            };

            let ns_id = ns.borrow().id();
            let mount_id = self.inner.alloc_mount_id();
            let mounted_prov = Rc::as_ptr(&backing.provider);
            let slot = MountSlot::new(
                mount_id,
                ns_id,
                root_handle.node,
                backing,
                mnt_flags,
                locked_flags,
                None,
            );
            self.commit_mount_entry(
                &ns,
                MountEntry {
                    slot,
                    parent: Some(att),
                    root: root_handle,
                    root_open,
                    root_in_fs: "/".to_string(),
                    source: "overlay".to_string(),
                },
            )
            .await?;
            let _ = self
                .inner
                .releases
                .flush_scoped(cred.identity.id, &[mounted_prov])
                .await;
            Ok(mount_id)
        })
        .await
    }

    /// True when `root_id` is currently attached in `pid`'s mount namespace and every mount in its
    /// subtree (including `root_id` itself) belongs to `owned` (`#134` R6-H10 / R6-H11).
    pub fn subtree_all_owned(
        &self,
        pid: u32,
        root_id: MountId,
        owned: &std::collections::BTreeSet<MountId>,
    ) -> bool {
        self.snapshot_proc(pid)
            .is_ok_and(|(_, ns, _, _)| ns.borrow().subtree_all_owned(root_id, owned))
    }

    pub async fn umount2(&self, pid: u32, target: &str, flags: u32) -> Result<()> {
        self.umount2_expected(pid, target, flags, None).await
    }

    pub async fn umount2_expected(
        &self,
        pid: u32,
        target: &str,
        flags: u32,
        expected: Option<MountId>,
    ) -> Result<()> {
        self.umount2_inner(pid, target, flags, expected, None).await
    }

    /// Unmount `target` only when its top mount ID equals `expected` AND every mount in `target`'s
    /// subtree belongs to `owned` (`#134` R6-H10).
    ///
    /// Matches [`Self::umount2_expected`] by returning `Ok(())` without mutating the namespace when
    /// `target` resolves to a different mount ID (or `expected` is no longer attached). When
    /// `target` resolves to `expected` and any mount in its subtree is absent from `owned`, returns
    /// `Err(Errno::EBUSY)` strictly before aborting providers, syncing, or detaching anything.
    pub async fn umount2_expected_owned(
        &self,
        pid: u32,
        target: &str,
        flags: u32,
        expected: MountId,
        owned: &std::collections::BTreeSet<MountId>,
    ) -> Result<()> {
        self.umount2_inner(pid, target, flags, Some(expected), Some(owned))
            .await
    }

    async fn umount2_inner(
        &self,
        pid: u32,
        target: &str,
        flags: u32,
        expected: Option<MountId>,
        owned: Option<&std::collections::BTreeSet<MountId>>,
    ) -> Result<()> {
        self.with_caller(pid, async move {
            let clean = umount_flags::accepted(flags)?;
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            if clean & umount_flags::MNT_FORCE != 0 && cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }

            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            // R4-H20 (#134): When `UMOUNT_NOFOLLOW` is passed, reject BOTH intermediate (`ELOOP`)
            // and terminal (`EINVAL`) symlinks component-by-component instead of only the final
            // segment, so concurrent symlink swaps cannot redirect unmount/rollback onto another mount.
            let (pin, entry) = if clean & umount_flags::UMOUNT_NOFOLLOW != 0 {
                let (pin, entry, _) = self
                    .walk_umount_target_no_symlinks(
                        &cred,
                        &ns,
                        &ctx_snap,
                        &fds,
                        &StartAnchor::AtFdCwd,
                        target,
                    )
                    .await?;
                (pin, entry)
            } else {
                let resolved = walk(
                    &cred,
                    &ns,
                    &ctx_snap,
                    &fds,
                    Some(bridge),
                    &StartAnchor::AtFdCwd,
                    target,
                    WalkFlags::UMOUNT_FINAL | WalkFlags::FOLLOW_LAST,
                )
                .await?;
                let WalkResult::Found { pin, entry, .. } = resolved else {
                    return Err(Errno::ENOENT);
                };
                (pin, entry)
            };

            let target_id = pin.id();
            if expected.is_some_and(|id| id != target_id || !ns.borrow().contains_mount(id)) {
                return Ok(());
            }
            let root_node = pin.root_node();
            let owner_uid = pin.owner_uid();
            let provider = Rc::clone(pin.provider());
            let parent_prov = ns
                .borrow()
                .entry(target_id)
                .and_then(|e| e.parent.as_ref())
                .map(|att| Rc::as_ptr(att.parent_pin.provider()));
            // Drop `pin` BEFORE busy check so `umount2`'s own lookup pin does not count as busy!
            drop(pin);

            if entry.handle.node != root_node || !ns.borrow().contains_mount(target_id) {
                return Err(Errno::EINVAL);
            }
            if target_id == ns.borrow().root_mount_id()
                || (target_id == ctx_snap.root.pin.id()
                    && entry.handle.node == ctx_snap.root.handle.node)
            {
                return Err(Errno::EBUSY);
            }
            if cred.identity.id != 0 && owner_uid != Some(cred.identity.id) {
                return Err(Errno::EPERM);
            }
            if let Some(owned_set) = owned
                && !ns.borrow().subtree_all_owned(target_id, owned_set)
            {
                return Err(Errno::EBUSY);
            }

            if clean & umount_flags::MNT_FORCE != 0 {
                let subtree_providers: Vec<_> = {
                    let ns_ref = ns.borrow();
                    ns_ref
                        .collect_subtree_postorder(target_id)
                        .into_iter()
                        .filter_map(|id| {
                            ns_ref
                                .entry(id)
                                .map(|e| Rc::clone(&e.slot.backing.provider))
                        })
                        .collect()
                };
                if subtree_providers.is_empty() {
                    provider.force_abort();
                } else {
                    for p in subtree_providers {
                        p.force_abort();
                    }
                }
            }

            if clean & umount_flags::MNT_DETACH != 0 {
                let removed = if let Some(owned_set) = owned {
                    let mut ns_mut = ns.borrow_mut();
                    if expected.is_some_and(|id| id != target_id || !ns_mut.contains_mount(id)) {
                        return Ok(());
                    }
                    ns_mut.detach_subtree_if_owned(target_id, owned_set)?
                } else {
                    ns.borrow_mut().detach_subtree(target_id)?
                };
                drop(removed);
                let mut flush_provs = Vec::new();
                if let Some(pp) = parent_prov {
                    flush_provs.push(pp);
                }
                let _ = self
                    .inner
                    .releases
                    .flush_scoped(cred.identity.id, &flush_provs)
                    .await;
            } else {
                let cowfs = ns.borrow().entry(target_id).and_then(|e| {
                    (e.slot.backing.fstype == FsType::Cowfs).then(|| Rc::clone(&e.slot.backing.fs))
                });
                if let Some(fs) = cowfs {
                    ns.borrow().check_unmount(target_id)?;
                    fs.sync_fs(&cred).await?;
                }
                let removed = {
                    let mut ns_mut = ns.borrow_mut();
                    if let Some(owned_set) = owned {
                        if expected.is_some_and(|id| id != target_id || !ns_mut.contains_mount(id)) {
                            return Ok(());
                        }
                        if !ns_mut.subtree_all_owned(target_id, owned_set) {
                            return Err(Errno::EBUSY);
                        }
                    }
                    ns_mut.unmount_ordinary(target_id)?
                };
                let target_prov = Rc::as_ptr(&provider);
                drop(removed);
                let mut flush_provs = vec![target_prov];
                if let Some(pp) = parent_prov {
                    flush_provs.push(pp);
                }
                let _ = self
                    .inner
                    .releases
                    .flush_scoped(cred.identity.id, &flush_provs)
                    .await;
            }
            Ok(())
        })
        .await
    }

    pub fn unshare(&self, pid: u32, flags: u32) -> Result<()> {
        let clean = unshare_flags::accepted_unshare(flags)?;
        if clean == 0 {
            return Ok(());
        }
        let mut procs = self.inner.processes.borrow_mut();
        let proc_ctx = procs.get_mut(&pid).ok_or(Errno::ESRCH)?;

        if clean & unshare_flags::CLONE_NEWNS != 0 {
            if proc_ctx.cred.identity.id != 0 {
                return Err(Errno::EPERM);
            }
            // Linux `sys_unshare`: `CLONE_NEWNS` implies `CLONE_FS`.
            proc_ctx.fs_ctx.unshare();
            let new_ns_id = self.inner.alloc_ns_id();
            let (cloned_ns, slot_map) = proc_ctx
                .mnt_ns
                .borrow()
                .clone_private(new_ns_id, || self.inner.alloc_mount_id());
            let pin_map: HashMap<MountId, MountPin> = slot_map
                .into_iter()
                .map(|(old_id, slot)| (old_id, slot.pin()))
                .collect();
            {
                let mut ctx = proc_ctx.fs_ctx.borrow_mut();
                ctx.root.remap_pin(&pin_map);
                ctx.cwd.remap_pin(&pin_map);
            }
            let new_ns_rc = Rc::new(RefCell::new(cloned_ns));
            self.inner.register_namespace(&new_ns_rc);
            proc_ctx.mnt_ns = new_ns_rc;
        }

        if clean & unshare_flags::CLONE_FS != 0 {
            proc_ctx.fs_ctx.unshare();
        }
        if clean & unshare_flags::CLONE_FILES != 0 {
            proc_ctx.fds.unshare();
        }
        Ok(())
    }

    pub fn setns(&self, pid: u32, fd: Fd, nstype: u32) -> Result<()> {
        let mut procs = self.inner.processes.borrow_mut();
        let proc_ctx = procs.get_mut(&pid).ok_or(Errno::ESRCH)?;

        let file = proc_ctx.fds.borrow().get(fd)?;
        if file.access() == Access::Path {
            return Err(Errno::EBADF);
        }
        unshare_flags::accepted_setns(nstype)?;
        let ns_file = file.mount_ns().ok_or(Errno::EINVAL)?;
        if ns_file.instance_id != self.inner.instance_id {
            return Err(Errno::EINVAL);
        }
        if proc_ctx.cred.identity.id != 0 {
            return Err(Errno::EPERM);
        }
        if proc_ctx.fs_ctx.is_shared() {
            return Err(Errno::EINVAL);
        }
        let old_ns_root = proc_ctx.mnt_ns.borrow().root_anchor();
        if !proc_ctx.fs_ctx.borrow().root.same_anchor(&old_ns_root) {
            return Err(Errno::EINVAL);
        }

        let target_ns = Rc::clone(&ns_file.ns);
        self.inner.register_namespace(&target_ns);
        let root_anchor = target_ns.borrow().root_anchor();
        proc_ctx.mnt_ns = target_ns;
        {
            let mut ctx = proc_ctx.fs_ctx.borrow_mut();
            ctx.root = root_anchor.clone();
            ctx.cwd = root_anchor;
        }
        Ok(())
    }

    async fn statfs_on_pin(&self, cred: &Cred, pin: &MountPin) -> Result<abi::StatFs> {
        let raw = pin
            .guard_op(cred, false, false, pin.fs().statfs(cred))
            .await?;
        let eff = pin.effective_flags();
        let mut st_flags = eff.to_statfs_flags();
        if pin.fs().capabilities().open_survives_unlink
            == abi::contract::Support::Refused(Errno::EROFS)
        {
            st_flags |= statfs_flags::ST_RDONLY;
        }
        Ok(abi::StatFs {
            f_type: pin.fstype().magic(),
            bsize: raw.block_size,
            frsize: raw.block_size,
            blocks: raw.blocks,
            bfree: raw.blocks_free,
            bavail: raw.blocks_free,
            files: raw.files,
            ffree: raw.files_free,
            fsid: pin.fs().id().dev(),
            namelen: raw.name_max,
            flags: st_flags,
            fstype: pin.fstype().as_str().to_string(),
        })
    }

    pub async fn statfs(&self, pid: u32, anchor: StartAnchor, path: &str) -> Result<abi::StatFs> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                WalkFlags::FOLLOW_LAST,
            )
            .await?;
            let WalkResult::Found { pin, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            self.statfs_on_pin(&cred, &pin).await
        })
        .await
    }

    pub async fn fstatfs(&self, pid: u32, fd: Fd) -> Result<abi::StatFs> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            if let Some(pin) = file.mount_pin() {
                return self.statfs_on_pin(&cred, pin).await;
            }
            if let Some(pseudo_ty) = file.pseudo_fstype() {
                let raw = file.fs().statfs(&cred).await.unwrap_or(crate::StatFs {
                    block_size: 4096,
                    blocks: 0,
                    blocks_free: 0,
                    files: 0,
                    files_free: 0,
                    name_max: abi::NAME_MAX as u64,
                });
                return Ok(abi::StatFs {
                    f_type: pseudo_ty.magic(),
                    bsize: raw.block_size,
                    frsize: raw.block_size,
                    blocks: raw.blocks,
                    bfree: raw.blocks_free,
                    bavail: raw.blocks_free,
                    files: raw.files,
                    ffree: raw.files_free,
                    fsid: file.fs().id().dev(),
                    namelen: raw.name_max,
                    flags: 0,
                    fstype: pseudo_ty.as_str().into(),
                });
            }
            let raw = file.fs().statfs(&cred).await?;
            Ok(abi::StatFs {
                f_type: 0,
                bsize: raw.block_size,
                frsize: raw.block_size,
                blocks: raw.blocks,
                bfree: raw.blocks_free,
                bavail: raw.blocks_free,
                files: raw.files,
                ffree: raw.files_free,
                fsid: file.fs().id().dev(),
                namelen: raw.name_max,
                flags: 0,
                fstype: String::new(),
            })
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Path & *at filesystem operations + FD operations
    // -------------------------------------------------------------------------

    /// Open a path returning `(FileRef, Entry)` without inserting into `FdTable` (used by
    /// `openat` and `client-kernel` `proc_openat`).
    pub async fn open_file(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        oflags: u32,
        mode: u16,
    ) -> Result<(FileRef, Entry)> {
        let target = self.resolve_open(pid, anchor, path, oflags).await?;
        self.open_resolved(pid, target, oflags, mode).await
    }

    /// Resolve the mount, inode or parent/name once, including the target of a dangling link.
    pub async fn resolve_open(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        oflags: u32,
    ) -> Result<WalkResult> {
        self.with_caller(pid, async move {
            let options = OpenOptions::from_flags(oflags)?;
            let access = options.access()?;
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;

            let nofollow = oflags & abi::O_NOFOLLOW != 0;
            let must_dir = oflags & abi::O_DIRECTORY != 0;
            let is_creat = oflags & abi::O_CREAT != 0 && access != Access::Path;
            let is_excl = oflags & abi::O_EXCL != 0;

            let mut wflags = WalkFlags::empty();
            if !nofollow && !(is_creat && is_excl) {
                wflags |= WalkFlags::FOLLOW_LAST;
            }
            if must_dir
                && !is_creat
                && (wflags.contains(WalkFlags::FOLLOW_LAST) || access == Access::Path)
            {
                wflags |= WalkFlags::MUST_BE_DIR;
            }
            if is_creat {
                wflags |= WalkFlags::ALLOW_MISSING_LAST;
            }

            walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                wflags,
            )
            .await
        })
        .await
    }

    pub async fn open_resolved(
        &self,
        pid: u32,
        resolved: WalkResult,
        oflags: u32,
        mode: u16,
    ) -> Result<(FileRef, Entry)> {
        self.with_caller(pid, async move {
            let options = OpenOptions::from_flags(oflags)?;
            let access = options.access()?;
            let (cred, _, _, _) = self.snapshot_proc(pid)?;
            let must_dir = oflags & abi::O_DIRECTORY != 0;
            let is_creat = oflags & abi::O_CREAT != 0 && access != Access::Path;
            let is_excl = oflags & abi::O_EXCL != 0;
            match resolved {
                WalkResult::MissingLast {
                    parent_pin,
                    parent,
                    name,
                    trailing_slash,
                } => {
                    if trailing_slash || must_dir {
                        return Err(Errno::EISDIR);
                    }
                    if parent_pin.effective_rdonly() {
                        return Err(Errno::EROFS);
                    }
                    let (entry, open_ref) = parent_pin
                        .guard_op(
                            &cred,
                            true,
                            true,
                            parent_pin
                                .fs()
                                .create(&cred, &parent.handle, &name, mode, &options),
                        )
                        .await?;
                    let file_ref = FileRef::new_mounted_with_type(
                        parent_pin.clone(),
                        open_ref,
                        entry.handle.clone(),
                        Some(entry.metadata.file_type),
                        cred.clone(),
                        &options,
                        &self.inner.releases,
                    );
                    if (oflags & 0o4000) != 0 {
                        file_ref.set_nonblock(true);
                    }
                    if let Err(err) = self
                        .sync_dir_if_needed(&cred, &parent_pin, &parent.handle)
                        .await
                    {
                        let _ = file_ref.close().await;
                        return Err(err);
                    }
                    Ok((file_ref, entry))
                }
                WalkResult::Found {
                    pin, entry, magic, ..
                } => {
                    if is_creat && is_excl {
                        return Err(Errno::EEXIST);
                    }
                    match magic {
                        Some(MagicResolved::MountNs { instance_id, ns }) => {
                            if must_dir {
                                return Err(Errno::ENOTDIR);
                            }
                            if access.writes() || options.is_truncate() || access == Access::Exec {
                                return Err(Errno::EACCES);
                            }
                            let file_ref = FileRef::new_ns_on_nsfs(
                                Rc::clone(&self.inner.kern_mounts.nsfs),
                                instance_id,
                                ns,
                                access,
                                cred,
                                &self.inner.releases,
                            );
                            let ns_entry = Entry {
                                handle: file_ref.handle().clone(),
                                metadata: Metadata {
                                    file_type: FileType::File,
                                    mode: 0o444,
                                    nlink: 1,
                                    uid: 0,
                                    gid: 0,
                                    size: 0,
                                    atime: Default::default(),
                                    mtime: Default::default(),
                                    ctime: Default::default(),
                                    rdev: None,
                                    acl: false,
                                },
                            };
                            return Ok((file_ref, ns_entry));
                        }
                        Some(MagicResolved::OpenFile(orig))
                            if orig.is_virtual() || orig.mount_pin().is_none() =>
                        {
                            if entry.metadata.is_symlink() && access != Access::Path {
                                return Err(Errno::ELOOP);
                            }
                            if must_dir && !entry.metadata.is_dir() {
                                return Err(Errno::ENOTDIR);
                            }
                            if entry.metadata.is_dir()
                                && (access.writes() || options.is_truncate() || is_creat)
                            {
                                return Err(Errno::EISDIR);
                            }
                            if orig.is_pseudo() {
                                if orig.socket_file().is_some() {
                                    return Err(Errno::ENXIO);
                                }
                                if orig.pipe_file().is_some() || orig.anon_inode_file().is_some() {
                                    return Err(Errno::ENXIO);
                                }
                            }
                            if orig.is_virtual() {
                                if access.writes()
                                    || options.is_truncate()
                                    || access == Access::Exec
                                {
                                    return Err(Errno::EACCES);
                                }
                                let reopened = orig
                                    .reopen_virtual(access, cred, &self.inner.releases)
                                    .ok_or(Errno::EACCES)?;
                                return Ok((reopened, entry));
                            }
                            let open_ref = orig.fs().open(&cred, orig.handle(), &options).await?;
                            let is_trunc = options.is_truncate() && entry.metadata.is_file();
                            let refreshed_meta = if is_trunc {
                                orig.fs()
                                    .open_metadata(&open_ref)
                                    .await
                                    .unwrap_or(entry.metadata)
                            } else {
                                entry.metadata
                            };
                            let out_entry = Entry {
                                handle: orig.handle().clone(),
                                metadata: refreshed_meta,
                            };
                            let file_ref = FileRef::new(
                                Rc::clone(orig.fs()),
                                open_ref,
                                orig.handle().clone(),
                                cred,
                                &options,
                                &self.inner.releases,
                            );
                            if (oflags & 0o4000) != 0 {
                                file_ref.set_nonblock(true);
                            }
                            return Ok((file_ref, out_entry));
                        }
                        _ => {}
                    }

                    if entry.metadata.is_symlink() && access != Access::Path {
                        return Err(Errno::ELOOP);
                    }
                    if must_dir && !entry.metadata.is_dir() {
                        return Err(Errno::ENOTDIR);
                    }
                    if entry.metadata.is_dir()
                        && (access.writes() || options.is_truncate() || is_creat)
                    {
                        return Err(Errno::EISDIR);
                    }
                    if access != Access::Path && entry.metadata.is_socket() {
                        return Err(Errno::ENXIO);
                    }
                    let is_char_dev = entry.metadata.file_type == FileType::CharDevice;
                    let wants_write =
                        access != Access::Path && (access.writes() || options.is_truncate());
                    if access != Access::Path {
                        if is_char_dev && pin.effective_flags().nodev {
                            return Err(Errno::EACCES);
                        }
                        if access == Access::Exec && pin.effective_noexec() {
                            return Err(Errno::EACCES);
                        }
                        if wants_write && !is_char_dev && pin.effective_rdonly() {
                            return Err(Errno::EROFS);
                        }
                    }

                    let is_trunc = options.is_truncate() && entry.metadata.is_file();
                    let write_guard = if wants_write && !is_char_dev {
                        Some(pin.begin_write()?)
                    } else {
                        None
                    };
                    let open_ref = pin
                        .guard_op(
                            &cred,
                            is_trunc,
                            false,
                            pin.fs().open(&cred, &entry.handle, &options),
                        )
                        .await?;
                    let file_type = entry.metadata.file_type;
                    let file_ref = FileRef::new_mounted_with_type(
                        pin.clone(),
                        open_ref,
                        entry.handle.clone(),
                        Some(file_type),
                        cred.clone(),
                        &options,
                        &self.inner.releases,
                    );
                    if (oflags & 0o4000) != 0 {
                        file_ref.set_nonblock(true);
                    }
                    drop(write_guard);
                    if is_trunc && pin.effective_flags().synchronous {
                        if let Err(err) = pin
                            .guard_op(&cred, true, false, pin.fs().sync_all(file_ref.open_ref()))
                            .await
                        {
                            let _ = file_ref.close().await;
                            return Err(err);
                        }
                        pin.backing().record_sync();
                    }
                    let refreshed_meta = if is_trunc {
                        pin.guard_op(
                            &cred,
                            false,
                            false,
                            pin.fs().open_metadata(file_ref.open_ref()),
                        )
                        .await
                        .unwrap_or(entry.metadata)
                    } else {
                        entry.metadata
                    };
                    let out_entry = Entry {
                        handle: entry.handle,
                        metadata: refreshed_meta,
                    };
                    Ok((file_ref, out_entry))
                }
            }
        })
        .await
    }

    pub async fn openat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        oflags: u32,
        mode: u16,
    ) -> Result<Fd> {
        let (file_ref, _) = self.open_file(pid, anchor, path, oflags, mode).await?;
        let cloexec = oflags & O_CLOEXEC != 0;
        let (cred, _, _, fds) = self.snapshot_proc(pid)?;
        let prov = file_ref.mount_pin().map(|p| Rc::as_ptr(p.provider()));
        let res = fds.borrow_mut().insert(file_ref, cloexec);
        if res.is_err() {
            let provs: Vec<_> = prov.into_iter().collect();
            let _ = self
                .inner
                .releases
                .flush_scoped(cred.identity.id, &provs)
                .await;
        }
        res
    }

    pub async fn statat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        follow: bool,
    ) -> Result<abi::Stat> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let flags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                flags,
            )
            .await?;
            let WalkResult::Found {
                pin, entry, magic, ..
            } = resolved
            else {
                return Err(Errno::ENOENT);
            };
            if let Some(MagicResolved::MountNs { ns, .. }) = magic {
                let ns_ino = ns.borrow().id().0;
                let meta = Metadata {
                    file_type: FileType::File,
                    mode: 0o444,
                    nlink: 1,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    atime: Default::default(),
                    mtime: Default::default(),
                    ctime: Default::default(),
                    rdev: None,
                    acl: false,
                };
                return Ok(to_abi_stat(
                    pin.fs().id(),
                    NodeId {
                        ino: ns_ino,
                        generation: 1,
                    },
                    &meta,
                ));
            }
            Ok(to_abi_stat(
                &entry.handle.fs,
                entry.handle.node,
                &entry.metadata,
            ))
        })
        .await
    }

    pub async fn fstat(&self, pid: u32, fd: Fd) -> Result<abi::Stat> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            let meta = file.metadata_as(&cred).await?;
            Ok(to_abi_stat(file.fs().id(), file.handle().node, &meta))
        })
        .await
    }

    /// Descriptor attribute mutation (`fchmod`, `fchown`, `futimens`) acting with `pid`'s current
    /// credentials (contract §2.3).
    pub async fn fsetattr(&self, pid: u32, fd: Fd, attr: &SetAttr) -> Result<Metadata> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            file.setattr_as(&cred, attr).await
        })
        .await
    }

    async fn release_temp_open(pin: &MountPin, open: &crate::OpenRef) {
        if pin.health() == crate::mount::ProviderHealth::Connected {
            let _ = pin
                .provider()
                .guard_future(false, pin.fs().release(open))
                .await;
        }
    }

    pub async fn accessat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        mode: u16,
        follow: bool,
    ) -> Result<()> {
        if mode & !(abi::R_OK | abi::W_OK | abi::X_OK) != 0 {
            return Err(Errno::EINVAL);
        }
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let flags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                flags,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            if mode == abi::F_OK {
                return Ok(());
            }
            if mode & abi::W_OK != 0
                && !matches!(
                    entry.metadata.file_type,
                    FileType::CharDevice | FileType::Socket
                )
                && pin.effective_rdonly()
            {
                return Err(Errno::EROFS);
            }
            if mode & abi::X_OK != 0 && !entry.metadata.is_dir() && pin.effective_noexec() {
                return Err(Errno::EACCES);
            }
            if entry.metadata.is_dir() && mode == abi::X_OK {
                let mut searchable = false;
                return ensure_searchable(&cred, &pin, &entry.handle, &mut searchable).await;
            }
            let node = os_core::permissions::Node {
                ino: entry.handle.node.ino,
                directory: entry.metadata.is_dir(),
                owner: entry.metadata.uid,
                group: entry.metadata.gid,
                mode: entry.metadata.mode,
                links: entry.metadata.nlink,
                size: entry.metadata.size,
                file: None,
                rdev: entry.metadata.rdev.clone(),
                link: None,
                acl: None,
                default_acl: None,
            };
            if !entry.metadata.acl {
                inode::require(&cred.identity, &node, mode)
            } else if entry.metadata.is_socket() {
                self.check_acl_permission(&cred, &pin, &entry.handle, &node, mode)
                    .await
            } else {
                // Delegate ACL-bearing permission evaluation to the authoritative driver.
                if mode & abi::R_OK != 0 {
                    let mut opts = OpenOptions::new();
                    opts.read(true);
                    let open = pin
                        .guard_op(
                            &cred,
                            false,
                            false,
                            pin.fs().open(&cred, &entry.handle, &opts),
                        )
                        .await?;
                    Self::release_temp_open(&pin, &open).await;
                }
                if mode & abi::W_OK != 0 {
                    if entry.metadata.is_dir() {
                        let raw = pin
                            .guard_op(
                                &cred,
                                false,
                                false,
                                pin.fs().getxattr(&cred, &entry.handle, abi::ACL_ACCESS),
                            )
                            .await?;
                        let entries: os_core::acl::Entries =
                            serde_json::from_slice(&raw).map_err(|_| Errno::EIO)?;
                        let (acl_mode, acl_ext) = entries.split();
                        let mut acl_node = node.clone();
                        acl_node.mode = (acl_node.mode & !0o777) | acl_mode;
                        acl_node.acl = acl_ext;
                        inode::require(&cred.identity, &acl_node, abi::W_OK)?;
                    } else {
                        let mut opts = OpenOptions::new();
                        opts.write(true);
                        let open = pin
                            .guard_op(
                                &cred,
                                false,
                                false,
                                pin.fs().open(&cred, &entry.handle, &opts),
                            )
                            .await?;
                        Self::release_temp_open(&pin, &open).await;
                    }
                }
                if mode & abi::X_OK != 0 {
                    if entry.metadata.is_dir() {
                        let mut searchable = false;
                        ensure_searchable(&cred, &pin, &entry.handle, &mut searchable).await?;
                    } else {
                        let mut opts = OpenOptions::new();
                        opts.exec(true);
                        let open = pin
                            .guard_op(
                                &cred,
                                false,
                                false,
                                pin.fs().open(&cred, &entry.handle, &opts),
                            )
                            .await?;
                        Self::release_temp_open(&pin, &open).await;
                    }
                }
                Ok(())
            }
        })
        .await
    }

    pub async fn readlinkat(&self, pid: u32, anchor: StartAnchor, path: &str) -> Result<String> {
        if path.ends_with('/') {
            return Err(Errno::EINVAL);
        }
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                WalkFlags::empty(),
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            if !entry.metadata.is_symlink() {
                return Err(Errno::EINVAL);
            }
            pin.guard_op(
                &cred,
                false,
                false,
                pin.fs().read_link(&cred, &entry.handle),
            )
            .await
        })
        .await
    }

    pub async fn readdir(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
    ) -> Result<Vec<DirEntry>> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                WalkFlags::FOLLOW_LAST | WalkFlags::MUST_BE_DIR,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            pin.guard_op(&cred, false, false, pin.fs().read_dir(&cred, &entry.handle))
                .await
        })
        .await
    }

    pub async fn fd_readdir(&self, pid: u32, fd: Fd) -> Result<Vec<DirEntry>> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            if file.access() == Access::Path {
                return Err(Errno::EBADF);
            }
            if file.is_pseudo() {
                return Err(Errno::ENOTDIR);
            }
            let meta = file.metadata_as(&cred).await?;
            if !meta.is_dir() {
                return Err(Errno::ENOTDIR);
            }
            if let Some(pin) = file.mount_pin() {
                pin.guard_op(&cred, false, false, pin.fs().read_dir(&cred, file.handle()))
                    .await
            } else {
                file.fs().read_dir(&cred, file.handle()).await
            }
        })
        .await
    }

    pub async fn mkdirat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        mode: u16,
    ) -> Result<Entry> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            match walk_parent(&cred, &ns, &ctx_snap, &fds, Some(bridge), &anchor, path).await? {
                ParentResolution::Root { .. } | ParentResolution::DotOrDotDot { .. } => {
                    Err(Errno::EEXIST)
                }
                ParentResolution::Child(t) => {
                    if t.parent_pin.effective_rdonly() {
                        // POSIX/Linux: check whether the target entry already exists (`EEXIST`)
                        // BEFORE failing with `EROFS` on a read-only parent so `mkdir("/run")`
                        // and `mkdir("/root")` on RO `/` return `EEXIST` while creating new
                        // entries still returns `EROFS`.
                        match t
                            .parent_pin
                            .guard_op(
                                &cred,
                                false,
                                false,
                                t.parent_pin.fs().lookup(&cred, &t.parent.handle, &t.name),
                            )
                            .await
                        {
                            Ok(_) => return Err(Errno::EEXIST),
                            Err(Errno::ENOENT) => return Err(Errno::EROFS),
                            Err(e) => return Err(e),
                        }
                    }
                    let entry = t
                        .parent_pin
                        .guard_op(
                            &cred,
                            true,
                            true,
                            t.parent_pin
                                .fs()
                                .mkdir(&cred, &t.parent.handle, &t.name, mode),
                        )
                        .await?;
                    self.sync_dir_if_needed(&cred, &t.parent_pin, &t.parent.handle)
                        .await?;
                    Ok(entry)
                }
            }
        })
        .await
    }

    pub async fn mknodat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        mode: u16,
        rdev: &str,
    ) -> Result<Entry> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            match walk_parent(&cred, &ns, &ctx_snap, &fds, Some(bridge), &anchor, path).await? {
                ParentResolution::Root { .. } | ParentResolution::DotOrDotDot { .. } => {
                    Err(Errno::EEXIST)
                }
                ParentResolution::Child(t) => {
                    if t.trailing_slash {
                        return Err(Errno::ENOENT);
                    }
                    if t.parent_pin.effective_rdonly() {
                        return Err(Errno::EROFS);
                    }
                    let entry = t
                        .parent_pin
                        .guard_op(
                            &cred,
                            true,
                            true,
                            t.parent_pin
                                .fs()
                                .mknod(&cred, &t.parent.handle, &t.name, mode, rdev),
                        )
                        .await?;
                    self.sync_dir_if_needed(&cred, &t.parent_pin, &t.parent.handle)
                        .await?;
                    Ok(entry)
                }
            }
        })
        .await
    }

    async fn check_acl_permission(
        &self,
        cred: &Cred,
        pin: &MountPin,
        handle: &Handle,
        base_node: &os_core::permissions::Node,
        mode: u16,
    ) -> Result<()> {
        let root_cred = Cred {
            identity: os_core::permissions::Identity::root(),
            ..cred.clone()
        };
        let raw = pin
            .guard_op(
                cred,
                false,
                false,
                pin.fs().getxattr(&root_cred, handle, abi::ACL_ACCESS),
            )
            .await?;
        let entries: os_core::acl::Entries =
            serde_json::from_slice(&raw).map_err(|_| Errno::EIO)?;
        let (acl_mode, acl_ext) = entries.split();
        let mut acl_node = base_node.clone();
        acl_node.mode = (acl_node.mode & !0o777) | acl_mode;
        acl_node.acl = acl_ext;
        inode::require(&cred.identity, &acl_node, mode)
    }

    /// Create a Unix-domain socket inode (`S_IFSOCK`, `FileType::Socket`) in `pid`'s mount
    /// namespace and `chroot`, enforcing parent directory write+search permissions and `EROFS`.
    pub async fn mksockat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        mode: u16,
    ) -> Result<Entry> {
        let (entry, _, _, _) = self.mksockat_with_parent(pid, anchor, path, mode).await?;
        Ok(entry)
    }

    /// Variant of [`Self::mksockat`] that also returns the parent `(MountPin, Handle, name)` so a
    /// failed `bind(2)` rollback can remove ONLY the newly created `NodeId` via `unlink_if`.
    pub async fn mksockat_with_parent(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        mode: u16,
    ) -> Result<(Entry, MountPin, Handle, String)> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            match walk_parent(&cred, &ns, &ctx_snap, &fds, Some(bridge), &anchor, path).await? {
                ParentResolution::Root { .. } | ParentResolution::DotOrDotDot { .. } => {
                    Err(Errno::EEXIST)
                }
                ParentResolution::Child(t) => {
                    if t.trailing_slash {
                        return Err(Errno::ENOENT);
                    }
                    if t.parent_pin.effective_rdonly() {
                        return Err(Errno::EROFS);
                    }
                    let entry = t
                        .parent_pin
                        .guard_op(
                            &cred,
                            true,
                            true,
                            t.parent_pin
                                .fs()
                                .mksock(&cred, &t.parent.handle, &t.name, mode),
                        )
                        .await?;
                    self.sync_dir_if_needed(&cred, &t.parent_pin, &t.parent.handle)
                        .await?;
                    Ok((entry, t.parent_pin, t.parent.handle, t.name))
                }
            }
        })
        .await
    }

    /// Roll back a freshly created inode ONLY if `(parent, name)` still points to `expected`.
    pub async fn rollback_created_inode(
        &self,
        pid: u32,
        pin: &MountPin,
        parent: &Handle,
        name: &str,
        expected: NodeId,
    ) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, _, _) = self.snapshot_proc(pid)?;
            pin.guard_op(
                &cred,
                true,
                true,
                pin.fs().unlink_if(&cred, parent, name, expected),
            )
            .await?;
            self.sync_dir_if_needed(&cred, pin, parent).await?;
            Ok(())
        })
        .await
    }

    /// Resolve a socket pathname for `connect(2)` or `sendto(2)` in `pid`'s mount namespace and
    /// `chroot`, verifying the target is a `FileType::Socket` inode (`ECONNREFUSED` otherwise) and
    /// enforcing DAC + POSIX ACL write permission (`W_OK`, returning `EACCES` if denied).
    pub async fn resolve_socket_inode(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
    ) -> Result<Entry> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                WalkFlags::FOLLOW_LAST,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            if !entry.metadata.is_socket() {
                return Err(Errno::ECONNREFUSED);
            }
            let node = os_core::permissions::Node {
                ino: entry.handle.node.ino,
                directory: false,
                owner: entry.metadata.uid,
                group: entry.metadata.gid,
                mode: entry.metadata.mode,
                links: entry.metadata.nlink,
                size: entry.metadata.size,
                file: None,
                rdev: None,
                link: None,
                acl: None,
                default_acl: None,
            };
            if !entry.metadata.acl {
                inode::require(&cred.identity, &node, abi::W_OK)?;
            } else {
                self.check_acl_permission(&cred, &pin, &entry.handle, &node, abi::W_OK)
                    .await?;
            }
            Ok(entry)
        })
        .await
    }

    /// Borrow a cloned open file description (`FileRef`) from `pid`'s fd table (`SCM_RIGHTS` send).
    pub fn get_file(&self, pid: u32, fd: Fd) -> Result<FileRef> {
        let fds = self.process_fds(pid)?;
        fds.borrow().get(fd)
    }

    /// Install an existing open file description (`FileRef`) into `pid`'s fd table (`SCM_RIGHTS` recv).
    pub fn insert_file(&self, pid: u32, file: FileRef, cloexec: bool) -> Result<Fd> {
        let fds = self.process_fds(pid)?;
        fds.borrow_mut().insert(file, cloexec)
    }

    pub async fn symlinkat(
        &self,
        pid: u32,
        target: &str,
        anchor: StartAnchor,
        path: &str,
    ) -> Result<Entry> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            match walk_parent(&cred, &ns, &ctx_snap, &fds, Some(bridge), &anchor, path).await? {
                ParentResolution::Root { .. } | ParentResolution::DotOrDotDot { .. } => {
                    Err(Errno::EEXIST)
                }
                ParentResolution::Child(t) => {
                    if t.trailing_slash {
                        return Err(Errno::ENOENT);
                    }
                    if t.parent_pin.effective_rdonly() {
                        return Err(Errno::EROFS);
                    }
                    let entry = t
                        .parent_pin
                        .guard_op(
                            &cred,
                            true,
                            true,
                            t.parent_pin
                                .fs()
                                .symlink(&cred, &t.parent.handle, &t.name, target),
                        )
                        .await?;
                    self.sync_dir_if_needed(&cred, &t.parent_pin, &t.parent.handle)
                        .await?;
                    Ok(entry)
                }
            }
        })
        .await
    }

    async fn node_for_perm(
        cred: &Cred,
        pin: &MountPin,
        entry: &Entry,
    ) -> Result<os_core::permissions::Node> {
        let mut node = os_core::permissions::Node {
            ino: entry.handle.node.ino,
            directory: entry.metadata.is_dir(),
            owner: entry.metadata.uid,
            group: entry.metadata.gid,
            mode: entry.metadata.mode,
            links: entry.metadata.nlink,
            size: entry.metadata.size,
            file: None,
            rdev: entry.metadata.rdev.clone(),
            link: None,
            acl: None,
            default_acl: None,
        };
        if entry.metadata.acl {
            match pin
                .guard_op(
                    cred,
                    false,
                    false,
                    pin.fs().getxattr(cred, &entry.handle, abi::ACL_ACCESS),
                )
                .await
            {
                Ok(raw) => {
                    let entries: os_core::acl::Entries =
                        serde_json::from_slice(&raw).map_err(|_| Errno::EIO)?;
                    let (acl_mode, acl_ext) = entries.split();
                    node.mode = (node.mode & !0o777) | acl_mode;
                    node.acl = acl_ext;
                }
                Err(Errno::ENODATA | Errno::EOPNOTSUPP) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(node)
    }

    fn is_mountpoint_in_pin_ns(
        &self,
        default_ns: &Rc<RefCell<MountNamespace>>,
        pin: &MountPin,
        dir_node: NodeId,
        name: &str,
        item_node: Option<NodeId>,
    ) -> bool {
        if pin.is_detached() {
            return pin.detached_dir_has_mountpoint(pin.id(), dir_node, name)
                || item_node.is_some_and(|n| pin.detached_topmost_at(pin.id(), n).is_some());
        }
        let target_ns = if default_ns.borrow().id() == pin.ns_id() {
            Rc::clone(default_ns)
        } else {
            self.inner
                .namespace_by_id(pin.ns_id())
                .unwrap_or_else(|| Rc::clone(default_ns))
        };
        let ns_ref = target_ns.borrow();
        ns_ref.has_mountpoint_at_name(pin.id(), dir_node, name)
            || item_node.is_some_and(|n| ns_ref.is_mountpoint(pin.id(), n))
    }

    pub async fn unlinkat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        rmdir: bool,
    ) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            match walk_parent(&cred, &ns, &ctx_snap, &fds, Some(bridge), &anchor, path).await? {
                ParentResolution::Root { .. } => {
                    Err(if rmdir { Errno::EBUSY } else { Errno::EISDIR })
                }
                ParentResolution::DotOrDotDot { dot, .. } => {
                    if rmdir {
                        Err(if dot == "." {
                            Errno::EINVAL
                        } else {
                            Errno::ENOTEMPTY
                        })
                    } else {
                        Err(Errno::EISDIR)
                    }
                }
                ParentResolution::Child(t) => {
                    if t.parent_pin.effective_rdonly() {
                        return Err(Errno::EROFS);
                    }
                    let child = t
                        .parent_pin
                        .guard_op(
                            &cred,
                            false,
                            false,
                            t.parent_pin.fs().lookup(&cred, &t.parent.handle, &t.name),
                        )
                        .await?;
                    if !rmdir && t.trailing_slash {
                        return Err(if child.metadata.is_dir() {
                            Errno::EISDIR
                        } else {
                            Errno::ENOTDIR
                        });
                    }
                    let is_mp = self.is_mountpoint_in_pin_ns(
                        &ns,
                        &t.parent_pin,
                        t.parent.handle.node,
                        &t.name,
                        Some(child.handle.node),
                    );
                    if is_mp {
                        let dir_node = Self::node_for_perm(&cred, &t.parent_pin, &t.parent).await?;
                        let child_node = Self::node_for_perm(&cred, &t.parent_pin, &child).await?;
                        inode::may_delete(&cred.identity, &dir_node, &child_node)?;
                        if rmdir && !child.metadata.is_dir() {
                            return Err(Errno::ENOTDIR);
                        }
                        if !rmdir && child.metadata.is_dir() {
                            return Err(Errno::EISDIR);
                        }
                        return Err(Errno::EBUSY);
                    }
                    if rmdir {
                        t.parent_pin
                            .guard_op(
                                &cred,
                                true,
                                true,
                                t.parent_pin.fs().rmdir(&cred, &t.parent.handle, &t.name),
                            )
                            .await?;
                    } else {
                        t.parent_pin
                            .guard_op(
                                &cred,
                                true,
                                true,
                                t.parent_pin.fs().unlink(&cred, &t.parent.handle, &t.name),
                            )
                            .await?;
                    }
                    self.sync_dir_if_needed(&cred, &t.parent_pin, &t.parent.handle)
                        .await?;
                    Ok(())
                }
            }
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn renameat(
        &self,
        pid: u32,
        from_anchor: StartAnchor,
        from: &str,
        to_anchor: StartAnchor,
        to: &str,
        flags: RenameFlags,
    ) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;

            let src = match walk_parent(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &from_anchor,
                from,
            )
            .await?
            {
                ParentResolution::Root { .. } | ParentResolution::DotOrDotDot { .. } => {
                    return Err(Errno::EBUSY);
                }
                ParentResolution::Child(t) => t,
            };

            let dst = match walk_parent(&cred, &ns, &ctx_snap, &fds, Some(bridge), &to_anchor, to)
                .await?
            {
                ParentResolution::Root { .. } | ParentResolution::DotOrDotDot { .. } => {
                    return Err(Errno::EBUSY);
                }
                ParentResolution::Child(t) => t,
            };

            // Cross-MountId check (`EXDEV` even between two bind mounts of the same `Filesystem`!).
            if src.parent_pin.id() != dst.parent_pin.id() {
                return Err(Errno::EXDEV);
            }
            if src.parent_pin.effective_rdonly() {
                return Err(Errno::EROFS);
            }

            let src_entry = src
                .parent_pin
                .guard_op(
                    &cred,
                    false,
                    false,
                    src.parent_pin
                        .fs()
                        .lookup(&cred, &src.parent.handle, &src.name),
                )
                .await?;
            if src.trailing_slash && !src_entry.metadata.is_dir() {
                return Err(Errno::ENOTDIR);
            }

            let dst_existing = dst
                .parent_pin
                .guard_op(
                    &cred,
                    false,
                    false,
                    dst.parent_pin
                        .fs()
                        .lookup(&cred, &dst.parent.handle, &dst.name),
                )
                .await;
            let dst_entry = match dst_existing {
                Ok(e) => Some(e),
                Err(Errno::ENOENT) => None,
                Err(e) => return Err(e),
            };
            match &dst_entry {
                Some(d) => {
                    if dst.trailing_slash && !d.metadata.is_dir() {
                        return Err(Errno::ENOTDIR);
                    }
                    if src_entry.metadata.is_dir() && !d.metadata.is_dir() {
                        return Err(Errno::ENOTDIR);
                    }
                    if !src_entry.metadata.is_dir() && d.metadata.is_dir() {
                        return Err(Errno::EISDIR);
                    }
                }
                None => {
                    if dst.trailing_slash {
                        return Err(Errno::ENOENT);
                    }
                }
            }
            let dst_node = dst_entry.as_ref().map(|e| e.handle.node);

            let is_mp = self.is_mountpoint_in_pin_ns(
                &ns,
                &src.parent_pin,
                src.parent.handle.node,
                &src.name,
                Some(src_entry.handle.node),
            ) || self.is_mountpoint_in_pin_ns(
                &ns,
                &dst.parent_pin,
                dst.parent.handle.node,
                &dst.name,
                dst_node,
            );
            if is_mp {
                let src_dir_node = Self::node_for_perm(&cred, &src.parent_pin, &src.parent).await?;
                let src_item_node = Self::node_for_perm(&cred, &src.parent_pin, &src_entry).await?;
                inode::may_delete(&cred.identity, &src_dir_node, &src_item_node)?;
                let dst_dir_node = Self::node_for_perm(&cred, &dst.parent_pin, &dst.parent).await?;
                if let Some(ref dst_e) = dst_entry {
                    let dst_item_node = Self::node_for_perm(&cred, &dst.parent_pin, dst_e).await?;
                    inode::may_delete(&cred.identity, &dst_dir_node, &dst_item_node)?;
                } else {
                    inode::may_create(
                        &cred.identity,
                        &dst_dir_node,
                        dst.parent.metadata.nlink == 0,
                    )?;
                }
                return Err(Errno::EBUSY);
            }

            src.parent_pin
                .guard_op(
                    &cred,
                    true,
                    true,
                    src.parent_pin.fs().rename(
                        &cred,
                        &src.parent.handle,
                        &src.name,
                        &dst.parent.handle,
                        &dst.name,
                        flags,
                    ),
                )
                .await?;
            self.sync_dir_if_needed(&cred, &src.parent_pin, &src.parent.handle)
                .await?;
            if dst.parent.handle.node != src.parent.handle.node {
                self.sync_dir_if_needed(&cred, &dst.parent_pin, &dst.parent.handle)
                    .await?;
            }
            Ok(())
        })
        .await
    }

    pub async fn linkat(
        &self,
        pid: u32,
        from_anchor: StartAnchor,
        from: &str,
        to_anchor: StartAnchor,
        to: &str,
        follow: bool,
    ) -> Result<Entry> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;

            let wflags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let old_res = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &from_anchor,
                from,
                wflags,
            )
            .await?;
            let WalkResult::Found {
                pin: old_pin,
                entry: old_entry,
                magic,
                ..
            } = old_res
            else {
                return Err(Errno::ENOENT);
            };
            if matches!(magic, Some(MagicResolved::MountNs { .. })) || old_entry.metadata.is_dir() {
                return Err(Errno::EPERM);
            }

            let dst = match walk_parent(&cred, &ns, &ctx_snap, &fds, Some(bridge), &to_anchor, to)
                .await?
            {
                ParentResolution::Root { .. } | ParentResolution::DotOrDotDot { .. } => {
                    return Err(Errno::EEXIST);
                }
                ParentResolution::Child(t) => t,
            };

            if old_pin.id() != dst.parent_pin.id() {
                return Err(Errno::EXDEV);
            }
            if dst.trailing_slash {
                return Err(Errno::ENOENT);
            }
            if dst.parent_pin.effective_rdonly() {
                return Err(Errno::EROFS);
            }

            let entry = dst
                .parent_pin
                .guard_op(
                    &cred,
                    true,
                    true,
                    dst.parent_pin.fs().link(
                        &cred,
                        &old_entry.handle,
                        &dst.parent.handle,
                        &dst.name,
                    ),
                )
                .await?;
            self.sync_dir_if_needed(&cred, &dst.parent_pin, &dst.parent.handle)
                .await?;
            Ok(entry)
        })
        .await
    }

    pub async fn setattrat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        attr: &SetAttr,
        follow: bool,
    ) -> Result<Metadata> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let flags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                flags,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            if pin.effective_rdonly() {
                return Err(Errno::EROFS);
            }
            let meta = pin
                .guard_op(
                    &cred,
                    true,
                    true,
                    pin.fs().setattr(&cred, &entry.handle, attr),
                )
                .await?;
            self.sync_object_if_needed(&cred, &pin, &entry.handle)
                .await?;
            Ok(meta)
        })
        .await
    }

    pub async fn getxattrat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        name: &str,
        follow: bool,
    ) -> Result<Vec<u8>> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let flags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                flags,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            pin.guard_op(
                &cred,
                false,
                false,
                pin.fs().getxattr(&cred, &entry.handle, name),
            )
            .await
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn setxattrat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        name: &str,
        value: &[u8],
        xflags: XattrFlags,
        follow: bool,
    ) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let flags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                flags,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            if pin.effective_rdonly() {
                return Err(Errno::EROFS);
            }
            pin.guard_op(
                &cred,
                true,
                true,
                pin.fs().setxattr(&cred, &entry.handle, name, value, xflags),
            )
            .await?;
            self.sync_object_if_needed(&cred, &pin, &entry.handle)
                .await?;
            Ok(())
        })
        .await
    }

    pub async fn listxattrat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        follow: bool,
    ) -> Result<Vec<String>> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let flags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                flags,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            pin.guard_op(
                &cred,
                false,
                false,
                pin.fs().listxattr(&cred, &entry.handle),
            )
            .await
        })
        .await
    }

    pub async fn removexattrat(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        name: &str,
        follow: bool,
    ) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let flags = if follow {
                WalkFlags::FOLLOW_LAST
            } else {
                WalkFlags::empty()
            };
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                flags,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            if pin.effective_rdonly() {
                return Err(Errno::EROFS);
            }
            pin.guard_op(
                &cred,
                true,
                true,
                pin.fs().removexattr(&cred, &entry.handle, name),
            )
            .await?;
            self.sync_object_if_needed(&cred, &pin, &entry.handle)
                .await?;
            Ok(())
        })
        .await
    }

    pub async fn read(&self, pid: u32, fd: Fd, buf: &mut [u8]) -> Result<usize> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            let io_ctx = if !buf.is_empty() {
                io_device_key_for_file(&file).and_then(|dev| {
                    self.inner
                        .io_hook
                        .borrow()
                        .clone()
                        .map(|hook| (hook, dev, file.is_nonblock()))
                })
            } else {
                None
            };
            if let Some((ref hook, ref dev, nonblock)) = io_ctx {
                hook.pace_io(pid, dev, false, buf.len() as u64, nonblock)
                    .await?;
            }
            let n = file.read_as(&cred, buf).await?;
            if n > 0
                && let Some((ref hook, ref dev, _)) = io_ctx
            {
                hook.record_io(pid, dev, false, n as u64);
            }
            Ok(n)
        })
        .await
    }

    pub async fn write(&self, pid: u32, fd: Fd, buf: &[u8]) -> Result<usize> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            let io_ctx = if !buf.is_empty() {
                io_device_key_for_file(&file).and_then(|dev| {
                    self.inner
                        .io_hook
                        .borrow()
                        .clone()
                        .map(|hook| (hook, dev, file.is_nonblock()))
                })
            } else {
                None
            };
            if let Some((ref hook, ref dev, nonblock)) = io_ctx {
                hook.pace_io(pid, dev, true, buf.len() as u64, nonblock)
                    .await?;
            }
            let n = file.write_as(&cred, buf).await?;
            if n > 0
                && let Some((ref hook, ref dev, _)) = io_ctx
            {
                hook.record_io(pid, dev, true, n as u64);
            }
            Ok(n)
        })
        .await
    }

    /// Read directly from a resolved [`FileRef`] at `offset` while enforcing the installed
    /// [`VfsIoHook`] (`io.max` pacing + `io.stat` accounting), used by path-based `Call::Pread`.
    pub async fn read_file_at_paced(
        &self,
        pid: u32,
        file: &FileRef,
        buf: &mut [u8],
        offset: u64,
    ) -> Result<usize> {
        self.with_caller(pid, async move {
            let (cred, _, _, _) = self.snapshot_proc(pid)?;
            let io_ctx = if !buf.is_empty() {
                io_device_key_for_file(file).and_then(|dev| {
                    self.inner
                        .io_hook
                        .borrow()
                        .clone()
                        .map(|hook| (hook, dev, file.is_nonblock()))
                })
            } else {
                None
            };
            if let Some((ref hook, ref dev, nonblock)) = io_ctx {
                hook.pace_io(pid, dev, false, buf.len() as u64, nonblock)
                    .await?;
            }
            let n = file.read_at_as(&cred, buf, offset).await?;
            if n > 0
                && let Some((ref hook, ref dev, _)) = io_ctx
            {
                hook.record_io(pid, dev, false, n as u64);
            }
            Ok(n)
        })
        .await
    }

    pub async fn pread(&self, pid: u32, fd: Fd, buf: &mut [u8], offset: u64) -> Result<usize> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            let io_ctx = if !buf.is_empty() {
                io_device_key_for_file(&file).and_then(|dev| {
                    self.inner
                        .io_hook
                        .borrow()
                        .clone()
                        .map(|hook| (hook, dev, file.is_nonblock()))
                })
            } else {
                None
            };
            if let Some((ref hook, ref dev, nonblock)) = io_ctx {
                hook.pace_io(pid, dev, false, buf.len() as u64, nonblock)
                    .await?;
            }
            let n = file.read_at_as(&cred, buf, offset).await?;
            if n > 0
                && let Some((ref hook, ref dev, _)) = io_ctx
            {
                hook.record_io(pid, dev, false, n as u64);
            }
            Ok(n)
        })
        .await
    }

    pub async fn pwrite(&self, pid: u32, fd: Fd, buf: &[u8], offset: u64) -> Result<usize> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            let io_ctx = if !buf.is_empty() {
                io_device_key_for_file(&file).and_then(|dev| {
                    self.inner
                        .io_hook
                        .borrow()
                        .clone()
                        .map(|hook| (hook, dev, file.is_nonblock()))
                })
            } else {
                None
            };
            if let Some((ref hook, ref dev, nonblock)) = io_ctx {
                hook.pace_io(pid, dev, true, buf.len() as u64, nonblock)
                    .await?;
            }
            let n = file.write_at_as(&cred, buf, offset).await?;
            if n > 0
                && let Some((ref hook, ref dev, _)) = io_ctx
            {
                hook.record_io(pid, dev, true, n as u64);
            }
            Ok(n)
        })
        .await
    }

    pub async fn lseek(&self, pid: u32, fd: Fd, from: SeekFrom) -> Result<u64> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            file.seek_as(&cred, from).await
        })
        .await
    }

    pub async fn ftruncate(&self, pid: u32, fd: Fd, size: u64) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            file.set_len_as(&cred, size).await
        })
        .await
    }

    pub async fn fsync(&self, pid: u32, fd: Fd) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            file.sync_all_as(&cred).await
        })
        .await
    }

    pub async fn fdatasync(&self, pid: u32, fd: Fd) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            file.sync_data_as(&cred).await
        })
        .await
    }

    pub fn dup(&self, pid: u32, fd: Fd, min: Fd, cloexec: bool) -> Result<Fd> {
        let fds = self.process_fds(pid)?;
        fds.borrow_mut().dup(fd, min, cloexec)
    }

    pub async fn dup2(&self, pid: u32, old: Fd, new: Fd) -> Result<Fd> {
        let (cred, _, _, fds) = self.snapshot_proc(pid)?;
        let old_prov = fds
            .borrow()
            .get(new)
            .ok()
            .and_then(|f| f.mount_pin().map(|p| Rc::as_ptr(p.provider())));
        let res = fds.dup2(old, new).await;
        let provs: Vec<_> = old_prov.into_iter().collect();
        let _ = self
            .inner
            .releases
            .flush_scoped(cred.identity.id, &provs)
            .await;
        res
    }

    pub async fn close(&self, pid: u32, fd: Fd) -> Result<()> {
        let (cred, _, _, fds) = self.snapshot_proc(pid)?;
        let old_prov = fds
            .borrow()
            .get(fd)
            .ok()
            .and_then(|f| f.mount_pin().map(|p| Rc::as_ptr(p.provider())));
        let res = fds.close(fd).await;
        let provs: Vec<_> = old_prov.into_iter().collect();
        let _ = self
            .inner
            .releases
            .flush_scoped(cred.identity.id, &provs)
            .await;
        res
    }

    // -------------------------------------------------------------------------
    // Chroot- & MountNamespace-faithful executable + `#!` shebang resolver
    // -------------------------------------------------------------------------

    async fn open_exec_candidate(
        &self,
        cred: &Cred,
        ns: &Rc<RefCell<MountNamespace>>,
        ctx: &crate::context::FsContext,
        fds: &impl crate::walk::FdLookup,
        candidate: &str,
    ) -> Result<(MountPin, Entry, FileRef)> {
        let bridge: &dyn ProcBridge = &*self.inner;
        let resolved = walk(
            cred,
            ns,
            ctx,
            fds,
            Some(bridge),
            &StartAnchor::AtFdCwd,
            candidate,
            WalkFlags::FOLLOW_LAST,
        )
        .await?;
        let WalkResult::Found {
            pin, entry, magic, ..
        } = resolved
        else {
            return Err(Errno::ENOENT);
        };
        if matches!(magic, Some(MagicResolved::MountNs { .. })) || !entry.metadata.is_file() {
            return Err(Errno::EACCES);
        }
        if pin.effective_noexec() {
            return Err(Errno::EACCES);
        }
        if entry.metadata.size > abi::EXEC_MAX {
            return Err(Errno::E2BIG);
        }

        let mut exec_opts = OpenOptions::new();
        exec_opts.exec(true);
        let open_ref = pin
            .guard_op(
                cred,
                false,
                false,
                pin.fs().open(cred, &entry.handle, &exec_opts),
            )
            .await?;
        let file_ref = FileRef::new_mounted_with_type(
            pin.clone(),
            open_ref,
            entry.handle.clone(),
            Some(entry.metadata.file_type),
            cred.clone(),
            &exec_opts,
            &self.inner.releases,
        );
        Ok((pin, entry, file_ref))
    }

    /// Resolve an executable (with optional `PATH` search and up to [`MAX_SHEBANG_DEPTH`] = 4
    /// levels of `#!` shebang expansion) strictly within `pid`'s `MountNamespace` and `FsContext`.
    pub async fn resolve_exec(
        &self,
        pid: u32,
        file: &str,
        argv: Vec<String>,
        path_env: Option<&str>,
        search_path: bool,
    ) -> Result<ResolvedExec> {
        self.with_caller(pid, async move {
            if file.is_empty() {
                return Err(Errno::ENOENT);
            }
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();

            let mut cur_argv = if argv.is_empty() {
                vec![file.to_string()]
            } else {
                argv
            };

            // Step 1: Initial candidate resolution (`PATH` search when bare name & `search_path`).
            let (mut matched_path, mut pin, mut entry, mut file_ref) =
                if file.contains('/') || !search_path {
                    let (p, e, f) = self
                        .open_exec_candidate(&cred, &ns, &ctx_snap, &fds, file)
                        .await?;
                    (file.to_string(), p, e, f)
                } else {
                    let path_str = path_env.unwrap_or("/usr/bin");
                    let mut saw_eacces = false;
                    let mut found = None;
                    for dir in path_str.split(':') {
                        let candidate = if dir.is_empty() {
                            file.to_string()
                        } else if dir == "/" {
                            format!("/{file}")
                        } else {
                            format!("{}/{file}", dir.trim_end_matches('/'))
                        };
                        match self
                            .open_exec_candidate(&cred, &ns, &ctx_snap, &fds, &candidate)
                            .await
                        {
                            Ok((p, e, f)) => {
                                found = Some((candidate, p, e, f));
                                break;
                            }
                            Err(Errno::ENOENT | Errno::ENOTDIR) => continue,
                            Err(Errno::EACCES) => {
                                saw_eacces = true;
                                continue;
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    match found {
                        Some(hit) => hit,
                        None => {
                            return Err(if saw_eacces {
                                Errno::EACCES
                            } else {
                                Errno::ENOENT
                            });
                        }
                    }
                };

            // Step 2: `#!` shebang loop (bounded by `MAX_SHEBANG_DEPTH = 4`).
            let mut depth = 0usize;
            loop {
                let mut buf = [0u8; BINPRM_BUF_SIZE];
                let read_res = file_ref.read_at_as(&cred, &mut buf, 0).await;
                let n = match read_res {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = file_ref.close().await;
                        return Err(e);
                    }
                };
                let header = &buf[..n];

                if header.starts_with(b"#!") {
                    let _ = file_ref.close().await;
                    if depth >= MAX_SHEBANG_DEPTH {
                        return Err(Errno::ELOOP);
                    }
                    let (interp, opt_arg) = parse_shebang(header, n == BINPRM_BUF_SIZE)?;
                    let mut next_argv = Vec::with_capacity(2 + cur_argv.len());
                    next_argv.push(interp.clone());
                    if let Some(arg) = opt_arg {
                        next_argv.push(arg);
                    }
                    next_argv.push(matched_path);
                    if cur_argv.len() > 1 {
                        next_argv.extend_from_slice(&cur_argv[1..]);
                    }
                    cur_argv = next_argv;

                    // `#!` interpreters are NEVER searched in `PATH`; `/...` resolves from
                    // `FsContext.root` (`chroot`), relative from `FsContext.cwd`.
                    let (next_pin, next_entry, next_file) = self
                        .open_exec_candidate(&cred, &ns, &ctx_snap, &fds, &interp)
                        .await?;
                    matched_path = interp;
                    pin = next_pin;
                    entry = next_entry;
                    file_ref = next_file;
                    depth += 1;
                    continue;
                }

                if header.starts_with(b"\0asm") && header.len() >= 8 {
                    let nosuid = pin.effective_flags().nosuid;
                    return Ok(ResolvedExec {
                        file: file_ref,
                        pin,
                        entry,
                        argv: cur_argv,
                        resolved_path: matched_path,
                        nosuid,
                        header: header.to_vec(),
                    });
                }

                let _ = file_ref.close().await;
                return Err(Errno::ENOEXEC);
            }
        })
        .await
    }

    // -------------------------------------------------------------------------
    // Contract v2 additions (#77): read_dir_page, ficlone (FICLONE), syncfs
    // -------------------------------------------------------------------------

    /// Cursor-based paged directory enumeration by path (contract §3, R7, #77).
    pub async fn read_dir_page(
        &self,
        pid: u32,
        anchor: StartAnchor,
        path: &str,
        cookie: u64,
        max_entries: usize,
    ) -> Result<crate::DirPage> {
        self.with_caller(pid, async move {
            let (cred, ns, fs_ctx, fds) = self.snapshot_proc(pid)?;
            let ctx_snap = fs_ctx.borrow().clone();
            let bridge: &dyn ProcBridge = &*self.inner;
            let resolved = walk(
                &cred,
                &ns,
                &ctx_snap,
                &fds,
                Some(bridge),
                &anchor,
                path,
                WalkFlags::FOLLOW_LAST | WalkFlags::MUST_BE_DIR,
            )
            .await?;
            let WalkResult::Found { pin, entry, .. } = resolved else {
                return Err(Errno::ENOENT);
            };
            pin.guard_op(
                &cred,
                false,
                false,
                pin.fs()
                    .read_dir_page(&cred, &entry.handle, cookie, max_entries),
            )
            .await
        })
        .await
    }

    /// Cursor-based paged directory enumeration on an open directory descriptor (#77).
    pub async fn fd_read_dir_page(
        &self,
        pid: u32,
        fd: Fd,
        cookie: u64,
        max_entries: usize,
    ) -> Result<crate::DirPage> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            if file.access() == Access::Path {
                return Err(Errno::EBADF);
            }
            if file.is_pseudo() {
                return Err(Errno::ENOTDIR);
            }
            let meta = file.metadata_as(&cred).await?;
            if !meta.is_dir() {
                return Err(Errno::ENOTDIR);
            }
            if let Some(pin) = file.mount_pin() {
                pin.guard_op(
                    &cred,
                    false,
                    false,
                    pin.fs()
                        .read_dir_page(&cred, file.handle(), cookie, max_entries),
                )
                .await
            } else {
                file.fs()
                    .read_dir_page(&cred, file.handle(), cookie, max_entries)
                    .await
            }
        })
        .await
    }

    /// Clone a byte range between file descriptions backed by the same cowfs volume.
    pub async fn ficlone_range(
        &self,
        pid: u32,
        dst_fd: Fd,
        range: abi::volume::FileCloneRangeReq,
    ) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let (src, dst) = {
                let fds = fds.borrow();
                (fds.get(range.src_fd)?, fds.get(dst_fd)?)
            };
            if !src.access().reads() || !dst.access().writes() {
                return Err(Errno::EBADF);
            }
            let sp = src.mount_pin().ok_or(Errno::EBADF)?;
            let dp = dst.mount_pin().ok_or(Errno::EBADF)?;
            sp.guard_enter(&cred)?;
            dp.guard_enter(&cred)?;
            let _write = dp.begin_write()?;
            let same_volume = match (
                sp.backing().cowfs_volume_device(),
                dp.backing().cowfs_volume_device(),
            ) {
                (Some(a), Some(b)) => a.volume_id() == b.volume_id(),
                _ => src.fs().id() == dst.fs().id(),
            };
            if !same_volume {
                return Err(Errno::EXDEV);
            }
            if sp.fstype() != FsType::Cowfs {
                return Err(Errno::EOPNOTSUPP);
            }
            let source = src.fs().clone_source(src.open_ref()).await?;
            dst.fs().reflink_range(&source, dst.open_ref(), range).await
        })
        .await
    }

    /// Intra-filesystem O(1) extent reflink (`ioctl(dst_fd, FICLONE, src_fd)`, contract §5, #77).
    /// Cross-filesystem or cross-volume calls fail with `Errno::EXDEV`; read-only destination
    /// mounts fail with `Errno::EROFS`.
    pub async fn ficlone(&self, pid: u32, dst_fd: Fd, src_fd: Fd) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let (dst_file, src_file) = {
                let table = fds.borrow();
                (table.get(dst_fd)?, table.get(src_fd)?)
            };
            if dst_file.access() == Access::Path || src_file.access() == Access::Path {
                return Err(Errno::EBADF);
            }
            if !src_file.access().reads() || !dst_file.access().writes() {
                return Err(Errno::EBADF);
            }
            if dst_file.is_virtual() || src_file.is_virtual() {
                return Err(Errno::EXDEV);
            }
            if src_file.fs().id() != dst_file.fs().id() {
                return Err(Errno::EXDEV);
            }
            let Some(dst_pin) = dst_file.mount_pin() else {
                return dst_file
                    .fs()
                    .reflink(&cred, src_file.open_ref(), dst_file.open_ref())
                    .await;
            };
            if let Some(src_pin) = src_file.mount_pin() {
                src_pin.guard_enter(&cred)?;
                if src_pin.fs().id() != dst_pin.fs().id() {
                    return Err(Errno::EXDEV);
                }
            }
            if dst_pin.effective_rdonly() {
                return Err(Errno::EROFS);
            }
            dst_pin
                .guard_op(
                    &cred,
                    true,
                    true,
                    dst_pin
                        .fs()
                        .reflink(&cred, src_file.open_ref(), dst_file.open_ref()),
                )
                .await?;
            if dst_pin.effective_flags().synchronous {
                dst_pin
                    .guard_op(
                        &cred,
                        true,
                        false,
                        dst_pin.fs().sync_all(dst_file.open_ref()),
                    )
                    .await?;
                dst_pin.backing().record_sync();
            }
            Ok(())
        })
        .await
    }

    /// Whole-filesystem durability barrier (`syncfs(2)`, contract §5, #77).
    pub async fn syncfs(&self, pid: u32, fd: Fd) -> Result<()> {
        self.with_caller(pid, async move {
            let (cred, _, _, fds) = self.snapshot_proc(pid)?;
            let file = fds.borrow().get(fd)?;
            if file.access() == Access::Path {
                return Err(Errno::EBADF);
            }
            if file.is_virtual() {
                return Err(Errno::EINVAL);
            }
            let meta = file.metadata_as(&cred).await?;
            if meta.file_type == FileType::CharDevice {
                return Err(Errno::EINVAL);
            }
            if let Some(pin) = file.mount_pin() {
                pin.guard_op(&cred, true, false, pin.fs().sync_fs(&cred))
                    .await?;
                pin.backing().record_sync();
                Ok(())
            } else {
                file.fs().sync_fs(&cred).await
            }
        })
        .await
    }
}

fn parse_shebang(header: &[u8], buffer_was_full: bool) -> Result<(String, Option<String>)> {
    let line = match header.iter().position(|&b| b == b'\n') {
        Some(nl) => &header[2..nl],
        None => {
            if buffer_was_full {
                return Err(Errno::ENOEXEC);
            }
            &header[2..]
        }
    };
    if line.contains(&0) {
        return Err(Errno::ENOEXEC);
    }
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let trimmed_start = trim_shebang_ws_start(line);
    let interp_len = trimmed_start
        .iter()
        .position(|&b| b == b' ' || b == b'\t')
        .unwrap_or(trimmed_start.len());
    let interp_bytes = &trimmed_start[..interp_len];
    if interp_bytes.is_empty() {
        return Err(Errno::ENOEXEC);
    }
    let interp = std::str::from_utf8(interp_bytes)
        .map_err(|_| Errno::ENOEXEC)?
        .to_string();

    let rest = trim_shebang_ws(trimmed_start.get(interp_len..).unwrap_or_default());
    let opt_arg = if rest.is_empty() {
        None
    } else {
        Some(
            std::str::from_utf8(rest)
                .map_err(|_| Errno::ENOEXEC)?
                .to_string(),
        )
    };
    Ok((interp, opt_arg))
}

fn normalize_soft_reboot_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.contains('\0') || !raw.starts_with('/') {
        return Err(Errno::EINVAL);
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Errno::EINVAL);
    }
    Ok(trimmed.to_string())
}

async fn close_attachments(atts: impl IntoIterator<Item = MountAttachment>) {
    for att in atts {
        let _ = att.mountpoint_open.close().await;
    }
}

fn trim_shebang_ws_start(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn trim_shebang_ws(s: &[u8]) -> &[u8] {
    let mut s = trim_shebang_ws_start(s);
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[cfg(test)]
mod r3_mount_tests {
    use super::*;
    use crate::{DefaultFilesystemFactory, FsId, FsType};

    fn run<F: std::future::Future>(f: F) -> F::Output {
        crate::now_or_never(f).expect("in-memory future should complete immediately")
    }

    fn new_tmpfs_vfs() -> Vfs {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let root_fs = Rc::new(MemFs::new(
            FsId("tmpfs:root".into()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let factory = Rc::new(DefaultFilesystemFactory::new(clock));
        let backing = Rc::new(MountBacking::new(root_fs, FsType::TmpFs));
        run(Vfs::boot("inst-r3", backing, "tmpfs", factory)).unwrap()
    }

    #[test]
    fn r3_h13_mount_rejects_intermediate_and_terminal_symlink_targets() {
        let vfs = new_tmpfs_vfs();
        for d in ["/real", "/real/sub", "/src", "/move_src"] {
            run(vfs.mkdirat(1, StartAnchor::Root, d, 0o755)).unwrap();
        }
        run(vfs.mount(1, "tmpfs", "/move_src", Some("tmpfs"), 0, None)).unwrap();
        run(vfs.symlinkat(1, "/real", StartAnchor::Root, "/link_dir")).unwrap();

        // New filesystem mount rejects both final symlink and intermediate symlink with ELOOP.
        assert_eq!(
            run(vfs.mount(1, "tmpfs", "/link_dir", Some("tmpfs"), 0, None)),
            Err(Errno::ELOOP)
        );
        assert_eq!(
            run(vfs.mount(1, "tmpfs", "/link_dir/sub", Some("tmpfs"), 0, None)),
            Err(Errno::ELOOP)
        );
        // MS_BIND rejects both final and intermediate symlink targets with ELOOP.
        assert_eq!(
            run(vfs.mount(
                1,
                "/src",
                "/link_dir",
                None,
                mount_flags::MS_BIND,
                None
            )),
            Err(Errno::ELOOP)
        );
        assert_eq!(
            run(vfs.mount(
                1,
                "/src",
                "/link_dir/sub",
                None,
                mount_flags::MS_BIND,
                None
            )),
            Err(Errno::ELOOP)
        );
        // MS_MOVE rejects both final and intermediate symlink targets with ELOOP.
        assert_eq!(
            run(vfs.mount(
                1,
                "/move_src",
                "/link_dir",
                None,
                mount_flags::MS_MOVE,
                None
            )),
            Err(Errno::ELOOP)
        );
        assert_eq!(
            run(vfs.mount(
                1,
                "/move_src",
                "/link_dir/sub",
                None,
                mount_flags::MS_MOVE,
                None
            )),
            Err(Errno::ELOOP)
        );
        // MS_REMOUNT through symlink rejects with ELOOP.
        run(vfs.mount(1, "tmpfs", "/real/sub", Some("tmpfs"), 0, None)).unwrap();
        assert_eq!(
            run(vfs.mount(
                1,
                "",
                "/link_dir/sub",
                None,
                mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY,
                None
            )),
            Err(Errno::ELOOP)
        );
    }

    #[test]
    fn r3_h15_rbind_ro_propagates_rdonly_recursively_to_child_submounts() {
        let vfs = new_tmpfs_vfs();
        for d in [
            "/src",
            "/src/child",
            "/dst_atomic",
            "/dst_remount",
        ] {
            run(vfs.mkdirat(1, StartAnchor::Root, d, 0o755)).unwrap();
        }
        // Mount writable parent + writable child submount with `nosuid,nodev` under `/src`.
        run(vfs.mount(1, "tmpfs", "/src", Some("tmpfs"), 0, None)).unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/src/child", 0o755)).unwrap();
        run(vfs.mount(
            1,
            "tmpfs",
            "/src/child",
            Some("tmpfs"),
            mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
            None,
        ))
        .unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/src/child/grand", 0o755)).unwrap();
        run(vfs.mount(1, "tmpfs", "/src/child/grand", Some("tmpfs"), 0, None)).unwrap();

        // 1. Atomic `MS_BIND | MS_REC | MS_RDONLY` makes root, child, and grandchild read-only.
        run(vfs.mount(
            1,
            "/src",
            "/dst_atomic",
            None,
            mount_flags::MS_BIND | mount_flags::MS_REC | mount_flags::MS_RDONLY,
            None,
        ))
        .unwrap();
        for p in [
            "/dst_atomic/w",
            "/dst_atomic/child/w",
            "/dst_atomic/child/grand/w",
        ] {
            assert_eq!(
                run(vfs.openat(
                    1,
                    StartAnchor::Root,
                    p,
                    abi::O_WRONLY | abi::O_CREAT,
                    0o644,
                )),
                Err(Errno::EROFS),
                "expected EROFS at {p}"
            );
        }

        // 2. Writable `MS_BIND | MS_REC` followed by `MS_BIND | MS_REC | MS_REMOUNT | MS_RDONLY`
        //    recursively transitions all descendants read-only while leaving `/src` writable.
        run(vfs.mount(
            1,
            "/src",
            "/dst_remount",
            None,
            mount_flags::MS_BIND | mount_flags::MS_REC,
            None,
        ))
        .unwrap();
        run(vfs.mount(
            1,
            "",
            "/dst_remount",
            None,
            mount_flags::MS_BIND
                | mount_flags::MS_REC
                | mount_flags::MS_REMOUNT
                | mount_flags::MS_RDONLY,
            None,
        ))
        .unwrap();
        for p in [
            "/dst_remount/w",
            "/dst_remount/child/w",
            "/dst_remount/child/grand/w",
        ] {
            assert_eq!(
                run(vfs.openat(
                    1,
                    StartAnchor::Root,
                    p,
                    abi::O_WRONLY | abi::O_CREAT,
                    0o644,
                )),
                Err(Errno::EROFS),
                "expected EROFS at {p}"
            );
        }
        // Source child remains writable.
        let fd = run(vfs.openat(
            1,
            StartAnchor::Root,
            "/src/child/grand/ok",
            abi::O_WRONLY | abi::O_CREAT,
            0o644,
        ))
        .unwrap();
        run(vfs.close(1, fd)).unwrap();
    }

    fn read_mountinfo(vfs: &Vfs, pid: u32) -> String {
        let (cred, ns, fs_ctx, _) = vfs.snapshot_proc(pid).unwrap();
        let root = fs_ctx.borrow().root.clone();
        run(crate::namespace::format_mountinfo(&cred, &ns, &root, true))
    }

    #[test]
    fn r4_h20_atomic_bind_flags_umount_nofollow_expected_id_and_file_submount() {
        let vfs = new_tmpfs_vfs();
        for d in [
            "/src",
            "/src/sub",
            "/dst_flags",
            "/dst_inherit",
            "/dst_file_rec",
            "/real",
            "/real/mnt",
            "/other",
        ] {
            run(vfs.mkdirat(1, StartAnchor::Root, d, 0o755)).unwrap();
        }
        // Create source hierarchy with unlocked `noexec` on `/src` and a child tmpfs at `/src/sub`.
        run(vfs.mount(
            1,
            "tmpfs",
            "/src",
            Some("tmpfs"),
            mount_flags::MS_NOEXEC,
            None,
        ))
        .unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/src/sub", 0o755)).unwrap();
        run(vfs.mount(1, "tmpfs", "/src/sub", Some("tmpfs"), 0, None)).unwrap();

        // 1. Atomic `MS_BIND | MS_REC` applies all requested restrictive flags across root + child.
        run(vfs.mount(
            1,
            "/src",
            "/dst_flags",
            None,
            mount_flags::MS_BIND
                | mount_flags::MS_REC
                | mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC
                | mount_flags::MS_NOSYMFOLLOW,
            None,
        ))
        .unwrap();
        let mountinfo = read_mountinfo(&vfs, 1);
        for mp in ["/dst_flags", "/dst_flags/sub"] {
            let line = mountinfo
                .lines()
                .find(|l| l.split_whitespace().nth(4) == Some(mp))
                .unwrap_or_else(|| panic!("missing {mp} in mountinfo:\n{mountinfo}"));
            let opts = line.split_whitespace().nth(5).unwrap_or("");
            for flag in ["ro", "nosuid", "nodev", "noexec", "nosymfollow"] {
                assert!(
                    opts.split(',').any(|o| o == flag),
                    "expected {flag} on {mp}, got {opts} (line: {line})"
                );
            }
        }

        // 2. R4-M24: `MS_BIND | MS_RDONLY` and `MS_BIND | MS_REMOUNT | MS_RDONLY` preserve inherited
        //    unlocked `noexec` on root (and recursive writable remount preserves child's `nosuid`).
        run(vfs.mount(
            1,
            "/src",
            "/dst_inherit",
            None,
            mount_flags::MS_BIND | mount_flags::MS_REC | mount_flags::MS_RDONLY,
            None,
        ))
        .unwrap();
        run(vfs.mount(
            1,
            "",
            "/dst_inherit",
            None,
            mount_flags::MS_BIND | mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY,
            None,
        ))
        .unwrap();
        let mi2 = read_mountinfo(&vfs, 1);
        let inh_line = mi2
            .lines()
            .find(|l| l.split_whitespace().nth(4) == Some("/dst_inherit"))
            .unwrap();
        let inh_opts = inh_line.split_whitespace().nth(5).unwrap();
        assert!(
            inh_opts.split(',').any(|o| o == "noexec") && inh_opts.split(',').any(|o| o == "ro"),
            "expected inherited noexec + ro on /dst_inherit, got {inh_opts}"
        );

        // 3. R4-M25: Recursive bind succeeds when subtree contains a regular-file bind mount.
        let sf = run(vfs.openat(
            1,
            StartAnchor::Root,
            "/other/file.txt",
            abi::O_WRONLY | abi::O_CREAT,
            0o644,
        ))
        .unwrap();
        run(vfs.write(1, sf, b"bound-file")).unwrap();
        run(vfs.close(1, sf)).unwrap();
        let tf = run(vfs.openat(
            1,
            StartAnchor::Root,
            "/src/sub/file.txt",
            abi::O_WRONLY | abi::O_CREAT,
            0o644,
        ))
        .unwrap();
        run(vfs.close(1, tf)).unwrap();
        run(vfs.mount(
            1,
            "/other/file.txt",
            "/src/sub/file.txt",
            None,
            mount_flags::MS_BIND,
            None,
        ))
        .unwrap();
        run(vfs.mount(
            1,
            "/src",
            "/dst_file_rec",
            None,
            mount_flags::MS_BIND | mount_flags::MS_REC | mount_flags::MS_RDONLY,
            None,
        ))
        .unwrap();
        assert_eq!(
            run(vfs.openat(
                1,
                StartAnchor::Root,
                "/dst_file_rec/sub/file.txt",
                abi::O_WRONLY,
                0,
            )),
            Err(Errno::EROFS)
        );

        // 4. R4-H20: `umount2(..., UMOUNT_NOFOLLOW)` rejects BOTH intermediate (`ELOOP`) and
        //    terminal (`EINVAL`) symlinks without detaching `/real/mnt`, and `umount2_expected`
        //    checks exact `MountId`.
        run(vfs.mount(1, "tmpfs", "/real/mnt", Some("tmpfs"), 0, None)).unwrap();
        run(vfs.symlinkat(1, "/real", StartAnchor::Root, "/sym_dir")).unwrap();
        run(vfs.symlinkat(1, "/real/mnt", StartAnchor::Root, "/sym_mnt")).unwrap();
        assert_eq!(
            run(vfs.umount2(
                1,
                "/sym_dir/mnt",
                umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            )),
            Err(Errno::ELOOP)
        );
        assert_eq!(
            run(vfs.umount2(
                1,
                "/sym_mnt",
                umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            )),
            Err(Errno::EINVAL)
        );
        let mi3 = read_mountinfo(&vfs, 1);
        let real_mnt_id = mi3
            .lines()
            .find(|l| l.split_whitespace().nth(4) == Some("/real/mnt"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok())
            .expect("/real/mnt must still be mounted");
        // Mismatched expected MountId must NOT detach `/real/mnt`.
        run(vfs.umount2_expected(
            1,
            "/real/mnt",
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            Some(MountId(real_mnt_id + 9999)),
        ))
        .unwrap();
        let mi4 = read_mountinfo(&vfs, 1);
        assert!(
            mi4.lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/real/mnt")),
            "wrong expected MountId detached /real/mnt"
        );
        // Exact expected MountId detaches `/real/mnt`.
        run(vfs.umount2_expected(
            1,
            "/real/mnt",
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            Some(MountId(real_mnt_id)),
        ))
        .unwrap();
        let mi5 = read_mountinfo(&vfs, 1);
        assert!(
            !mi5.lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/real/mnt")),
            "exact expected MountId should detach /real/mnt"
        );

        // 5. R4-L7: Overlong target path (> PATH_MAX) fails with ENAMETOOLONG.
        let overlong = format!("/{}", "a/".repeat(abi::PATH_MAX / 2 + 2));
        assert_eq!(
            run(vfs.mount(1, "tmpfs", &overlong, Some("tmpfs"), 0, None)),
            Err(Errno::ENAMETOOLONG)
        );
        assert_eq!(
            run(vfs.umount2(1, &overlong, umount_flags::UMOUNT_NOFOLLOW)),
            Err(Errno::ENAMETOOLONG)
        );
    }

    #[test]
    fn r5_h13_mount_returning_id_tracks_exact_mount_across_stack_remount_and_move() {
        let vfs = new_tmpfs_vfs();
        for dir in ["/m_src_a", "/m_src_b", "/m_dst", "/m_moved", "/m_new"] {
            run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
        }
        let new_id = run(vfs.mount_returning_id(1, "tmpfs", "/m_new", Some("tmpfs"), 0, None))
            .expect("new tmpfs mount");
        let mi_new = read_mountinfo(&vfs, 1);
        let parsed_new = mi_new
            .lines()
            .find(|l| l.split_whitespace().nth(4) == Some("/m_new"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok())
            .expect("/m_new present in mountinfo");
        assert_eq!(new_id, MountId(parsed_new));

        // Propagation-only MS_PRIVATE and MS_REMOUNT return the target mount's exact MountId.
        assert_eq!(
            run(vfs.mount_returning_id(1, "", "/m_new", None, mount_flags::MS_PRIVATE, None))
                .unwrap(),
            new_id
        );
        assert_eq!(
            run(vfs.mount_returning_id(
                1,
                "",
                "/m_new",
                None,
                mount_flags::MS_REMOUNT | mount_flags::MS_RDONLY,
                None,
            ))
            .unwrap(),
            new_id
        );
        // MS_MOVE returns the moved source MountId.
        assert_eq!(
            run(vfs.mount_returning_id(1, "/m_new", "/m_moved", None, mount_flags::MS_MOVE, None))
                .unwrap(),
            new_id
        );

        // Stacked bind mounts return distinct MountIds; umount2_expected uses exact IDs without
        // needing a second pathname walk.
        let bind_a = run(vfs.mount_returning_id(
            1,
            "/m_src_a",
            "/m_dst",
            None,
            mount_flags::MS_BIND | mount_flags::MS_RDONLY,
            None,
        ))
        .unwrap();
        let bind_b = run(vfs.mount_returning_id(
            1,
            "/m_src_b",
            "/m_dst",
            None,
            mount_flags::MS_BIND,
            None,
        ))
        .unwrap();
        assert_ne!(bind_a, bind_b);

        // Trying to detach `bind_a` while `bind_b` sits on top must be a no-op (does NOT detach `bind_b`).
        run(vfs.umount2_expected(
            1,
            "/m_dst",
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            Some(bind_a),
        ))
        .unwrap();
        let mi_stack = read_mountinfo(&vfs, 1);
        assert_eq!(
            mi_stack
                .lines()
                .filter(|l| l.split_whitespace().nth(4) == Some("/m_dst"))
                .count(),
            2
        );

        // Unwinding in reverse order with exact returned MountIds removes `bind_b` then `bind_a`.
        run(vfs.umount2_expected(
            1,
            "/m_dst",
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            Some(bind_b),
        ))
        .unwrap();
        let mi_one = read_mountinfo(&vfs, 1);
        let remaining_ids: Vec<u64> = mi_one
            .lines()
            .filter(|l| l.split_whitespace().nth(4) == Some("/m_dst"))
            .filter_map(|l| l.split_whitespace().next()?.parse::<u64>().ok())
            .collect();
        assert_eq!(remaining_ids, vec![bind_a.0]);

        run(vfs.umount2_expected(
            1,
            "/m_dst",
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            Some(bind_a),
        ))
        .unwrap();
        assert!(
            !read_mountinfo(&vfs, 1)
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/m_dst"))
        );
    }

    #[test]
    fn r6_h10_rbind_returns_all_ids_and_umount2_expected_owned_blocks_foreign_child() {
        let vfs = new_tmpfs_vfs();
        for dir in ["/src", "/dst"] {
            run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
        }
        let src_id = run(vfs.mount_returning_ids(1, "tmpfs", "/src", Some("tmpfs"), 0, None))
            .expect("mount /src");
        assert_eq!(src_id.len(), 1);
        run(vfs.mkdirat(1, StartAnchor::Root, "/src/sub", 0o755)).unwrap();
        let sub_id = run(vfs.mount_returning_ids(1, "tmpfs", "/src/sub", Some("tmpfs"), 0, None))
            .expect("mount /src/sub");
        assert_eq!(sub_id.len(), 1);
        run(vfs.mkdirat(1, StartAnchor::Root, "/src/sub/deep", 0o755)).unwrap();
        let deep_id =
            run(vfs.mount_returning_ids(1, "tmpfs", "/src/sub/deep", Some("tmpfs"), 0, None))
                .expect("mount /src/sub/deep");
        assert_eq!(deep_id.len(), 1);

        // (a) MS_BIND | MS_REC returns [bind_root, cloned_child, cloned_grandchild].
        let rbind_ids = run(vfs.mount_returning_ids(
            1,
            "/src",
            "/dst",
            None,
            mount_flags::MS_BIND | mount_flags::MS_REC,
            None,
        ))
        .expect("rbind /src -> /dst");
        assert_eq!(rbind_ids.len(), 3, "expected root + 2 cloned children: {rbind_ids:?}");
        let owned: std::collections::BTreeSet<MountId> = rbind_ids.iter().copied().collect();
        assert_eq!(owned.len(), 3, "all returned rbind MountIds must be distinct");
        let root_bind = rbind_ids[0];
        let mi_after_rbind = read_mountinfo(&vfs, 1);
        for (path, expected_id) in [
            ("/dst", rbind_ids[0]),
            ("/dst/sub", rbind_ids[1]),
            ("/dst/sub/deep", rbind_ids[2]),
        ] {
            let parsed = mi_after_rbind
                .lines()
                .find(|l| l.split_whitespace().nth(4) == Some(path))
                .and_then(|l| l.split_whitespace().next())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("{path} missing from mountinfo:\n{mi_after_rbind}"));
            assert_eq!(MountId(parsed), expected_id, "mismatch for {path}");
        }
        assert!(vfs.subtree_all_owned(1, root_bind, &owned));

        // (c) Attach a foreign child mount beneath `/dst/sub`: umount2_expected_owned MUST return
        // EBUSY and leave BOTH the foreign child AND the entire owned rbind subtree untouched.
        run(vfs.mkdirat(1, StartAnchor::Root, "/dst/sub/foreign", 0o755)).unwrap();
        let foreign_id = run(vfs.mount_returning_id(
            1,
            "tmpfs",
            "/dst/sub/foreign",
            Some("tmpfs"),
            0,
            None,
        ))
        .expect("mount foreign child");
        assert!(!owned.contains(&foreign_id));
        assert!(!vfs.subtree_all_owned(1, root_bind, &owned));

        for flags in [
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            umount_flags::MNT_FORCE | umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
        ] {
            let err = run(vfs.umount2_expected_owned(1, "/dst", flags, root_bind, &owned))
                .unwrap_err();
            assert_eq!(err, Errno::EBUSY);
            let mi = read_mountinfo(&vfs, 1);
            for path in ["/dst", "/dst/sub", "/dst/sub/deep", "/dst/sub/foreign"] {
                assert!(
                    mi.lines().any(|l| l.split_whitespace().nth(4) == Some(path)),
                    "{path} must remain mounted after EBUSY:\n{mi}"
                );
            }
        }

        // Calling with a different `expected` ID is a harmless Ok(()) no-op matching umount2_expected.
        run(vfs.umount2_expected_owned(
            1,
            "/dst",
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            foreign_id,
            &owned,
        ))
        .unwrap();
        assert!(
            read_mountinfo(&vfs, 1)
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/dst"))
        );

        // (b) Remove the foreign mount: now every descendant is in `owned` and detach succeeds.
        run(vfs.umount2(1, "/dst/sub/foreign", umount_flags::MNT_DETACH)).unwrap();
        assert!(vfs.subtree_all_owned(1, root_bind, &owned));
        run(vfs.umount2_expected_owned(
            1,
            "/dst",
            umount_flags::MNT_DETACH | umount_flags::UMOUNT_NOFOLLOW,
            root_bind,
            &owned,
        ))
        .unwrap();
        let mi_final = read_mountinfo(&vfs, 1);
        for path in ["/dst", "/dst/sub", "/dst/sub/deep"] {
            assert!(
                !mi_final.lines().any(|l| l.split_whitespace().nth(4) == Some(path)),
                "{path} should be detached:\n{mi_final}"
            );
        }
        // Unrelated original `/src` mounts stay intact.
        assert!(
            mi_final
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/src/sub/deep"))
        );
    }

    #[test]
    fn r6_b1_move_mount_root_expected_checks_before_mutating_root() {
        let vfs = new_tmpfs_vfs();
        for dir in ["/sysroot", "/other", "/carrier", "/sysroot/carrier"] {
            run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
        }
        let sysroot_id = run(vfs.mount_returning_id(
            1,
            "tmpfs",
            "/sysroot",
            Some("tmpfs"),
            0,
            None,
        ))
        .unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/sysroot/carrier", 0o755)).unwrap();
        let other_id =
            run(vfs.mount_returning_id(1, "tmpfs", "/other", Some("tmpfs"), 0, None)).unwrap();
        let carrier_id =
            run(vfs.mount_returning_id(1, "tmpfs", "/carrier", Some("tmpfs"), 0, None)).unwrap();

        // Non-MS_MOVE flags rejected with EINVAL.
        assert_eq!(
            run(vfs.move_mount_root_expected(
                1,
                "/sysroot",
                "/",
                mount_flags::MS_BIND,
                Some(sysroot_id),
            )),
            Err(Errno::EINVAL)
        );
        // Non-root MS_MOVE runs normally regardless of expected_root_source.
        assert_eq!(
            run(vfs.move_mount_root_expected(
                1,
                "/carrier",
                "/sysroot/carrier",
                mount_flags::MS_MOVE,
                None,
            )),
            Ok(carrier_id)
        );

        let ns = vfs.snapshot_proc(1).unwrap().1;
        let orig_root = ns.borrow().root_mount_id();
        // Mismatched or absent expected_root_source fails with EACCES BEFORE mutating `/`.
        assert_eq!(
            run(vfs.move_mount_root_expected(1, "/other", "/", mount_flags::MS_MOVE, None)),
            Err(Errno::EACCES)
        );
        assert_eq!(
            run(vfs.move_mount_root_expected(
                1,
                "/other",
                "/other/..",
                mount_flags::MS_MOVE,
                Some(sysroot_id),
            )),
            Err(Errno::EACCES)
        );
        assert_eq!(ns.borrow().root_mount_id(), orig_root);
        assert!(!ns.borrow().is_root_switched());

        // Matching expected_root_source succeeds and promotes `sysroot_id` to `/`.
        assert_eq!(
            run(vfs.move_mount_root_expected(
                1,
                "/sysroot",
                "/",
                mount_flags::MS_MOVE,
                Some(sysroot_id),
            )),
            Ok(sysroot_id)
        );
        assert_eq!(ns.borrow().root_mount_id(), sysroot_id);
        assert!(ns.borrow().is_root_switched());
        assert_ne!(sysroot_id, other_id);
    }

    #[test]
    fn r7_h11_move_mount_expected_source_verifies_source_id_before_moving() {
        let vfs = new_tmpfs_vfs();
        for dir in ["/sysroot", "/other", "/carrier"] {
            run(vfs.mkdirat(1, StartAnchor::Root, dir, 0o755)).unwrap();
        }
        let sysroot_id = run(vfs.mount_returning_id(
            1,
            "tmpfs",
            "/sysroot",
            Some("tmpfs"),
            0,
            None,
        ))
        .unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/sysroot/carrier", 0o755)).unwrap();
        let other_id =
            run(vfs.mount_returning_id(1, "tmpfs", "/other", Some("tmpfs"), 0, None)).unwrap();
        let carrier_id =
            run(vfs.mount_returning_id(1, "tmpfs", "/carrier", Some("tmpfs"), 0, None)).unwrap();

        // Non-MS_MOVE flags rejected with EINVAL.
        assert_eq!(
            run(vfs.move_mount_expected_source(
                1,
                "/carrier",
                "/sysroot/carrier",
                mount_flags::MS_BIND,
                carrier_id,
            )),
            Err(Errno::EINVAL)
        );

        // Mismatched source MountId rejected with EACCES without moving anything.
        assert_eq!(
            run(vfs.move_mount_expected_source(
                1,
                "/other",
                "/sysroot/carrier",
                mount_flags::MS_MOVE,
                carrier_id,
            )),
            Err(Errno::EACCES)
        );
        let ns = vfs.snapshot_proc(1).unwrap().1;
        assert!(ns.borrow().contains_mount(other_id));
        assert!(ns.borrow().contains_mount(carrier_id));
        assert!(
            !read_mountinfo(&vfs, 1)
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/sysroot/carrier"))
        );

        // Intervening overmount on `/carrier` returns EACCES and leaves both mounts intact.
        let foreign_id =
            run(vfs.mount_returning_id(1, "tmpfs", "/carrier", Some("tmpfs"), 0, None)).unwrap();
        assert_eq!(
            run(vfs.move_mount_expected_source(
                1,
                "/carrier",
                "/sysroot/carrier",
                mount_flags::MS_MOVE,
                carrier_id,
            )),
            Err(Errno::EACCES)
        );
        assert!(
            !read_mountinfo(&vfs, 1)
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/sysroot/carrier"))
        );

        // After removing the foreign overmount, moving the exact expected carrier succeeds.
        run(vfs.umount2_expected(1, "/carrier", 0, Some(foreign_id))).unwrap();
        assert_eq!(
            run(vfs.move_mount_expected_source(
                1,
                "/carrier",
                "/sysroot/carrier",
                mount_flags::MS_MOVE,
                carrier_id,
            )),
            Ok(carrier_id)
        );
        assert!(
            read_mountinfo(&vfs, 1)
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/sysroot/carrier"))
        );

        // Root promotion also verifies expected_source strictly before switch_root_move.
        let orig_root = ns.borrow().root_mount_id();
        assert_eq!(
            run(vfs.move_mount_expected_source(
                1,
                "/other",
                "/",
                mount_flags::MS_MOVE,
                sysroot_id,
            )),
            Err(Errno::EACCES)
        );
        assert_eq!(ns.borrow().root_mount_id(), orig_root);
        assert!(!ns.borrow().is_root_switched());

        assert_eq!(
            run(vfs.move_mount_expected_source(
                1,
                "/sysroot",
                "/",
                mount_flags::MS_MOVE,
                sysroot_id,
            )),
            Ok(sysroot_id)
        );
        assert_eq!(ns.borrow().root_mount_id(), sysroot_id);
        assert!(ns.borrow().is_root_switched());
    }

    fn tracked_memfs_backing(
        id: &str,
        fstype: FsType,
    ) -> (Rc<MountBacking>, Rc<Cell<bool>>) {
        let dropped = Rc::new(Cell::new(false));
        let flag = Rc::clone(&dropped);
        let fs = Rc::new(MemFs::new(
            FsId(id.to_string()),
            1,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let backing = Rc::new(MountBacking::new(fs, fstype).with_on_release(move || {
            flag.set(true);
        }));
        (backing, dropped)
    }

    fn write_file(vfs: &Vfs, pid: u32, path: &str, data: &[u8], mode: u16) {
        let fd = run(vfs.openat(
            pid,
            StartAnchor::Root,
            path,
            abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
            mode,
        ))
        .unwrap();
        let n = run(vfs.write(pid, fd, data)).unwrap();
        assert_eq!(n, data.len());
        run(vfs.close(pid, fd)).unwrap();
    }

    fn read_file_str(vfs: &Vfs, pid: u32, path: &str) -> String {
        let fd = run(vfs.openat(pid, StartAnchor::Root, path, abi::O_RDONLY, 0)).unwrap();
        let mut buf = vec![0u8; 4096];
        let n = run(vfs.read(pid, fd, &mut buf)).unwrap();
        run(vfs.close(pid, fd)).unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    #[test]
    fn soft_reboot_move_cycle_free_preserves_mounts_and_drops_old_root_and_usr() {
        let clock: Rc<dyn Fn() -> (u64, u32)> = Rc::new(|| (1_700_000_000, 0));
        let (old_root_backing, old_root_dropped) = tracked_memfs_backing("root-v1", FsType::Cowfs);
        let factory = Rc::new(DefaultFilesystemFactory::new(Rc::clone(&clock)));
        let vfs = run(Vfs::boot("inst-sr", old_root_backing, "cowfs:root-v1", factory)).unwrap();
        let sys_ns = vfs.system_namespace();
        let root_cred = Cred::root();

        // Populate old `/` mountpoints + plain non-mount dir.
        for d in [
            "/usr",
            "/etc",
            "/proc",
            "/dev",
            "/run",
            "/boot",
            "/var",
            "/plain_dir",
        ] {
            run(vfs.mkdirat(1, StartAnchor::Root, d, 0o755)).unwrap();
        }
        write_file(&vfs, 1, "/etc/os-release", b"VERSION=v1", 0o644);

        // Attach tracked old `/usr`, old sysext overlay on `/usr`, and old confext overlay on `/etc`.
        let (old_usr_backing, old_usr_dropped) = tracked_memfs_backing("usr-v1", FsType::Cowfs);
        run(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            old_usr_backing,
            None,
            "cowfs:usr-v1",
            "/usr",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        let (old_sysext_backing, old_sysext_dropped) =
            tracked_memfs_backing("sysext-v1", FsType::Overlay);
        run(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            old_sysext_backing,
            None,
            "overlay:sysext-v1",
            "/usr",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        let (old_confext_backing, old_confext_dropped) =
            tracked_memfs_backing("confext-v1", FsType::Overlay);
        run(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            old_confext_backing,
            None,
            "overlay:confext-v1",
            "/etc",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();

        // Mount preserved filesystems: `/proc`, `/dev` + `/dev/pts`, `/run`, `/boot`, `/var`.
        // Intentionally leave `/sys`, `/home`, `/tmp` unmounted to verify clean skipping.
        let proc_id = run(vfs.mount_returning_id(1, "proc", "/proc", Some("tmpfs"), 0, None)).unwrap();
        let dev_id = run(vfs.mount_returning_id(1, "devtmpfs", "/dev", Some("tmpfs"), 0, None)).unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/dev/pts", 0o755)).unwrap();
        let devpts_id =
            run(vfs.mount_returning_id(1, "devpts", "/dev/pts", Some("tmpfs"), 0, None)).unwrap();
        let run_id = run(vfs.mount_returning_id(1, "tmpfs", "/run", Some("tmpfs"), 0, None)).unwrap();
        let boot_id = run(vfs.mount_returning_id(1, "boot", "/boot", Some("tmpfs"), 0, None)).unwrap();
        let var_id = run(vfs.mount_returning_id(1, "var", "/var", Some("tmpfs"), 0, None)).unwrap();

        write_file(&vfs, 1, "/var/state.txt", b"persisted-var", 0o644);
        write_file(&vfs, 1, "/run/alive.txt", b"persisted-run", 0o644);
        write_file(&vfs, 1, "/boot/loader.conf", b"default v2", 0o644);
        write_file(&vfs, 1, "/dev/pts/0", b"pty0", 0o600);
        write_file(&vfs, 1, "/proc/uptime", b"42.0 42.0", 0o444);

        // Stage v2 root under `/run/nextroot` (INSIDE `/run` -> cycle hazard if not detached first!).
        run(vfs.mkdirat(1, StartAnchor::Root, "/run/nextroot", 0o755)).unwrap();
        let (v2_root_backing, v2_root_dropped) = tracked_memfs_backing("root-v2", FsType::Cowfs);
        let v2_root_id = run(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            v2_root_backing,
            None,
            "cowfs:root-v2",
            "/run/nextroot",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        for d in [
            "/run/nextroot/usr",
            "/run/nextroot/etc",
            "/run/nextroot/proc",
            "/run/nextroot/dev",
            "/run/nextroot/run",
            "/run/nextroot/sys",
            "/run/nextroot/boot",
            "/run/nextroot/var",
            "/run/nextroot/home",
            "/run/nextroot/tmp",
        ] {
            run(vfs.mkdirat(1, StartAnchor::Root, d, 0o755)).unwrap();
        }
        write_file(&vfs, 1, "/run/nextroot/etc/os-release", b"VERSION=v2", 0o644);
        let (v2_usr_backing, _v2_usr_dropped) = tracked_memfs_backing("usr-v2", FsType::Cowfs);
        let v2_usr_id = run(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            v2_usr_backing,
            None,
            "cowfs:usr-v2",
            "/run/nextroot/usr",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        write_file(&vfs, 1, "/run/nextroot/usr/version", b"usr-v2", 0o644);

        // Invalid soft_reboot_move requests fail cleanly without mutating the namespace.
        assert_eq!(run(vfs.soft_reboot_move("/", &[])), Err(Errno::EINVAL));
        assert_eq!(
            run(vfs.soft_reboot_move("/plain_dir", &[])),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            run(vfs.soft_reboot_move("/run/does-not-exist", &[])),
            Err(Errno::ENOENT)
        );
        assert!(!old_root_dropped.get());

        // Execute Stage 2 cycle-free soft-reboot cutover (including duplicate + nested `/dev/pts`).
        let preserve = [
            "/proc", "/dev", "/dev/pts", "/run", "/sys", "/boot", "/var", "/home", "/tmp",
        ];
        let new_root_id = run(vfs.soft_reboot_move("/run/nextroot", &preserve)).unwrap();
        assert_eq!(new_root_id, v2_root_id);
        assert_eq!(sys_ns.borrow().root_mount_id(), v2_root_id);
        assert!(sys_ns.borrow().is_root_switched());

        // Old `/`, old `/usr`, old sysext overlay, and old confext overlay are ALL dropped!
        assert!(old_root_dropped.get(), "old root backing must be dropped");
        assert!(old_usr_dropped.get(), "old /usr backing must be dropped");
        assert!(
            old_sysext_dropped.get(),
            "old sysext overlay must be dropped"
        );
        assert!(
            old_confext_dropped.get(),
            "old confext overlay must be dropped"
        );
        assert!(!v2_root_dropped.get());

        // PID 1 root and cwd both point to the new root mount.
        {
            let ctx = vfs.process_fs_context(1).unwrap();
            let c = ctx.borrow();
            assert_eq!(c.root.pin.id(), v2_root_id);
            assert_eq!(c.cwd.pin.id(), v2_root_id);
        }

        // New root & new `/usr` are live, and all preserved mounts survived intact!
        assert_eq!(read_file_str(&vfs, 1, "/etc/os-release"), "VERSION=v2");
        assert_eq!(read_file_str(&vfs, 1, "/usr/version"), "usr-v2");
        assert_eq!(read_file_str(&vfs, 1, "/var/state.txt"), "persisted-var");
        assert_eq!(read_file_str(&vfs, 1, "/run/alive.txt"), "persisted-run");
        assert_eq!(read_file_str(&vfs, 1, "/boot/loader.conf"), "default v2");
        assert_eq!(read_file_str(&vfs, 1, "/dev/pts/0"), "pty0");
        assert_eq!(read_file_str(&vfs, 1, "/proc/uptime"), "42.0 42.0");

        // Verify exact mount table topology (zero cycles, all preserved IDs kept, no `/run/nextroot`).
        let ns_ref = sys_ns.borrow();
        for id in [v2_root_id, v2_usr_id, proc_id, dev_id, devpts_id, run_id, boot_id, var_id] {
            assert!(ns_ref.contains_mount(id), "expected mount {id:?} to survive");
        }
        assert_eq!(ns_ref.len(), 8);
        drop(ns_ref);

        let info = read_mountinfo(&vfs, 1);
        let mps: HashSet<&str> = info
            .lines()
            .filter_map(|l| l.split_whitespace().nth(4))
            .collect();
        for expected in ["/", "/usr", "/proc", "/dev", "/dev/pts", "/run", "/boot", "/var"] {
            assert!(mps.contains(expected), "missing {expected} in mountinfo:\n{info}");
        }
        assert!(
            !mps.contains("/run/nextroot"),
            "/run/nextroot must be detached:\n{info}"
        );

        // Second consecutive Stage 2 soft-reboot (v2 -> v3) works seamlessly as well!
        let (v3_root_backing, _v3_dropped) = tracked_memfs_backing("root-v3", FsType::Cowfs);
        let v3_root_id = run(vfs.mount_on_namespace(
            &sys_ns,
            &root_cred,
            v3_root_backing,
            None,
            "cowfs:root-v3",
            "/run/nextroot",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();
        for d in [
            "/run/nextroot/etc",
            "/run/nextroot/proc",
            "/run/nextroot/dev",
            "/run/nextroot/run",
            "/run/nextroot/boot",
            "/run/nextroot/var",
        ] {
            run(vfs.mkdirat(1, StartAnchor::Root, d, 0o755)).unwrap();
        }
        write_file(&vfs, 1, "/run/nextroot/etc/os-release", b"VERSION=v3", 0o644);
        assert_eq!(
            run(vfs.soft_reboot_move("/run/nextroot", &preserve)).unwrap(),
            v3_root_id
        );
        assert!(v2_root_dropped.get(), "v2 root must drop on second soft-reboot");
        assert_eq!(read_file_str(&vfs, 1, "/etc/os-release"), "VERSION=v3");
        assert_eq!(read_file_str(&vfs, 1, "/var/state.txt"), "persisted-var");
    }

    #[test]
    fn close_non_stdio_fds_closes_high_fds_preserves_stdio_and_flushes_releases() {
        let vfs = new_tmpfs_vfs();
        write_file(&vfs, 1, "/f0", b"stdin", 0o644);
        write_file(&vfs, 1, "/f1", b"stdout", 0o644);
        write_file(&vfs, 1, "/f2", b"stderr", 0o644);
        write_file(&vfs, 1, "/f3", b"extra3", 0o644);
        write_file(&vfs, 1, "/f4", b"extra4", 0o644);
        write_file(&vfs, 1, "/f5", b"extra5", 0o644);

        let fd0 = run(vfs.openat(1, StartAnchor::Root, "/f0", abi::O_RDONLY, 0)).unwrap();
        let fd1 = run(vfs.openat(1, StartAnchor::Root, "/f1", abi::O_RDONLY, 0)).unwrap();
        let fd2 = run(vfs.openat(1, StartAnchor::Root, "/f2", abi::O_RDONLY, 0)).unwrap();
        let fd3 = run(vfs.openat(1, StartAnchor::Root, "/f3", abi::O_RDONLY, 0)).unwrap();
        let fd4 = run(vfs.openat(1, StartAnchor::Root, "/f4", abi::O_RDONLY, 0)).unwrap();
        let fd5 = run(vfs.openat(1, StartAnchor::Root, "/f5", abi::O_RDONLY, 0)).unwrap();
        assert_eq!((fd0, fd1, fd2, fd3, fd4, fd5), (0, 1, 2, 3, 4, 5));

        assert_eq!(run(vfs.close_non_stdio_fds(1)).unwrap(), 3);
        assert!(vfs.releases().is_empty());

        // Stdio FDs 0, 1, 2 remain open and readable.
        for (fd, expected) in [(0u32, b"stdin".as_slice()), (1, b"stdout"), (2, b"stderr")] {
            let mut buf = [0u8; 16];
            let n = run(vfs.read(1, fd, &mut buf)).unwrap();
            assert_eq!(&buf[..n], expected);
        }
        // High FDs 3, 4, 5 are closed (EBADF).
        for fd in [3u32, 4, 5] {
            let mut buf = [0u8; 16];
            assert_eq!(run(vfs.read(1, fd, &mut buf)), Err(Errno::EBADF));
        }

        // Calling again is idempotent (0 closed) and unknown PID returns ESRCH.
        assert_eq!(run(vfs.close_non_stdio_fds(1)).unwrap(), 0);
        assert_eq!(run(vfs.close_non_stdio_fds(9999)), Err(Errno::ESRCH));
    }

    #[test]
    fn retire_non_system_namespaces_drops_cloned_namespaces_and_non_init_procs() {
        let vfs = new_tmpfs_vfs();
        run(vfs.mkdirat(1, StartAnchor::Root, "/priv", 0o755)).unwrap();

        // Fork PID 2 in an isolated mount namespace and attach a tracked private mount inside it.
        vfs.fork_process(1, 2, unshare_flags::CLONE_NEWNS).unwrap();
        let ns2 = vfs.process_namespace(2).unwrap();
        let (priv_backing, priv_dropped) = tracked_memfs_backing("priv-ns2", FsType::TmpFs);
        run(vfs.mount_on_namespace(
            &ns2,
            &Cred::root(),
            priv_backing,
            None,
            "tmpfs:priv",
            "/priv",
            MountFlags::default(),
            0,
            None,
        ))
        .unwrap();

        // Spawn PID 3 in system_ns and clone an additional standalone namespace.
        vfs.fork_process(1, 3, 0).unwrap();
        let (ns_extra, _) = vfs.clone_namespace(&vfs.system_namespace());
        assert!(!priv_dropped.get());

        // Drop our local `ns2` handle so only PID 2 + namespace registry hold it, while keeping
        // `ns_extra` alive to verify its mounts are detached even if an external `Rc` lingers.
        drop(ns2);
        let retired = vfs.retire_non_system_namespaces();
        assert_eq!(retired, 2);

        assert!(
            priv_dropped.get(),
            "private mount in retired namespace must be dropped"
        );
        assert!(ns_extra.borrow().is_empty());
        assert_eq!(vfs.process_namespace(2).err(), Some(Errno::ESRCH));
        assert_eq!(vfs.process_namespace(3).err(), Some(Errno::ESRCH));
        assert!(vfs.process_namespace(1).is_ok());
        assert!(!vfs.system_namespace().borrow().is_empty());

        // Idempotent second call returns 0.
        assert_eq!(vfs.retire_non_system_namespaces(), 0);
    }

    #[test]
    fn tmpfs_supports_read_only_mount_and_remount_for_0400_credentials() {
        let vfs = new_tmpfs_vfs();
        run(vfs.mkdirat(1, StartAnchor::Root, "/ro_direct", 0o755)).unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/run", 0o755)).unwrap();
        run(vfs.mkdirat(1, StartAnchor::Root, "/run/credentials", 0o711)).unwrap();
        run(vfs.mkdirat(
            1,
            StartAnchor::Root,
            "/run/credentials/demo.service",
            0o700,
        ))
        .unwrap();

        // 1. Direct MS_RDONLY tmpfs mount immediately refuses mutations with EROFS.
        run(vfs.mount(
            1,
            "tmpfs:ro-direct",
            "/ro_direct",
            Some("tmpfs"),
            mount_flags::MS_RDONLY
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NOEXEC,
            Some("mode=0500,size=4m"),
        ))
        .unwrap();
        assert_eq!(
            run(vfs.openat(
                1,
                StartAnchor::Root,
                "/ro_direct/nope",
                abi::O_WRONLY | abi::O_CREAT,
                0o400,
            )),
            Err(Errno::EROFS)
        );
        assert_eq!(
            run(vfs.mkdirat(1, StartAnchor::Root, "/ro_direct/sub", 0o700)),
            Err(Errno::EROFS)
        );

        // 2. systemd-creds lifecycle: mount RW tmpfs -> populate 0400 secret -> close fd ->
        //    MS_REMOUNT | MS_RDONLY -> verify 0400 read succeeds and all writes fail with EROFS.
        let cred_dir = "/run/credentials/demo.service";
        run(vfs.mount(
            1,
            "tmpfs:creds",
            cred_dir,
            Some("tmpfs"),
            mount_flags::MS_NODEV | mount_flags::MS_NOSUID | mount_flags::MS_NOEXEC,
            Some("mode=0700,size=4m"),
        ))
        .unwrap();

        let secret_path = "/run/credentials/demo.service/db-pass";
        let wfd = run(vfs.openat(
            1,
            StartAnchor::Root,
            secret_path,
            abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
            0o400,
        ))
        .unwrap();
        assert_eq!(
            run(vfs.write(1, wfd, b"super-secret-pqc-value")).unwrap(),
            22
        );
        run(vfs.setattrat(
            1,
            StartAnchor::Root,
            secret_path,
            &SetAttr {
                mode: Some(0o400),
                ..SetAttr::default()
            },
            false,
        ))
        .unwrap();

        // While a writable FD is still open, MS_REMOUNT | MS_RDONLY fails with EBUSY.
        assert_eq!(
            run(vfs.mount(
                1,
                "",
                cred_dir,
                None,
                mount_flags::MS_REMOUNT
                    | mount_flags::MS_RDONLY
                    | mount_flags::MS_NODEV
                    | mount_flags::MS_NOSUID
                    | mount_flags::MS_NOEXEC,
                None,
            )),
            Err(Errno::EBUSY)
        );

        run(vfs.close(1, wfd)).unwrap();
        run(vfs.setattrat(
            1,
            StartAnchor::Root,
            cred_dir,
            &SetAttr {
                mode: Some(0o500),
                ..SetAttr::default()
            },
            false,
        ))
        .unwrap();
        run(vfs.mount(
            1,
            "",
            cred_dir,
            None,
            mount_flags::MS_REMOUNT
                | mount_flags::MS_RDONLY
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NOEXEC,
            None,
        ))
        .unwrap();

        // Verify 0400 mode & read access succeed after RO remount.
        let st = run(vfs.statat(1, StartAnchor::Root, secret_path, false)).unwrap();
        assert_eq!(st.mode & 0o777, 0o400);
        assert_eq!(read_file_str(&vfs, 1, secret_path), "super-secret-pqc-value");

        // All mutating operations on the RO credential mount return EROFS.
        assert_eq!(
            run(vfs.openat(
                1,
                StartAnchor::Root,
                secret_path,
                abi::O_WRONLY,
                0,
            )),
            Err(Errno::EROFS)
        );
        assert_eq!(
            run(vfs.openat(
                1,
                StartAnchor::Root,
                "/run/credentials/demo.service/injected",
                abi::O_WRONLY | abi::O_CREAT,
                0o400,
            )),
            Err(Errno::EROFS)
        );
        assert_eq!(
            run(vfs.unlinkat(1, StartAnchor::Root, secret_path, false)),
            Err(Errno::EROFS)
        );
        assert_eq!(
            run(vfs.setattrat(
                1,
                StartAnchor::Root,
                secret_path,
                &SetAttr {
                    mode: Some(0o644),
                    ..SetAttr::default()
                },
                false,
            )),
            Err(Errno::EROFS)
        );
    }
}
