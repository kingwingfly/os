//! Open file descriptions (#48 scope 3, #51/#52 mount & namespace integration).
//! A [`File`] is Linux's `struct file`: its position and status flags are shared by every
//! descriptor that refers to it, in this process (`dup`) and in its children (`fork`).
//!
//! When opened through [`crate::Vfs`], a [`File`] carries `mount: Some(MountPin)`, enforcing
//! user-mount `owner_uid` ceilings (`EACCES` even for `uid 0`), `MS_RDONLY` (`EROFS`),
//! `MS_SYNCHRONOUS` durability, export revocation (`EACCES`), provider loss (`ENOTCONN` / `EIO`
//! uncertain writes), and `MNT_FORCE` (`EIO`).

use crate::fs::anon_inodes::AnonInodeFile;
use crate::fs::libfs::PseudoFs;
pub use crate::fs::nsfs::MountNsFile;
use crate::fs::pipefs::{PipeChannel, PipeFile};
use crate::fs::sockfs::{SocketFile, SocketTransport};
use crate::mount::{FsType, MountPin, ProviderHealth, ProviderState};
use crate::namespace::MountNamespace;
use crate::net::unix_sock::PipeEnd;
use crate::{
    Access, Conflict, Cred, FileType, Filesystem, Handle, LockFamily, LockKind, LockRange,
    Metadata, OpenOptions, OpenRef, Result, SeekFrom, SetAttr, Timespec, WriteAt,
};
use abi::Errno;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::rc::Rc;
use std::task::{Poll, Waker};

/// The driver releases owed by descriptions whose last reference was dropped rather than
/// closed. The kernel runs [`ReleaseQueue::flush`] when it next can, as Linux's
/// `task_work_run` and `delayed_fput` run the last `fput`.
#[derive(Clone, Default)]
pub struct ReleaseQueue(Rc<RefCell<Vec<Release>>>);

#[derive(Clone, Copy)]
enum ReleaseAction {
    ReleaseOpen,
    UnlockPosix(u64),
}

type Release = (
    Rc<dyn Filesystem>,
    OpenRef,
    Option<Rc<ProviderState>>,
    Option<u32>,
    ReleaseAction,
);

/// Deferred POSIX unlock payload created when an [`crate::FdTable`] drops without calling
/// `close_all().await`.
pub(crate) struct DeferredPosixUnlock {
    queue: ReleaseQueue,
    item: Release,
}

impl DeferredPosixUnlock {
    pub(crate) fn push(self) {
        let (fs, open, provider, owner_uid, action) = self.item;
        self.queue.push_action(fs, open, provider, owner_uid, action);
    }
}

/// A release removed from the queue but not yet answered. Cancellation puts it back.
struct PendingRelease<'a> {
    queue: &'a ReleaseQueue,
    item: Option<Release>,
}
impl Drop for PendingRelease<'_> {
    fn drop(&mut self) {
        if let Some((fs, open, provider, owner_uid, action)) = self.item.take() {
            self.queue.push_action(fs, open, provider, owner_uid, action);
        }
    }
}

impl ReleaseQueue {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.0.borrow().len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.borrow().is_empty()
    }
    fn push(
        &self,
        fs: Rc<dyn Filesystem>,
        open: OpenRef,
        provider: Option<Rc<ProviderState>>,
        owner_uid: Option<u32>,
    ) {
        self.push_action(fs, open, provider, owner_uid, ReleaseAction::ReleaseOpen);
    }
    fn push_action(
        &self,
        fs: Rc<dyn Filesystem>,
        open: OpenRef,
        provider: Option<Rc<ProviderState>>,
        owner_uid: Option<u32>,
        action: ReleaseAction,
    ) {
        if provider
            .as_ref()
            .is_some_and(|p| p.health() != ProviderHealth::Connected)
        {
            return;
        }
        self.0
            .borrow_mut()
            .push((fs, open, provider, owner_uid, action));
    }

    async fn run_one(&self, item: Release) -> Result<()> {
        if item
            .2
            .as_ref()
            .is_some_and(|p| p.health() != ProviderHealth::Connected)
        {
            return Ok(());
        }
        let mut pending = PendingRelease {
            queue: self,
            item: Some(item),
        };
        let (fs, open, provider, _, action) = pending.item.as_ref().expect("pending release");
        let released = match *action {
            ReleaseAction::ReleaseOpen => match provider {
                Some(p) => match p.guard_future(false, fs.release(open)).await {
                    Ok(()) => Ok(()),
                    Err(_) if p.health() != ProviderHealth::Connected => Ok(()),
                    Err(e) => Err(e),
                },
                None => fs.release(open).await,
            },
            ReleaseAction::UnlockPosix(owner) => {
                let fut = crate::locks::with_posix_lock_owner(
                    Some(owner),
                    fs.unlock(open, LockFamily::Posix, LockRange::WHOLE),
                );
                let _ = match provider {
                    Some(p) => p.guard_future(false, fut).await,
                    None => fut.await,
                };
                Ok(())
            }
        };
        pending.item.take();
        released
    }

    /// Take independent release jobs so a blocked provider cannot hold up another.
    pub fn take_pending(&self) -> impl Iterator<Item = impl Future<Output = Result<()>> + use<>> {
        let items = std::mem::take(&mut *self.0.borrow_mut());
        let queue = self.clone();
        items.into_iter().map(move |item| {
            let queue = queue.clone();
            async move { queue.run_one(item).await }
        })
    }

    /// Release every open reference queued, and say how the first that failed did. Every
    /// release is tried, whatever an earlier one says.
    pub async fn flush(&self) -> Result<()> {
        let mut result = Ok(());
        loop {
            let next = self.0.borrow_mut().pop();
            let Some(item) = next else {
                return result;
            };
            let released = self.run_one(item).await;
            if result.is_ok() {
                result = released;
            }
        }
    }

    /// Flush only queued releases that are either unmounted or belong to `providers` and pass
    /// the user-mount `owner_uid` check for `caller_uid` (also pruning dead/disconnected items).
    pub(crate) async fn flush_scoped(
        &self,
        caller_uid: u32,
        providers: &[*const ProviderState],
    ) -> Result<()> {
        let mut result = Ok(());
        loop {
            let next = {
                let mut vec = self.0.borrow_mut();
                vec.retain(|(_, _, prov, _, _)| {
                    prov.as_ref()
                        .is_none_or(|p| p.health() == ProviderHealth::Connected)
                });
                let pos = vec.iter().rposition(|(_, _, prov, owner_uid, _)| match prov {
                    None => true,
                    Some(p) => {
                        owner_uid.is_none_or(|u| u == caller_uid)
                            && providers.contains(&Rc::as_ptr(p))
                    }
                });
                pos.map(|idx| vec.remove(idx))
            };
            let Some(item) = next else {
                return result;
            };
            let released = self.run_one(item).await;
            if result.is_ok() {
                result = released;
            }
        }
    }
}

/// Linux's `f_pos_lock`: one read, write or seek at a time moves a description's position, so
/// calls through `dup`ed and inherited descriptors never use the same bytes twice.
#[derive(Default)]
struct PosLock {
    held: Cell<bool>,
    waiters: WaitQueue,
}
struct PosGuard<'a>(&'a PosLock);

/// Single-threaded wait queue. Each suspended future owns exactly one registration.
#[derive(Default)]
pub(crate) struct WaitQueue {
    next_waiter: Cell<u64>,
    waiters: RefCell<BTreeMap<u64, Waker>>,
}

struct Registration<'a> {
    queue: &'a WaitQueue,
    id: u64,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.queue.waiters.borrow_mut().remove(&self.id);
    }
}

impl WaitQueue {
    pub(crate) async fn wait<T>(&self, mut attempt: impl FnMut() -> Poll<T>) -> T {
        let id = self.next_waiter.get();
        self.next_waiter.set(id + 1);
        let _registration = Registration { queue: self, id };
        poll_fn(|cx| {
            let result = attempt();
            if result.is_pending() {
                self.waiters.borrow_mut().insert(id, cx.waker().clone());
            }
            result
        })
        .await
    }

    pub(crate) fn wake_all(&self) {
        for waker in self.waiters.take().into_values() {
            waker.wake();
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.waiters.borrow().len()
    }
}

impl PosLock {
    async fn lock(&self) -> PosGuard<'_> {
        self.waiters
            .wait(|| {
                if self.held.replace(true) {
                    Poll::Pending
                } else {
                    Poll::Ready(PosGuard(self))
                }
            })
            .await
    }
}
impl Drop for PosGuard<'_> {
    fn drop(&mut self) {
        self.0.held.set(false);
        self.0.waiters.wake_all();
    }
}

enum FilePayload {
    Driver,
    MountNs {
        info: MountNsFile,
        pseudo: Option<Rc<PseudoFs>>,
        closed: Cell<bool>,
    },
    Pipe {
        pipe: PipeFile,
        pseudo: Rc<PseudoFs>,
        closed: Cell<bool>,
    },
    Socket {
        sock: SocketFile,
        pseudo: Rc<PseudoFs>,
        closed: Cell<bool>,
    },
    AnonInode {
        anon: AnonInodeFile,
        pseudo: Rc<PseudoFs>,
        closed: Cell<bool>,
    },
    VirtualBytes {
        bytes: Rc<Vec<u8>>,
        metadata: Metadata,
    },
}

/// An open file description.
pub struct File {
    fs: Rc<dyn Filesystem>,
    open: OpenRef,
    handle: Handle,
    file_type: Option<FileType>,
    /// The opener's credential, as Linux keeps `f_cred`; never current-call authentication.
    cred: Cred,
    mount: Option<MountPin>,
    backing_provider: Option<Rc<ProviderState>>,
    backing_owner_uid: Option<u32>,
    payload: FilePayload,
    writable_tracked: Cell<bool>,
    pos: Cell<u64>,
    pos_lock: PosLock,
    append: Cell<bool>,
    nonblock: Cell<bool>,
    /// The counted references ([`FileRef`]) to it.
    refs: Cell<usize>,
    releases: ReleaseQueue,
}

impl Drop for File {
    fn drop(&mut self) {
        self.release_writable_tracking();
        self.release_pseudo();
    }
}

impl File {
    pub fn fs(&self) -> &Rc<dyn Filesystem> {
        &self.fs
    }
    /// The driver's open reference.
    pub fn open_ref(&self) -> &OpenRef {
        &self.open
    }
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
    pub fn cred(&self) -> &Cred {
        &self.cred
    }
    pub fn access(&self) -> Access {
        self.open.access
    }
    /// File type captured at open, available without a provider round trip.
    pub fn file_type(&self) -> Option<FileType> {
        self.file_type
    }
    pub fn mount_pin(&self) -> Option<&MountPin> {
        self.mount.as_ref()
    }
    fn effective_provider(&self) -> Option<&Rc<ProviderState>> {
        self.mount
            .as_ref()
            .map(|p| p.provider())
            .or(self.backing_provider.as_ref())
    }
    fn effective_owner_uid(&self) -> Option<u32> {
        if let Some(pin) = &self.mount {
            if pin.allow_other() {
                None
            } else {
                pin.owner_uid()
            }
        } else {
            self.backing_owner_uid
        }
    }
    pub fn mount_ns(&self) -> Option<&MountNsFile> {
        match &self.payload {
            FilePayload::MountNs { info, .. } => Some(info),
            _ => None,
        }
    }
    pub fn pipe_file(&self) -> Option<&PipeFile> {
        match &self.payload {
            FilePayload::Pipe { pipe, .. } => Some(pipe),
            _ => None,
        }
    }
    pub fn socket_file(&self) -> Option<&SocketFile> {
        match &self.payload {
            FilePayload::Socket { sock, .. } => Some(sock),
            _ => None,
        }
    }
    pub fn anon_inode_file(&self) -> Option<&AnonInodeFile> {
        match &self.payload {
            FilePayload::AnonInode { anon, .. } => Some(anon),
            _ => None,
        }
    }
    /// Kernel-internal pseudo-filesystem type backing this open description, if any.
    pub fn pseudo_fstype(&self) -> Option<FsType> {
        match &self.payload {
            FilePayload::Pipe { .. } => Some(FsType::PipeFs),
            FilePayload::Socket { .. } => Some(FsType::SockFs),
            FilePayload::MountNs { .. } => Some(FsType::NsFs),
            FilePayload::AnonInode { .. } => Some(FsType::AnonInodeFs),
            FilePayload::Driver | FilePayload::VirtualBytes { .. } => None,
        }
    }
    /// Linux-compatible `/proc/<pid>/fd/<n>` symlink text for kernel-internal pseudo-filesystems
    /// (`pipe:[ino]`, `socket:[ino]`, `mnt:[ns_id]`, `anon_inode:<label>`).
    pub fn pseudo_link(&self) -> Option<String> {
        match &self.payload {
            FilePayload::Pipe { pseudo, .. } => Some(
                pseudo
                    .link_label(self.handle.node.ino)
                    .unwrap_or_else(|| format!("pipe:[{}]", self.handle.node.ino)),
            ),
            FilePayload::Socket { pseudo, .. } => Some(
                pseudo
                    .link_label(self.handle.node.ino)
                    .unwrap_or_else(|| format!("socket:[{}]", self.handle.node.ino)),
            ),
            FilePayload::MountNs { info, .. } => {
                let ns_id = info.ns.borrow().id().0;
                Some(format!("mnt:[{ns_id}]"))
            }
            FilePayload::AnonInode { anon, .. } => Some(format!("anon_inode:{}", anon.label)),
            FilePayload::Driver | FilePayload::VirtualBytes { .. } => None,
        }
    }
    /// Whether this description lives on a kernel-internal (`kern_mount`) pseudo-filesystem.
    pub fn is_pseudo(&self) -> bool {
        self.pseudo_fstype().is_some()
    }
    pub fn is_virtual(&self) -> bool {
        !matches!(self.payload, FilePayload::Driver)
    }
    /// The position reads and writes move, as `Seek::stream_position` reads it.
    pub fn position(&self) -> u64 {
        self.pos.get()
    }
    pub fn is_append(&self) -> bool {
        self.append.get()
    }
    /// fcntl(F_SETFL) of O_APPEND: shared by every descriptor of the description.
    pub fn set_append(&self, append: bool) {
        self.append.set(append);
    }
    pub fn is_nonblock(&self) -> bool {
        self.nonblock.get()
    }
    /// fcntl(F_SETFL) of O_NONBLOCK: shared by every descriptor of the description.
    pub fn set_nonblock(&self, nonblock: bool) {
        self.nonblock.set(nonblock);
    }

    fn release_pseudo(&self) {
        match &self.payload {
            FilePayload::Pipe {
                pipe,
                pseudo,
                closed,
            } => {
                if !closed.replace(true) {
                    pipe.channel.close_end(pipe.end);
                    pseudo.release_inode(self.handle.node.ino);
                }
            }
            FilePayload::Socket { pseudo, closed, .. } => {
                if !closed.replace(true) {
                    pseudo.release_inode(self.handle.node.ino);
                }
            }
            FilePayload::MountNs { pseudo, closed, .. } => {
                if !closed.replace(true)
                    && let Some(p) = pseudo
                {
                    p.release_inode(self.handle.node.ino);
                }
            }
            FilePayload::AnonInode {
                anon,
                pseudo,
                closed,
            } => {
                if !closed.replace(true) {
                    if let Some(ops) = &anon.ops {
                        ops.on_close();
                    }
                    pseudo.release_inode(self.handle.node.ino);
                }
            }
            FilePayload::Driver | FilePayload::VirtualBytes { .. } => {}
        }
    }

    fn release_writable_tracking(&self) {
        if self.writable_tracked.replace(false)
            && let Some(pin) = &self.mount
        {
            pin.slot().dec_writable_opens();
        }
    }

    async fn guard<T, F>(
        &self,
        cred: &Cred,
        is_mutating: bool,
        check_rofs: bool,
        fut: F,
    ) -> Result<T>
    where
        F: Future<Output = Result<T>>,
    {
        if let Some(pin) = &self.mount {
            pin.guard_op(cred, is_mutating, check_rofs, fut).await
        } else {
            fut.await
        }
    }
}

/// One counted reference to a [`File`]. See the module's documentation.
pub struct FileRef {
    file: Rc<File>,
    /// Whether dropping it gives its reference back: [`FileRef::close`] gives it back itself.
    counted: bool,
    /// Process/fd-table owner ID for POSIX (`F_SETLK`/`F_SETLKW`) locks when obtained from an
    /// [`crate::FdTable`], or `None` for standalone open file description references.
    posix_owner: Option<u64>,
    /// Tracks whether any POSIX advisory lock was requested via this reference so `close` and
    /// `FdTable::drop` skip unconditional `fs.unlock(Posix, WHOLE)` RPCs when unused.
    has_posix_lock: Cell<bool>,
}

impl std::ops::Deref for FileRef {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl Clone for FileRef {
    fn clone(&self) -> Self {
        self.file.refs.set(self.file.refs.get() + 1);
        Self {
            file: self.file.clone(),
            counted: true,
            posix_owner: self.posix_owner,
            has_posix_lock: Cell::new(self.has_posix_lock.get()),
        }
    }
}

impl Drop for FileRef {
    fn drop(&mut self) {
        if self.counted && self.put() {
            self.file.release_writable_tracking();
            self.file.release_pseudo();
            if matches!(self.file.payload, FilePayload::Driver) {
                let provider = self.file.effective_provider().cloned();
                let owner_uid = self.file.effective_owner_uid();
                self.file.releases.push(
                    self.file.fs.clone(),
                    self.file.open.clone(),
                    provider,
                    owner_uid,
                );
            }
        }
    }
}

impl FileRef {
    /// A new description of the open reference `open`, which the driver gave for `handle` and
    /// `cred`, with the status `options` give (`O_APPEND`); its last reference, dropped, is
    /// released through `releases`.
    pub fn new(
        fs: Rc<dyn Filesystem>,
        open: OpenRef,
        handle: Handle,
        cred: Cred,
        options: &OpenOptions,
        releases: &ReleaseQueue,
    ) -> Self {
        Self {
            file: Rc::new(File {
                fs,
                open,
                handle,
                file_type: None,
                cred,
                mount: None,
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::Driver,
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(options.is_append()),
                nonblock: Cell::new(false),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        }
    }

    /// An internal `O_PATH` anchor/mount reference that does not pin a [`MountSlot`] as busy
    /// (`root_open`, `mountpoint_open`, `PathAnchor.open`), while still guarding `release`
    /// through its backing [`ProviderState`] and `owner_uid`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_provider(
        fs: Rc<dyn Filesystem>,
        provider: Rc<ProviderState>,
        owner_uid: Option<u32>,
        open: OpenRef,
        handle: Handle,
        cred: Cred,
        options: &OpenOptions,
        releases: &ReleaseQueue,
    ) -> Self {
        Self {
            file: Rc::new(File {
                fs,
                open,
                handle,
                file_type: None,
                cred,
                mount: None,
                backing_provider: Some(provider),
                backing_owner_uid: owner_uid,
                payload: FilePayload::Driver,
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(options.is_append()),
                nonblock: Cell::new(false),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        }
    }

    /// A mount-pinned description opened through [`crate::Vfs`]. Tracks `MountPin` busy count
    /// and writable-open count (`remount,ro -> EBUSY`).
    pub fn new_mounted(
        pin: MountPin,
        open: OpenRef,
        handle: Handle,
        cred: Cred,
        options: &OpenOptions,
        releases: &ReleaseQueue,
    ) -> Self {
        Self::new_mounted_with_type(pin, open, handle, None, cred, options, releases)
    }

    /// A mount-pinned description carrying its known [`FileType`] (`CharDevice` opens/writes are
    /// exempt from `MS_RDONLY` and writable-open remount tracking).
    pub fn new_mounted_with_type(
        pin: MountPin,
        open: OpenRef,
        handle: Handle,
        file_type: Option<FileType>,
        cred: Cred,
        options: &OpenOptions,
        releases: &ReleaseQueue,
    ) -> Self {
        let fs = Rc::clone(pin.fs());
        let writable = open.access.writes() && file_type != Some(FileType::CharDevice);
        if writable {
            pin.slot().inc_writable_opens();
        }
        Self {
            file: Rc::new(File {
                fs,
                open,
                handle,
                file_type,
                cred,
                mount: Some(pin),
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::Driver,
                writable_tracked: Cell::new(writable),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(options.is_append()),
                nonblock: Cell::new(false),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        }
    }

    /// A kernel namespace description backed by internal `nsfs` (`NSFS_MAGIC`, `mnt:[<id>]`).
    pub fn new_ns_on_nsfs(
        nsfs: Rc<PseudoFs>,
        instance_id: String,
        ns: Rc<RefCell<MountNamespace>>,
        access: Access,
        cred: Cred,
        releases: &ReleaseQueue,
    ) -> Self {
        let ns_id = ns.borrow().id().0;
        let (handle, _, _) = nsfs.alloc_inode(
            FileType::File,
            0o444,
            0,
            0,
            Some(ns_id),
            |ino| format!("mnt:[{ino}]"),
        );
        let open = nsfs.open_existing(handle.node, access, false);
        let fs: Rc<dyn Filesystem> = Rc::clone(&nsfs) as Rc<dyn Filesystem>;
        Self {
            file: Rc::new(File {
                fs,
                open,
                handle,
                file_type: Some(FileType::File),
                cred,
                mount: None,
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::MountNs {
                    info: MountNsFile { instance_id, ns },
                    pseudo: Some(nsfs),
                    closed: Cell::new(false),
                },
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(false),
                nonblock: Cell::new(false),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        }
    }

    /// Allocate a paired `(read_end, write_end)` on internal `pipefs` (`PIPEFS_MAGIC`, `S_IFIFO`)
    /// sharing one `(st_dev, st_ino)` inode and one [`PipeChannel`], matching Linux `pipe2(2)`.
    pub fn new_pipe_pair(
        pipefs: Rc<PseudoFs>,
        channel: Rc<PipeChannel>,
        cred: Cred,
        nonblock: bool,
        releases: &ReleaseQueue,
    ) -> (Self, Self) {
        let (handle, _, _) = pipefs.alloc_inode(
            FileType::Fifo,
            0o600,
            cred.identity.id,
            cred.identity.group,
            None,
            |ino| format!("pipe:[{ino}]"),
        );
        let r_open = pipefs.open_existing(handle.node, Access::Read, false);
        let w_open = pipefs.open_existing(handle.node, Access::Write, true);
        let fs_r: Rc<dyn Filesystem> = Rc::clone(&pipefs) as Rc<dyn Filesystem>;
        let fs_w: Rc<dyn Filesystem> = Rc::clone(&pipefs) as Rc<dyn Filesystem>;
        let r_file = Self {
            file: Rc::new(File {
                fs: fs_r,
                open: r_open,
                handle: handle.clone(),
                file_type: Some(FileType::Fifo),
                cred: cred.clone(),
                mount: None,
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::Pipe {
                    pipe: PipeFile {
                        channel: Rc::clone(&channel),
                        end: PipeEnd::Read,
                    },
                    pseudo: Rc::clone(&pipefs),
                    closed: Cell::new(false),
                },
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(false),
                nonblock: Cell::new(nonblock),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        };
        let w_file = Self {
            file: Rc::new(File {
                fs: fs_w,
                open: w_open,
                handle,
                file_type: Some(FileType::Fifo),
                cred,
                mount: None,
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::Pipe {
                    pipe: PipeFile {
                        channel,
                        end: PipeEnd::Write,
                    },
                    pseudo: pipefs,
                    closed: Cell::new(false),
                },
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(false),
                nonblock: Cell::new(nonblock),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        };
        (r_file, w_file)
    }

    /// Allocate a socket file description on internal `sockfs` (`SOCKFS_MAGIC`, `S_IFSOCK`,
    /// `socket:[<ino>]`), matching Linux `sock_alloc_file`.
    pub fn new_socket(
        sockfs: Rc<PseudoFs>,
        transport: SocketTransport,
        cred: Cred,
        nonblock: bool,
        releases: &ReleaseQueue,
    ) -> Self {
        let (handle, _, _) = sockfs.alloc_inode(
            FileType::Socket,
            0o777,
            cred.identity.id,
            cred.identity.group,
            None,
            |ino| format!("socket:[{ino}]"),
        );
        let open = sockfs.open_existing(handle.node, Access::ReadWrite, false);
        let fs: Rc<dyn Filesystem> = Rc::clone(&sockfs) as Rc<dyn Filesystem>;
        Self {
            file: Rc::new(File {
                fs,
                open,
                handle,
                file_type: Some(FileType::Socket),
                cred,
                mount: None,
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::Socket {
                    sock: SocketFile { transport },
                    pseudo: sockfs,
                    closed: Cell::new(false),
                },
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(false),
                nonblock: Cell::new(nonblock),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        }
    }

    /// Allocate an anonymous kernel inode description on internal `anon_inodefs`
    /// (`ANON_INODE_FS_MAGIC`, `anon_inode:<label>`), matching Linux `anon_inode_getfile`.
    pub fn new_anon_inode(
        anon_fs: Rc<PseudoFs>,
        anon: AnonInodeFile,
        access: Access,
        cred: Cred,
        nonblock: bool,
        releases: &ReleaseQueue,
    ) -> Self {
        let label = anon.label.clone();
        let (handle, _, _) = anon_fs.alloc_inode(
            FileType::File,
            0o600,
            cred.identity.id,
            cred.identity.group,
            None,
            move |_| format!("anon_inode:{label}"),
        );
        let open = anon_fs.open_existing(handle.node, access, false);
        let fs: Rc<dyn Filesystem> = Rc::clone(&anon_fs) as Rc<dyn Filesystem>;
        Self {
            file: Rc::new(File {
                fs,
                open,
                handle,
                file_type: Some(FileType::File),
                cred,
                mount: None,
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::AnonInode {
                    anon,
                    pseudo: anon_fs,
                    closed: Cell::new(false),
                },
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(false),
                nonblock: Cell::new(nonblock),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        }
    }

    /// A synthesized read-only virtual file (e.g. `/proc/<pid>/mountinfo`, `/proc/<pid>/mounts`,
    /// `/proc/<pid>/fdinfo/<n>`) whose snapshot bytes are captured at open time.
    #[allow(clippy::too_many_arguments)]
    pub fn new_virtual_bytes(
        fs: Rc<dyn Filesystem>,
        pin: Option<MountPin>,
        handle: Handle,
        access: Access,
        cred: Cred,
        bytes: Vec<u8>,
        mut metadata: Metadata,
        releases: &ReleaseQueue,
    ) -> Self {
        metadata.size = bytes.len() as u64;
        let file_type = metadata.file_type;
        let open = OpenRef {
            fs: fs.id().clone(),
            id: 0,
            node: handle.node,
            access,
        };
        Self {
            file: Rc::new(File {
                fs,
                open,
                handle,
                file_type: Some(file_type),
                cred,
                mount: pin,
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::VirtualBytes {
                    bytes: Rc::new(bytes),
                    metadata,
                },
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(false),
                nonblock: Cell::new(false),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        }
    }

    pub(crate) fn reopen_virtual(
        &self,
        access: Access,
        cred: Cred,
        releases: &ReleaseQueue,
    ) -> Option<Self> {
        let FilePayload::VirtualBytes { bytes, metadata } = &self.file.payload else {
            return None;
        };
        let open = OpenRef {
            fs: self.file.fs.id().clone(),
            id: 0,
            node: self.file.handle.node,
            access,
        };
        Some(Self {
            file: Rc::new(File {
                fs: Rc::clone(&self.file.fs),
                open,
                handle: self.file.handle.clone(),
                file_type: Some(metadata.file_type),
                cred,
                mount: self.file.mount.clone(),
                backing_provider: None,
                backing_owner_uid: None,
                payload: FilePayload::VirtualBytes {
                    bytes: Rc::clone(bytes),
                    metadata: metadata.clone(),
                },
                writable_tracked: Cell::new(false),
                pos: Cell::new(0),
                pos_lock: PosLock::default(),
                append: Cell::new(false),
                nonblock: Cell::new(false),
                refs: Cell::new(1),
                releases: releases.clone(),
            }),
            counted: true,
            posix_owner: None,
            has_posix_lock: Cell::new(false),
        })
    }

    /// Whether two references are to the same description.
    pub fn ptr_eq(&self, other: &FileRef) -> bool {
        Rc::ptr_eq(&self.file, &other.file)
    }

    /// Process/fd-table POSIX lock owner associated with this handle, if obtained from an
    /// [`crate::FdTable`].
    pub fn posix_owner(&self) -> Option<u64> {
        self.posix_owner
    }

    /// Clone this description reference and associate it with a process/fd-table POSIX lock owner.
    pub fn with_posix_owner(&self, owner: u64) -> Self {
        let mut cloned = self.clone();
        cloned.posix_owner = Some(owner);
        cloned
    }

    pub(crate) fn into_posix_owner(mut self, owner: u64) -> Self {
        self.posix_owner = Some(owner);
        self
    }

    pub(crate) fn without_posix_owner(mut self) -> Self {
        self.posix_owner = None;
        self
    }

    pub(crate) fn posix_unlock_item(&self, owner: u64) -> Option<DeferredPosixUnlock> {
        if !matches!(self.file.payload, FilePayload::Driver)
            || self.file.open.access == Access::Path
        {
            return None;
        }
        if !self.has_posix_lock.get() && !crate::locks::has_posix_lock(owner, &self.file.open.fs) {
            return None;
        }
        let provider = self.file.effective_provider().cloned();
        if provider
            .as_ref()
            .is_some_and(|p| p.health() != ProviderHealth::Connected)
        {
            return None;
        }
        let owner_uid = self.file.effective_owner_uid();
        Some(DeferredPosixUnlock {
            queue: self.file.releases.clone(),
            item: (
                self.file.fs.clone(),
                self.file.open.clone(),
                provider,
                owner_uid,
                ReleaseAction::UnlockPosix(owner),
            ),
        })
    }

    /// Give this reference back; whether it was the last.
    fn put(&self) -> bool {
        let refs = self.file.refs.get() - 1;
        self.file.refs.set(refs);
        refs == 0
    }

    /// close(2): give this reference back now. If obtained from an [`crate::FdTable`], releases
    /// all POSIX (`F_SETLK`/`F_SETLKW`) locks held by that process/fd-table on this inode even if
    /// other descriptors remain open. If it was the last reference to the open description, the
    /// driver's open reference is released before this returns (freeing any `flock` locks), and
    /// its error, if any, is close's (except on revoked or lost mounts where local descriptor
    /// cleanup succeeds per contract §4).
    pub async fn close(mut self) -> Result<()> {
        if let Some(owner) = self.posix_owner
            && matches!(self.file.payload, FilePayload::Driver)
            && self.file.open.access != Access::Path
            && (self.has_posix_lock.get()
                || crate::locks::has_posix_lock(owner, &self.file.open.fs))
        {
            let connected = self
                .file
                .effective_provider()
                .is_none_or(|p| p.health() == ProviderHealth::Connected);
            if connected {
                let _ = crate::locks::with_posix_lock_owner(Some(owner), async {
                    match self.file.effective_provider() {
                        Some(prov) => {
                            prov.guard_future(
                                false,
                                self.file.fs.unlock(
                                    &self.file.open,
                                    LockFamily::Posix,
                                    LockRange::WHOLE,
                                ),
                            )
                            .await
                        }
                        None => {
                            self.file
                                .fs
                                .unlock(&self.file.open, LockFamily::Posix, LockRange::WHOLE)
                                .await
                        }
                    }
                })
                .await;
            }
        }
        let result = if self.file.refs.get() == 1 {
            self.file.release_writable_tracking();
            self.file.release_pseudo();
            match &self.file.payload {
                FilePayload::Driver => match self.file.effective_provider() {
                    Some(prov) => {
                        if prov.health() != ProviderHealth::Connected {
                            Ok(())
                        } else {
                            match prov
                                .guard_future(false, self.file.fs.release(&self.file.open))
                                .await
                            {
                                Ok(()) => Ok(()),
                                Err(_) if prov.health() != ProviderHealth::Connected => Ok(()),
                                Err(e) => Err(e),
                            }
                        }
                    }
                    None => self.file.fs.release(&self.file.open).await,
                },
                FilePayload::MountNs { .. }
                | FilePayload::Pipe { .. }
                | FilePayload::Socket { .. }
                | FilePayload::AnonInode { .. }
                | FilePayload::VirtualBytes { .. } => Ok(()),
            }
        } else {
            Ok(())
        };
        self.counted = false;
        self.put();
        result
    }

    /// stat through the description (fstat).
    pub async fn metadata(&self) -> Result<Metadata> {
        self.metadata_as(&self.cred).await
    }

    pub async fn metadata_as(&self, cred: &Cred) -> Result<Metadata> {
        let _call = self.clone();
        match &self.payload {
            FilePayload::Driver => {
                self.guard(cred, false, false, self.fs.open_metadata(&self.open))
                    .await
            }
            FilePayload::Pipe { .. } | FilePayload::Socket { .. } | FilePayload::AnonInode { .. } => {
                self.fs.open_metadata(&self.open).await
            }
            FilePayload::MountNs { pseudo, .. } => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                if pseudo.is_some() {
                    return self.fs.open_metadata(&self.open).await;
                }
                Ok(Metadata {
                    file_type: FileType::File,
                    mode: 0o444,
                    nlink: 1,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    atime: Timespec::default(),
                    mtime: Timespec::default(),
                    ctime: Timespec::default(),
                    rdev: None,
                    acl: false,
                })
            }
            FilePayload::VirtualBytes { metadata, .. } => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                Ok(metadata.clone())
            }
        }
    }

    /// Descriptor attribute mutation (`fchmod`, `fchown`, `futimens`), acting with `self.cred`.
    pub async fn setattr(&self, attr: &SetAttr) -> Result<Metadata> {
        self.setattr_as(&self.cred, attr).await
    }

    /// Descriptor attribute mutation (`fchmod`, `fchown`, `futimens`) acting with the caller's
    /// current `cred` (contract §2.3) and enforcing mount ownership, `MS_RDONLY`, `MS_SYNCHRONOUS`,
    /// and provider health.
    pub async fn setattr_as(&self, cred: &Cred, attr: &SetAttr) -> Result<Metadata> {
        if self.access() == Access::Path {
            return Err(Errno::EBADF);
        }
        let Some(pin) = &self.file.mount else {
            return Err(Errno::EPERM);
        };
        let _call = self.clone();
        match &self.file.payload {
            FilePayload::Driver => {
                let meta = self
                    .file
                    .guard(
                        cred,
                        true,
                        true,
                        self.file
                            .fs
                            .setattr_open(cred, &self.file.handle, &self.file.open, attr),
                    )
                    .await?;
                if pin.effective_flags().synchronous {
                    self.file
                        .guard(cred, true, false, self.file.fs.sync_all(&self.file.open))
                        .await?;
                    pin.backing().record_sync();
                }
                Ok(meta)
            }
            FilePayload::MountNs { .. }
            | FilePayload::Pipe { .. }
            | FilePayload::Socket { .. }
            | FilePayload::AnonInode { .. }
            | FilePayload::VirtualBytes { .. } => {
                pin.guard_enter(cred)?;
                if pin.effective_rdonly() {
                    return Err(Errno::EROFS);
                }
                if *attr == SetAttr::default() {
                    return self.metadata_as(cred).await;
                }
                Err(Errno::EPERM)
            }
        }
    }

    fn is_tun_device(&self) -> bool {
        matches!(self.file.payload, FilePayload::Driver)
            && self.file.fs.is_nonseekable_open(&self.file.open)
    }

    /// lseek(2), as `Seek::seek`: EINVAL for a position before 0, ESPIPE on pipes/sockets/nsfs/anon_inode.
    pub async fn seek(&self, from: SeekFrom) -> Result<u64> {
        self.seek_as(&self.cred, from).await
    }

    pub async fn seek_as(&self, cred: &Cred, from: SeekFrom) -> Result<u64> {
        if self.access() == Access::Path {
            return Err(Errno::EBADF);
        }
        if matches!(
            self.payload,
            FilePayload::Pipe { .. }
                | FilePayload::Socket { .. }
                | FilePayload::MountNs { .. }
                | FilePayload::AnonInode { .. }
        ) {
            return Err(Errno::ESPIPE);
        }
        if self.is_tun_device() {
            return Err(Errno::EPIPE);
        }
        let _call = self.clone();
        let _pos = self.pos_lock.lock().await;
        let (base, offset) = match from {
            SeekFrom::Start(at) => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                (at, 0)
            }
            SeekFrom::Current(offset) => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                (self.pos.get(), offset)
            }
            SeekFrom::End(offset) => {
                let size = match &self.payload {
                    FilePayload::Driver => {
                        self.guard(cred, false, false, self.fs.open_metadata(&self.open))
                            .await?
                            .size
                    }
                    FilePayload::VirtualBytes { bytes, .. } => {
                        if let Some(pin) = &self.mount {
                            pin.guard_enter(cred)?;
                        }
                        bytes.len() as u64
                    }
                    FilePayload::MountNs { .. }
                    | FilePayload::Pipe { .. }
                    | FilePayload::Socket { .. }
                    | FilePayload::AnonInode { .. } => unreachable!(),
                };
                (size, offset)
            }
        };
        let at = base.checked_add_signed(offset).ok_or(Errno::EINVAL)?;
        if at > crate::FILE_MAX {
            return Err(Errno::EINVAL);
        }
        self.pos.set(at);
        Ok(at)
    }

    /// read(2): into `buf` from the shared position, which moves past what was read.
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize> {
        self.read_as(&self.cred, buf).await
    }

    pub async fn read_as(&self, cred: &Cred, buf: &mut [u8]) -> Result<usize> {
        if !self.access().reads() {
            return Err(Errno::EBADF);
        }
        match &self.payload {
            FilePayload::MountNs { .. } => return Err(Errno::EINVAL),
            FilePayload::Pipe { pipe, .. } => {
                let _call = self.clone();
                return pipe.channel.read(buf, self.is_nonblock()).await;
            }
            FilePayload::Socket { .. } => return Err(Errno::ENOTCONN),
            FilePayload::AnonInode { anon, .. } => {
                let _call = self.clone();
                return match &anon.ops {
                    Some(ops) => ops.read_async(buf, self.is_nonblock()).await,
                    None => Err(Errno::EINVAL),
                };
            }
            FilePayload::Driver | FilePayload::VirtualBytes { .. } => {}
        }
        let is_tun = self.is_tun_device();
        let _call = self.clone();
        let _pos = self.pos_lock.lock().await;
        let at = if is_tun { 0 } else { self.pos.get() };
        let read = match &self.payload {
            FilePayload::Driver => {
                self.guard(cred, false, false, self.fs.read_at(&self.open, buf, at))
                    .await?
            }
            FilePayload::VirtualBytes { bytes, .. } => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                read_slice(bytes, at, buf)?
            }
            _ => unreachable!(),
        };
        if !is_tun {
            self.pos.set(at + read as u64);
        }
        Ok(read)
    }

    /// write(2): at the shared position, or, with O_APPEND, at the end as the driver finds it
    /// when the write lands.
    pub async fn write(&self, buf: &[u8]) -> Result<usize> {
        self.write_as(&self.cred, buf).await
    }

    pub async fn write_as(&self, cred: &Cred, buf: &[u8]) -> Result<usize> {
        match &self.payload {
            FilePayload::MountNs { .. } => {
                return Err(if self.access().writes() {
                    Errno::EINVAL
                } else {
                    Errno::EBADF
                });
            }
            FilePayload::Pipe { pipe, .. } => {
                if !self.access().writes() {
                    return Err(Errno::EBADF);
                }
                let _call = self.clone();
                return pipe.channel.write(buf, self.is_nonblock()).await;
            }
            FilePayload::Socket { .. } => {
                if !self.access().writes() {
                    return Err(Errno::EBADF);
                }
                return Err(Errno::ENOTCONN);
            }
            FilePayload::AnonInode { anon, .. } => {
                if !self.access().writes() {
                    return Err(Errno::EBADF);
                }
                let _call = self.clone();
                return match &anon.ops {
                    Some(ops) => ops.write_async(buf, self.is_nonblock()).await,
                    None => Err(Errno::EINVAL),
                };
            }
            FilePayload::VirtualBytes { .. } => return Err(Errno::EBADF),
            FilePayload::Driver => {}
        }
        if !self.access().writes() {
            return Err(Errno::EBADF);
        }
        let is_tun = self.is_tun_device();
        let is_char_dev = is_tun || self.file.file_type == Some(FileType::CharDevice);
        let _call = self.clone();
        let _pos = self.pos_lock.lock().await;
        let at = if is_tun {
            WriteAt::Offset(0)
        } else if self.is_append() {
            WriteAt::End
        } else {
            WriteAt::Offset(self.pos.get())
        };
        let written = self
            .guard(
                cred,
                true,
                !is_char_dev,
                self.fs.write_at(&self.open, buf, at),
            )
            .await?;
        if written.len > 0 && !is_tun {
            self.pos.set(written.offset + written.len as u64);
            if !is_char_dev
                && let Some(pin) = &self.mount
                && pin.effective_flags().synchronous
            {
                pin.guard_op(cred, true, false, self.fs.sync_all(&self.open))
                    .await?;
                pin.backing().record_sync();
            }
        }
        Ok(written.len)
    }

    /// pread(2), as `FileExt::read_at`: the position does not move.
    pub async fn read_at(&self, buf: &mut [u8], offset: u64) -> Result<usize> {
        self.read_at_as(&self.cred, buf, offset).await
    }

    pub async fn read_at_as(&self, cred: &Cred, buf: &mut [u8], offset: u64) -> Result<usize> {
        if !self.access().reads() {
            return Err(Errno::EBADF);
        }
        if self.is_tun_device() {
            return Err(Errno::EPIPE);
        }
        let _call = self.clone();
        match &self.payload {
            FilePayload::Driver => {
                self.guard(cred, false, false, self.fs.read_at(&self.open, buf, offset))
                    .await
            }
            FilePayload::VirtualBytes { bytes, .. } => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                read_slice(bytes, offset, buf)
            }
            FilePayload::Pipe { .. }
            | FilePayload::Socket { .. }
            | FilePayload::MountNs { .. }
            | FilePayload::AnonInode { .. } => Err(Errno::ESPIPE),
        }
    }

    /// pwrite(2), as `FileExt::write_at`: the position does not move.
    pub async fn write_at(&self, buf: &[u8], offset: u64) -> Result<usize> {
        self.write_at_as(&self.cred, buf, offset).await
    }

    pub async fn write_at_as(&self, cred: &Cred, buf: &[u8], offset: u64) -> Result<usize> {
        if !self.access().writes() {
            return Err(Errno::EBADF);
        }
        if self.is_tun_device() {
            return Err(Errno::EPIPE);
        }
        let at = if self.is_append() {
            WriteAt::End
        } else {
            WriteAt::Offset(offset)
        };
        self.write_positioned(cred, buf, at).await
    }

    pub(crate) async fn write_positioned(
        &self,
        cred: &Cred,
        buf: &[u8],
        at: WriteAt,
    ) -> Result<usize> {
        match &self.payload {
            FilePayload::Pipe { .. }
            | FilePayload::Socket { .. }
            | FilePayload::MountNs { .. }
            | FilePayload::AnonInode { .. } => {
                return Err(if self.access().writes() {
                    Errno::ESPIPE
                } else {
                    Errno::EBADF
                });
            }
            FilePayload::VirtualBytes { .. } => return Err(Errno::EBADF),
            FilePayload::Driver => {}
        }
        if !self.access().writes() {
            return Err(Errno::EBADF);
        }
        let is_char_dev = self.file.file_type == Some(FileType::CharDevice);
        let _call = self.clone();
        let written = self
            .guard(
                cred,
                true,
                !is_char_dev,
                self.fs.write_at(&self.open, buf, at),
            )
            .await?;
        if written.len > 0
            && !is_char_dev
            && let Some(pin) = &self.mount
            && pin.effective_flags().synchronous
        {
            pin.guard_op(cred, true, false, self.fs.sync_all(&self.open))
                .await?;
            pin.backing().record_sync();
        }
        Ok(written.len)
    }

    /// ftruncate(2), as `File::set_len`.
    pub async fn set_len(&self, size: u64) -> Result<()> {
        self.set_len_as(&self.cred, size).await
    }

    pub async fn set_len_as(&self, cred: &Cred, size: u64) -> Result<()> {
        if !matches!(self.payload, FilePayload::Driver) {
            return Err(Errno::EINVAL);
        }
        let _call = self.clone();
        self.guard(cred, true, true, self.fs.set_len(&self.open, size))
            .await?;
        if let Some(pin) = &self.mount
            && pin.effective_flags().synchronous
        {
            pin.guard_op(cred, true, false, self.fs.sync_all(&self.open))
                .await?;
            pin.backing().record_sync();
        }
        Ok(())
    }

    /// fsync(2), as `File::sync_all`.
    pub async fn sync_all(&self) -> Result<()> {
        self.sync_all_as(&self.cred).await
    }

    pub async fn sync_all_as(&self, cred: &Cred) -> Result<()> {
        if self.access() == Access::Path {
            return Err(Errno::EBADF);
        }
        let _call = self.clone();
        match &self.payload {
            FilePayload::Driver => {
                self.guard(cred, false, false, self.fs.sync_all(&self.open))
                    .await
            }
            FilePayload::VirtualBytes { .. } => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                Ok(())
            }
            FilePayload::MountNs { .. }
            | FilePayload::Pipe { .. }
            | FilePayload::Socket { .. }
            | FilePayload::AnonInode { .. } => Err(Errno::EINVAL),
        }
    }

    /// fdatasync(2), as `File::sync_data`.
    pub async fn sync_data(&self) -> Result<()> {
        self.sync_data_as(&self.cred).await
    }

    pub async fn sync_data_as(&self, cred: &Cred) -> Result<()> {
        if self.access() == Access::Path {
            return Err(Errno::EBADF);
        }
        let _call = self.clone();
        match &self.payload {
            FilePayload::Driver => {
                self.guard(cred, false, false, self.fs.sync_data(&self.open))
                    .await
            }
            FilePayload::VirtualBytes { .. } => {
                if let Some(pin) = &self.mount {
                    pin.guard_enter(cred)?;
                }
                Ok(())
            }
            FilePayload::MountNs { .. }
            | FilePayload::Pipe { .. }
            | FilePayload::Socket { .. }
            | FilePayload::AnonInode { .. } => Err(Errno::EINVAL),
        }
    }

    /// flock(2) or F_SETLKW: wait until the lock is granted, as `File::lock`.
    pub async fn lock(&self, family: LockFamily, kind: LockKind, range: LockRange) -> Result<()> {
        self.lock_as(&self.cred, family, kind, range).await
    }

    pub async fn lock_as(
        &self,
        cred: &Cred,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> Result<()> {
        if !matches!(self.payload, FilePayload::Driver) {
            return Err(Errno::EINVAL);
        }
        let _call = self.clone();
        let owner = self.posix_owner;
        if family == LockFamily::Posix {
            self.has_posix_lock.set(true);
            if let Some(o) = owner {
                crate::locks::record_posix_lock(o, &self.open.fs);
            }
        }
        crate::locks::with_posix_lock_owner(owner, async move {
            self.guard(
                cred,
                false,
                false,
                self.fs.lock(&self.open, family, kind, range),
            )
            .await
        })
        .await
    }

    /// flock(2) with LOCK_NB, or F_SETLK: EAGAIN on a conflict, as `File::try_lock`.
    pub async fn try_lock(
        &self,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> Result<()> {
        self.try_lock_as(&self.cred, family, kind, range).await
    }

    pub async fn try_lock_as(
        &self,
        cred: &Cred,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> Result<()> {
        if !matches!(self.payload, FilePayload::Driver) {
            return Err(Errno::EINVAL);
        }
        let _call = self.clone();
        let owner = self.posix_owner;
        if family == LockFamily::Posix {
            self.has_posix_lock.set(true);
            if let Some(o) = owner {
                crate::locks::record_posix_lock(o, &self.open.fs);
            }
        }
        crate::locks::with_posix_lock_owner(owner, async move {
            self.guard(
                cred,
                false,
                false,
                self.fs.try_lock(&self.open, family, kind, range),
            )
            .await
        })
        .await
    }

    pub async fn unlock(&self, family: LockFamily, range: LockRange) -> Result<()> {
        self.unlock_as(&self.cred, family, range).await
    }

    pub async fn unlock_as(&self, cred: &Cred, family: LockFamily, range: LockRange) -> Result<()> {
        if !matches!(self.payload, FilePayload::Driver) {
            return Err(Errno::EINVAL);
        }
        let _call = self.clone();
        let owner = self.posix_owner;
        crate::locks::with_posix_lock_owner(owner, async move {
            self.guard(
                cred,
                false,
                false,
                self.fs.unlock(&self.open, family, range),
            )
            .await
        })
        .await
    }

    /// F_GETLK.
    pub async fn test_lock(&self, kind: LockKind, range: LockRange) -> Result<Option<Conflict>> {
        self.test_lock_as(&self.cred, kind, range).await
    }

    pub async fn test_lock_as(
        &self,
        cred: &Cred,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Option<Conflict>> {
        if !matches!(self.payload, FilePayload::Driver) {
            return Err(Errno::EINVAL);
        }
        let _call = self.clone();
        let owner = self.posix_owner;
        crate::locks::with_posix_lock_owner(owner, async move {
            self.guard(
                cred,
                false,
                false,
                self.fs.test_lock(&self.open, kind, range),
            )
            .await
        })
        .await
    }
}

fn read_slice(bytes: &[u8], offset: u64, buf: &mut [u8]) -> Result<usize> {
    if offset > crate::FILE_MAX {
        return Err(Errno::EINVAL);
    }
    if buf.len() as u64 > crate::FILE_MAX - offset {
        return Err(Errno::EINVAL);
    }
    if offset >= bytes.len() as u64 {
        return Ok(0);
    }
    let start = offset as usize;
    let len = (bytes.len() - start).min(buf.len());
    buf[..len].copy_from_slice(&bytes[start..start + len]);
    Ok(len)
}
