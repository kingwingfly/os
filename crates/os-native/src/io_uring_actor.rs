//! Nonblocking Kernel Actor concurrency runtime, poll-scoped caller context guards,
//! `/dev/io-uring` ioctl controller, and concurrent `LocalSet` `io_uring` execution engine
//! (Phase 2 Priority 3).

use crate::errno::abi_to_neg_wasi;
use crate::kernel_rpc::{
    NativeUringEnterReply, NativeUringMeta, NativeUringOp, NativeUringTarget, WakeBus,
};
use abi::Errno;
use abi::io_uring::{
    IO_URING_RDEV, IORING_ASYNC_CANCEL_ALL, IORING_ASYNC_CANCEL_ANY,
    IORING_ENTER_VALID_FLAGS, IoUringOpcode, MAX_IO_URING_IOCTL_BYTES, MAX_RING_RW_BYTES,
    URING_IOC_ENTER, URING_IOC_PARAMS, URING_IOC_REGISTER_EVENTFD, URING_IOC_REGISTER_FILES,
    URING_IOC_SETUP, URING_IOC_UNREGISTER_EVENTFD, URING_IOC_UNREGISTER_FILES, UringEnterRequest,
    UringEnterResponse, UringRegisterEventfdRequest, UringRegisterFilesRequest, UringSetupRequest,
    UringSetupResponse,
};
use abi::socket::PeerCred;
use os_kernel::futex::FutexTable;
use os_kernel::io_uring::{IoUringTable, StagedReadCopyout};
use os_kernel::proc_table::LocalProcessTable;
use os_kernel::reactor::{CancelToken, KernelReactor};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Notify;
use vfs::unix_sock::{SockId, UnixSocketTable};
use vfs::{IoUringFd, POLLERR, POLLHUP, POLLIN, POLLOUT, Vfs};

/// Bounded maximum number of concurrent background VFS / `io_uring` tasks spawned onto the
/// single-threaded `KernelActor` `LocalSet` (control commands bypass this limit so `Kill`,
/// `AckFreeze`, `ExitGroup`, `ThreadExited`, and `Shutdown` never starve).
pub const MAX_INFLIGHT_ACTOR_TASKS: usize = 256;

/// Poll-scoped `Rc<Cell<T>>` future guard (matching `vfs::WithCallerPid`) so interleaved
/// `LocalSet` futures NEVER leak per-request caller state (`gui_caller`, `skip_once_pid`) across
/// `.await` yield points, cancellation, or panic unwinding.
pub(crate) struct WithCellValue<T: Copy, F> {
    cell: Rc<Cell<T>>,
    value: T,
    fut: Pin<Box<F>>,
}

struct CellRestoreGuard<'a, T: Copy> {
    cell: &'a Cell<T>,
    prev: T,
}

impl<T: Copy> Drop for CellRestoreGuard<'_, T> {
    fn drop(&mut self) {
        self.cell.set(self.prev);
    }
}

impl<T: Copy, F> WithCellValue<T, F> {
    pub(crate) fn new(cell: Rc<Cell<T>>, value: T, fut: F) -> Self {
        Self {
            cell,
            value,
            fut: Box::pin(fut),
        }
    }
}

impl<T: Copy, F> Unpin for WithCellValue<T, F> {}

impl<T: Copy, F: Future> Future for WithCellValue<T, F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let prev = this.cell.replace(this.value);
        let _guard = CellRestoreGuard {
            cell: &this.cell,
            prev,
        };
        this.fut.as_mut().poll(cx)
    }
}

/// RAII guard decrementing `in_flight_io` when a spawned `LocalSet` task completes or is aborted.
pub(crate) struct InFlightIoGuard {
    counter: Rc<Cell<usize>>,
}

impl InFlightIoGuard {
    pub(crate) fn enter(counter: Rc<Cell<usize>>) -> Self {
        counter.set(counter.get().saturating_add(1));
        Self { counter }
    }
}

impl Drop for InFlightIoGuard {
    fn drop(&mut self) {
        self.counter.set(self.counter.get().saturating_sub(1));
    }
}

/// Pending `AF_UNIX` socket `io_uring` operation parked until socket state advances.
pub(crate) struct PendingSockUringOp {
    pub ring_id: u64,
    pub op_id: u64,
    pub tgid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub opcode: IoUringOpcode,
    pub sock_id: u64,
    pub write_data: Vec<u8>,
    pub read_segments: Vec<(u32, usize)>,
    pub op_flags: u32,
    pub cancel_token: CancelToken,
    pub cred: PeerCred,
}

/// Internal flag bit on `IoUringCqe.flags` marking an `IORING_OP_ACCEPT` completion awaiting
/// guest fd installation (stripped before writing CQE to guest memory).
const INTERNAL_CQE_ACCEPTED_FLAG: u32 = 1 << 31;

/// Shared `!Send` + `Send` concurrency runtime owned by [`crate::kernel_actor::KernelActor`].
pub struct NativeConcurrencyRuntime {
    pub reactor: Rc<RefCell<KernelReactor>>,
    pub io_urings: Rc<RefCell<IoUringTable>>,
    pub io_uring_fds: Rc<RefCell<HashMap<u64, Rc<IoUringFd>>>>,
    pub ring_notifies: Rc<RefCell<HashMap<u64, Rc<Notify>>>>,
    /// Per-op cancellation notifiers keyed by `(ring_id, op_id)` so `ASYNC_CANCEL` / ring close
    /// immediately aborts pending async VFS/pipe/timeout futures via `tokio::select!`.
    pub op_cancels: Rc<RefCell<HashMap<(u64, u64), Rc<Notify>>>>,
    /// Maps `(ring_id, accept_token) -> (accepted_sock_id, sock_type, nonblock)` for `IORING_OP_ACCEPT`.
    pub accepted_socks: Rc<RefCell<HashMap<(u64, u32), (u64, u32, bool)>>>,
    pub next_accept_token: Rc<Cell<u32>>,
    pub(crate) pending_sock_uring: Rc<RefCell<Vec<PendingSockUringOp>>>,
    pub futexes: Arc<FutexTable>,
    pub bg_tasks: Rc<RefCell<Vec<tokio::task::JoinHandle<()>>>>,
    pub in_flight_io: Rc<Cell<usize>>,
}

impl Default for NativeConcurrencyRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeConcurrencyRuntime {
    pub fn new() -> Self {
        Self {
            reactor: Rc::new(RefCell::new(KernelReactor::new())),
            io_urings: Rc::new(RefCell::new(IoUringTable::new())),
            io_uring_fds: Rc::new(RefCell::new(HashMap::new())),
            ring_notifies: Rc::new(RefCell::new(HashMap::new())),
            op_cancels: Rc::new(RefCell::new(HashMap::new())),
            accepted_socks: Rc::new(RefCell::new(HashMap::new())),
            next_accept_token: Rc::new(Cell::new(1)),
            pending_sock_uring: Rc::new(RefCell::new(Vec::new())),
            futexes: FutexTable::new(),
            bg_tasks: Rc::new(RefCell::new(Vec::new())),
            in_flight_io: Rc::new(Cell::new(0)),
        }
    }

    pub fn clone_handle(&self) -> Self {
        Self {
            reactor: Rc::clone(&self.reactor),
            io_urings: Rc::clone(&self.io_urings),
            io_uring_fds: Rc::clone(&self.io_uring_fds),
            ring_notifies: Rc::clone(&self.ring_notifies),
            op_cancels: Rc::clone(&self.op_cancels),
            accepted_socks: Rc::clone(&self.accepted_socks),
            next_accept_token: Rc::clone(&self.next_accept_token),
            pending_sock_uring: Rc::clone(&self.pending_sock_uring),
            futexes: Arc::clone(&self.futexes),
            bg_tasks: Rc::clone(&self.bg_tasks),
            in_flight_io: Rc::clone(&self.in_flight_io),
        }
    }

    pub fn notify_cancel_ring(&self, ring_id: u64) {
        let mut cancels = self.op_cancels.borrow_mut();
        let keys: Vec<(u64, u64)> = cancels
            .keys()
            .copied()
            .filter(|&(rid, _)| rid == ring_id)
            .collect();
        for k in keys {
            if let Some(n) = cancels.remove(&k) {
                n.notify_waiters();
            }
        }
    }

    pub fn can_spawn_bg(&self) -> bool {
        self.in_flight_io.get() < MAX_INFLIGHT_ACTOR_TASKS
    }

    pub fn track_bg_task(&self, handle: tokio::task::JoinHandle<()>) {
        let mut tasks = self.bg_tasks.borrow_mut();
        if tasks.len() >= 64 {
            tasks.retain(|h| !h.is_finished());
        }
        tasks.push(handle);
    }

    pub fn abort_all_bg_tasks(&self) {
        let mut tasks = self.bg_tasks.borrow_mut();
        for h in tasks.drain(..) {
            h.abort();
        }
        self.pending_sock_uring.borrow_mut().clear();
    }

    pub fn ring_notify(&self, ring_id: u64) -> Rc<Notify> {
        let mut map = self.ring_notifies.borrow_mut();
        Rc::clone(map.entry(ring_id).or_insert_with(|| Rc::new(Notify::new())))
    }

    pub fn notify_ring(&self, ring_id: u64, wake: &Arc<WakeBus>) {
        let ready = self
            .io_urings
            .borrow()
            .get(ring_id)
            .map_or(0, |r| r.ready_cqe_count() as u32);
        if let Some(ufd) = self.io_uring_fds.borrow().get(&ring_id) {
            ufd.set_ready_cqes(ready);
        }
        if let Some(n) = self.ring_notifies.borrow().get(&ring_id) {
            n.notify_waiters();
        }
        wake.notify();
    }

    pub fn on_ring_closed(&self, ring_id: u64, wake: &Arc<WakeBus>) {
        let _ = self.io_urings.borrow_mut().close_ring(ring_id);
        let _ = self.reactor.borrow_mut().cancel_for_ring(ring_id);
        self.notify_cancel_ring(ring_id);
        self.io_uring_fds.borrow_mut().remove(&ring_id);
        self.pending_sock_uring
            .borrow_mut()
            .retain(|p| p.ring_id != ring_id);
        self.accepted_socks
            .borrow_mut()
            .retain(|&(rid, _), _| rid != ring_id);
        if let Some(n) = self.ring_notifies.borrow_mut().remove(&ring_id) {
            n.notify_waiters();
        }
        wake.notify();
    }

    pub fn on_process_exit(&self, tgid: u32, addr_space: Option<(u64, u64)>, wake: &Arc<WakeBus>) {
        if let Some((as_id, as_gen)) = addr_space {
            self.futexes.interrupt_addr_space(as_id, as_gen);
        }
        let _ = self.reactor.borrow_mut().cancel_for_tgid(tgid);
        let closed_ops = self.io_urings.borrow_mut().close_for_tgid(tgid);
        let _ = closed_ops;
        {
            let urings = self.io_urings.borrow();
            let mut cancels = self.op_cancels.borrow_mut();
            let stale: Vec<(u64, u64)> = cancels
                .keys()
                .copied()
                .filter(|&(rid, _)| urings.get(rid).is_none())
                .collect();
            for k in stale {
                if let Some(n) = cancels.remove(&k) {
                    n.notify_waiters();
                }
            }
        }
        self.pending_sock_uring
            .borrow_mut()
            .retain(|p| p.tgid != tgid);
        // Clean up orphan fds/notifies whose rings were removed.
        let live_rings: std::collections::HashSet<u64> = {
            let urings = self.io_urings.borrow();
            self.io_uring_fds
                .borrow()
                .keys()
                .copied()
                .filter(|id| urings.get(*id).is_some())
                .collect()
        };
        self.io_uring_fds
            .borrow_mut()
            .retain(|id, _| live_rings.contains(id));
        let mut notifies = self.ring_notifies.borrow_mut();
        for (&id, n) in notifies.iter() {
            if !live_rings.contains(&id) {
                n.notify_waiters();
            }
        }
        notifies.retain(|id, _| live_rings.contains(id));
        self.accepted_socks
            .borrow_mut()
            .retain(|&(rid, _), _| live_rings.contains(&rid));
        wake.notify();
    }
}

/// Extract the `ring_id` owned by `anon_inode:[io_uring]` kernel fd `kfd` of process `tgid`.
pub(crate) fn ring_id_for_kfd(vfs: &Vfs, tgid: u32, kfd: u32) -> Result<u64, Errno> {
    let file = vfs.get_file(tgid, kfd)?;
    if file.access() == vfs::Access::Path {
        return Err(Errno::EBADF);
    }
    let anon = file.anon_inode_file().ok_or(Errno::ENOTTY)?;
    if anon.label != "[io_uring]" {
        return Err(Errno::ENOTTY);
    }
    let info = anon
        .ops
        .as_ref()
        .and_then(|ops| ops.fdinfo())
        .ok_or(Errno::EBADF)?;
    for line in info.lines() {
        if let Some(rest) = line.strip_prefix("ring_id:\t")
            && let Ok(id) = rest.trim().parse::<u64>()
        {
            return Ok(id);
        }
    }
    Err(Errno::EBADF)
}

/// Query live ring layout metadata for `KernelCmd::UringGetRingMeta`.
pub(crate) fn query_ring_meta(
    vfs: &Vfs,
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    tgid: u32,
    ring_kfd: u32,
) -> Result<NativeUringMeta, Errno> {
    let ring_id = ring_id_for_kfd(vfs, tgid, ring_kfd)?;
    let (_, as_gen) = proc_table.borrow().addr_space(tgid).ok_or(Errno::ESRCH)?;
    let mut urings = concurrency.io_urings.borrow_mut();
    let ring = urings.get_owned_mut(ring_id, tgid, as_gen)?;
    let p = ring.params();
    let mut fixed = Vec::with_capacity(p.fixed_files as usize);
    for idx in 0..p.fixed_files {
        fixed.push(ring.resolve_fixed_file(idx as i32).ok());
    }
    Ok(NativeUringMeta {
        ring_id: p.ring_id,
        addr_space_id: ring.addr_space_id,
        addr_space_gen: ring.addr_space_gen,
        ring_addr: p.ring_addr,
        ring_bytes: p.ring_bytes,
        sq_entries: p.sq_entries,
        cq_entries: p.cq_entries,
        sq_ring_off: p.sq_ring_off,
        cq_ring_off: p.cq_ring_off,
        sq_head: p.sq_head,
        cq_tail: p.cq_tail,
        fixed_files: fixed,
    })
}

/// Dispatch `/dev/io-uring` and `anon_inode:[io_uring]` ioctls (`0x5457_0901..=0x5457_0907`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_io_uring_ioctl(
    vfs: &Vfs,
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    wake: &Arc<WakeBus>,
    tgid: u32,
    kfd: u32,
    request: u32,
    arg: Value,
    guest_fds: &std::collections::BTreeMap<u32, crate::kernel_rpc::GuestFdKind>,
) -> Result<Value, Errno> {
    let encoded_len = serde_json::to_vec(&arg)
        .map_err(|_| Errno::EINVAL)?
        .len();
    if encoded_len > MAX_IO_URING_IOCTL_BYTES {
        return Err(Errno::E2BIG);
    }
    let file = vfs.get_file(tgid, kfd)?;
    if file.access() == vfs::Access::Path {
        return Err(Errno::EBADF);
    }

    if request == URING_IOC_SETUP {
        let stat = vfs.fstat(tgid, kfd).await?;
        if (stat.mode & abi::S_IFMT) != abi::S_IFCHR || stat.rdev.as_deref() != Some(IO_URING_RDEV)
        {
            return Err(Errno::ENOTTY);
        }
        let req: UringSetupRequest = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
        let (as_id, as_gen) = proc_table.borrow().addr_space(tgid).ok_or(Errno::ESRCH)?;
        let (ring_id, sq_entries, cq_entries, sq_ring_off, cq_ring_off, ring_bytes) = {
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.create_ring(
                tgid,
                as_id,
                as_gen,
                req.sq_entries,
                req.cq_entries,
                req.ring_addr,
                req.ring_bytes,
                req.flags,
            )?;
            (
                ring.ring_id,
                ring.sq_entries,
                ring.cq_entries,
                ring.sq_ring_off,
                ring.cq_ring_off,
                ring.ring_bytes,
            )
        };
        let urings_c = Rc::clone(&concurrency.io_urings);
        let reactor_c = Rc::clone(&concurrency.reactor);
        let fds_c = Rc::clone(&concurrency.io_uring_fds);
        let notifies_c = Rc::clone(&concurrency.ring_notifies);
        let op_cancels_c = Rc::clone(&concurrency.op_cancels);
        let pending_sock_c = Rc::clone(&concurrency.pending_sock_uring);
        let accepted_c = Rc::clone(&concurrency.accepted_socks);
        let wake_c = Arc::clone(wake);
        let on_close: Rc<dyn Fn(u64)> = Rc::new(move |rid| {
            let _ = urings_c.borrow_mut().close_ring(rid);
            let _ = reactor_c.borrow_mut().cancel_for_ring(rid);
            {
                let mut cancels = op_cancels_c.borrow_mut();
                let keys: Vec<(u64, u64)> = cancels
                    .keys()
                    .copied()
                    .filter(|&(r, _)| r == rid)
                    .collect();
                for k in keys {
                    if let Some(n) = cancels.remove(&k) {
                        n.notify_waiters();
                    }
                }
            }
            fds_c.borrow_mut().remove(&rid);
            pending_sock_c.borrow_mut().retain(|p| p.ring_id != rid);
            accepted_c.borrow_mut().retain(|&(r, _), _| r != rid);
            if let Some(n) = notifies_c.borrow_mut().remove(&rid) {
                n.notify_waiters();
            }
            wake_c.notify();
        });
        let (ring_kfd, ufd) = match vfs.io_uring_fd(tgid, ring_id, Some(on_close)) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = concurrency.io_urings.borrow_mut().close_ring(ring_id);
                return Err(e);
            }
        };
        concurrency.io_uring_fds.borrow_mut().insert(ring_id, ufd);
        let _ = concurrency.ring_notify(ring_id);
        let resp = UringSetupResponse {
            ring_fd: ring_kfd,
            ring_id,
            sq_entries,
            cq_entries,
            sq_ring_off,
            cq_ring_off,
            ring_bytes,
        };
        return serde_json::to_value(resp).map_err(|_| Errno::EIO);
    }

    // All remaining ioctls operate strictly on an `anon_inode:[io_uring]` descriptor.
    let ring_id = ring_id_for_kfd(vfs, tgid, kfd)?;
    let (_, as_gen) = proc_table.borrow().addr_space(tgid).ok_or(Errno::ESRCH)?;

    match request {
        URING_IOC_PARAMS => {
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.get_owned_mut(ring_id, tgid, as_gen)?;
            serde_json::to_value(ring.params()).map_err(|_| Errno::EIO)
        }
        URING_IOC_REGISTER_FILES => {
            let req: UringRegisterFilesRequest =
                serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.get_owned_mut(ring_id, tgid, as_gen)?;
            ring.register_files(req.fds)?;
            Ok(Value::Null)
        }
        URING_IOC_UNREGISTER_FILES => {
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.get_owned_mut(ring_id, tgid, as_gen)?;
            let _ = ring.unregister_files()?;
            Ok(Value::Null)
        }
        URING_IOC_REGISTER_EVENTFD => {
            let req: UringRegisterEventfdRequest =
                serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
            let ev_kfd = if !guest_fds.is_empty() {
                match guest_fds.get(&req.eventfd) {
                    Some(crate::kernel_rpc::GuestFdKind::Kfd { kfd, .. }) => *kfd,
                    Some(_) => return Err(Errno::EINVAL),
                    None => return Err(Errno::EBADF),
                }
            } else {
                req.eventfd
            };
            let ev_file = vfs.get_file(tgid, ev_kfd)?;
            let is_eventfd = ev_file
                .anon_inode_file()
                .is_some_and(|a| a.label == "[eventfd]");
            if !is_eventfd {
                return Err(Errno::EINVAL);
            }
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.get_owned_mut(ring_id, tgid, as_gen)?;
            ring.register_eventfd(ev_kfd)?;
            Ok(Value::Null)
        }
        URING_IOC_UNREGISTER_EVENTFD => {
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.get_owned_mut(ring_id, tgid, as_gen)?;
            let _ = ring.unregister_eventfd()?;
            Ok(Value::Null)
        }
        URING_IOC_ENTER => {
            let req: UringEnterRequest = serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
            if (req.flags & !IORING_ENTER_VALID_FLAGS) != 0 {
                return Err(Errno::EINVAL);
            }
            let mut ops = Vec::with_capacity(req.sqes.len());
            for sqe in req.sqes {
                let resolved_fd = if (sqe.flags & abi::io_uring::IOSQE_FIXED_FILE) != 0 {
                    let urings = concurrency.io_urings.borrow();
                    urings
                        .get(ring_id)
                        .and_then(|r| r.resolve_fixed_file(sqe.fd).ok())
                } else if sqe.fd >= 0 {
                    Some(sqe.fd as u32)
                } else {
                    None
                };
                let target = match resolved_fd {
                    Some(fd_num) if !guest_fds.is_empty() => match guest_fds.get(&fd_num) {
                        Some(crate::kernel_rpc::GuestFdKind::Kfd { kfd, .. }) => {
                            NativeUringTarget::Kfd(*kfd)
                        }
                        Some(crate::kernel_rpc::GuestFdKind::Pipe { handle, .. }) => {
                            NativeUringTarget::Pipe(handle.clone())
                        }
                        Some(crate::kernel_rpc::GuestFdKind::UnixSock { sock_id, .. }) => {
                            NativeUringTarget::UnixSock(*sock_id)
                        }
                        _ => NativeUringTarget::None,
                    },
                    Some(kfd_num) => NativeUringTarget::Kfd(kfd_num),
                    None => NativeUringTarget::None,
                };
                let timeout = if sqe.opcode == IoUringOpcode::Timeout.as_u8() {
                    Some(Duration::from_nanos(sqe.offset))
                } else {
                    None
                };
                ops.push(NativeUringOp {
                    sqe,
                    target,
                    write_data: Vec::new(),
                    read_segments: Vec::new(),
                    timeout,
                });
            }
            let submitted = admit_and_spawn_non_sock_ops(
                vfs,
                proc_table,
                concurrency,
                wake,
                tgid,
                as_gen,
                ring_id,
                ops,
            )?;
            // Never block the single-threaded KernelActor inside `eval_ioctl`: yield once so
            // immediately-ready local ops run, then return drained CQEs without stalling actor cmds.
            tokio::task::yield_now().await;
            let cur_gen = proc_table.borrow().addr_space(tgid).map(|(_, g)| g);
            let (cqes, cq_overflow, dropped) = {
                let mut urings = concurrency.io_urings.borrow_mut();
                let ring = urings.get_owned_mut(ring_id, tgid, as_gen)?;
                let drained = ring.drain_ready_cqes(ring.cq_entries as usize, cur_gen);
                let cqes = drained.into_iter().map(|e| e.cqe).collect();
                (cqes, ring.cq_overflow, ring.dropped)
            };
            concurrency.notify_ring(ring_id, wake);
            let resp = UringEnterResponse {
                submitted,
                cqes,
                cq_overflow,
                dropped,
            };
            serde_json::to_value(resp).map_err(|_| Errno::EIO)
        }
        _ => Err(Errno::ENOTTY),
    }
}

/// Signal a ring's optional registered `eventfd` (`write(8B 1u64)`), if present.
fn signal_ring_eventfd(vfs: &Vfs, tgid: u32, eventfd: Option<u32>) {
    let Some(ev_kfd) = eventfd else {
        return;
    };
    if let Ok(file) = vfs.get_file(tgid, ev_kfd)
        && let Some(anon) = file.anon_inode_file()
        && let Some(ops) = &anon.ops
    {
        let _ = ops.write(&1u64.to_le_bytes(), true);
    }
}

/// Complete an admitted op inside `io_urings`, signal `IoUringFd` / `eventfd` / `Notify` / `WakeBus`.
#[allow(clippy::too_many_arguments)]
fn finish_ring_op(
    vfs: &Vfs,
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    io_urings: &Rc<RefCell<IoUringTable>>,
    io_uring_fds: &Rc<RefCell<HashMap<u64, Rc<IoUringFd>>>>,
    ring_notifies: &Rc<RefCell<HashMap<u64, Rc<Notify>>>>,
    wake: &Arc<WakeBus>,
    tgid: u32,
    ring_id: u64,
    op_id: u64,
    result: i32,
    cqe_flags: u32,
    copyout: Option<StagedReadCopyout>,
) {
    let cur_gen = proc_table.borrow().addr_space(tgid).map(|(_, g)| g);
    let (completed, eventfd, ready_count) = {
        let mut urings = io_urings.borrow_mut();
        let Some(ring) = urings.get_mut(ring_id) else {
            return;
        };
        let cqe = ring.complete_op(op_id, result, cqe_flags, copyout, cur_gen);
        (cqe.is_some(), ring.eventfd(), ring.ready_cqe_count() as u32)
    };
    if completed {
        signal_ring_eventfd(vfs, tgid, eventfd);
        if let Some(ufd) = io_uring_fds.borrow().get(&ring_id) {
            ufd.set_ready_cqes(ready_count);
        }
        if let Some(n) = ring_notifies.borrow().get(&ring_id) {
            n.notify_waiters();
        }
        wake.notify();
    }
}

/// Try executing one socket-backed `io_uring` op synchronously against `socks`.
/// Returns `Some((result, cqe_flags, copyout))` if complete, or `None` if `EAGAIN` (still pending).
fn try_sock_uring_op(
    socks: &mut UnixSocketTable,
    accepted_socks: &Rc<RefCell<HashMap<(u64, u32), (u64, u32, bool)>>>,
    next_accept_token: &Rc<Cell<u32>>,
    op: &PendingSockUringOp,
) -> Option<(i32, u32, Option<StagedReadCopyout>)> {
    if op.cancel_token.is_cancelled() {
        return Some((abi_to_neg_wasi(Errno::ECANCELED), 0, None));
    }
    let sid = op.sock_id as SockId;
    match op.opcode {
        IoUringOpcode::Send | IoUringOpcode::Write | IoUringOpcode::Writev => {
            match socks.sendmsg(op.tgid, sid, &op.write_data, Vec::new(), None, op.cred, None) {
                Ok(out) => Some((out.sent as i32, 0, None)),
                Err(Errno::EAGAIN) => None,
                Err(e) => Some((abi_to_neg_wasi(e), 0, None)),
            }
        }
        IoUringOpcode::Recv | IoUringOpcode::Read | IoUringOpcode::Readv => {
            let max_bytes: usize = op
                .read_segments
                .iter()
                .map(|(_, l)| *l)
                .fold(0usize, |a, b| a.saturating_add(b))
                .min(MAX_RING_RW_BYTES as usize);
            match socks.recvmsg(op.tgid, sid, max_bytes, 0, op.op_flags, None) {
                Ok(out) => {
                    let n = out.data.len() as i32;
                    let copyout = if !out.data.is_empty() && !op.read_segments.is_empty() {
                        Some(StagedReadCopyout {
                            tgid: op.tgid,
                            addr_space_id: op.addr_space_id,
                            addr_space_gen: op.addr_space_gen,
                            segments: op.read_segments.clone(),
                            data: out.data,
                        })
                    } else {
                        None
                    };
                    Some((n, 0, copyout))
                }
                Err(Errno::EAGAIN) => None,
                Err(e) => Some((abi_to_neg_wasi(e), 0, None)),
            }
        }
        IoUringOpcode::Accept => match socks.accept(op.tgid, sid, op.cred) {
            Ok(acc) => {
                let nonblock_new = (op.op_flags & crate::errno::O_NONBLOCK) != 0;
                if nonblock_new {
                    let _ = socks.set_nonblock(op.tgid, acc.sock_id, true);
                }
                let sock_type = socks
                    .describe(op.tgid, acc.sock_id)
                    .map(|info| info.sock_type.to_raw())
                    .unwrap_or(abi::socket::SOCK_STREAM);
                let token = next_accept_token.get() & 0x7fff_ffff;
                next_accept_token.set(token.wrapping_add(1).max(1) & 0x7fff_ffff);
                accepted_socks.borrow_mut().insert(
                    (op.ring_id, token),
                    (u64::from(acc.sock_id), sock_type, nonblock_new),
                );
                Some((0, INTERNAL_CQE_ACCEPTED_FLAG | token, None))
            }
            Err(Errno::EAGAIN) => None,
            Err(e) => Some((abi_to_neg_wasi(e), 0, None)),
        },
        IoUringOpcode::PollAdd => {
            let interest = if op.op_flags == 0 {
                POLLIN
            } else {
                op.op_flags
            };
            let mut revents = 0u32;
            if (interest & POLLIN) != 0
                && let Ok(st) = socks.poll(op.tgid, sid, false)
            {
                if st.hangup {
                    revents |= POLLHUP;
                }
                if st.ready {
                    revents |= POLLIN;
                }
            }
            if (interest & POLLOUT) != 0
                && let Ok(st) = socks.poll(op.tgid, sid, true)
            {
                if st.hangup {
                    revents |= POLLHUP;
                }
                if st.ready {
                    revents |= POLLOUT;
                }
            }
            if revents != 0 {
                Some((revents as i32, 0, None))
            } else {
                None
            }
        }
        _ => Some((abi_to_neg_wasi(Errno::EOPNOTSUPP), 0, None)),
    }
}

/// Synchronously drive all queued socket `io_uring` ops after socket state transitions.
pub(crate) fn drive_pending_sock_uring(
    vfs: &Vfs,
    socks: &mut UnixSocketTable,
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    wake: &Arc<WakeBus>,
) {
    let mut pending = std::mem::take(&mut *concurrency.pending_sock_uring.borrow_mut());
    if pending.is_empty() {
        return;
    }
    let mut still_pending = Vec::new();
    for op in pending.drain(..) {
        let cur_gen = proc_table.borrow().addr_space(op.tgid).map(|(_, g)| g);
        if cur_gen != Some(op.addr_space_gen) {
            continue;
        }
        if let Some((result, cqe_flags, copyout)) = try_sock_uring_op(
            socks,
            &concurrency.accepted_socks,
            &concurrency.next_accept_token,
            &op,
        ) {
            finish_ring_op(
                vfs,
                proc_table,
                &concurrency.io_urings,
                &concurrency.io_uring_fds,
                &concurrency.ring_notifies,
                wake,
                op.tgid,
                op.ring_id,
                op.op_id,
                result,
                cqe_flags,
                copyout,
            );
        } else {
            still_pending.push(op);
        }
    }
    concurrency
        .pending_sock_uring
        .borrow_mut()
        .extend(still_pending);
}

/// Admit and launch all non-socket ops (and handle cancel/nop synchronously); socket ops are
/// handled in [`admit_uring_batch_with_socks`].
#[allow(clippy::too_many_arguments)]
fn admit_and_spawn_non_sock_ops(
    vfs: &Vfs,
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    wake: &Arc<WakeBus>,
    tgid: u32,
    addr_space_gen: u64,
    ring_id: u64,
    ops: Vec<NativeUringOp>,
) -> Result<u32, Errno> {
    let (as_id, cur_gen) = proc_table.borrow().addr_space(tgid).ok_or(Errno::ESRCH)?;
    if cur_gen != addr_space_gen {
        return Err(Errno::EPERM);
    }
    let mut submitted = 0u32;
    for op in ops {
        let admitted = {
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.get_owned_mut(ring_id, tgid, addr_space_gen)?;
            match ring.admit_sqe(&op.sqe) {
                Ok(inf) => inf,
                Err(Errno::EAGAIN) if submitted > 0 => break,
                Err(e) => return Err(e),
            }
        };
        submitted += 1;
        spawn_single_non_sock_op(
            vfs,
            proc_table,
            concurrency,
            wake,
            tgid,
            as_id,
            addr_space_gen,
            ring_id,
            admitted.op_id,
            admitted.opcode,
            admitted.cancel_token,
            op,
        );
    }
    Ok(submitted)
}

/// Admit a full batch from `KernelCmd::UringEnter` (supporting `Kfd`, `Pipe`, `UnixSock`,
/// `Timeout`, `Nop`, `AsyncCancel`, `PollRemove`, `TimeoutRemove`) without blocking the actor.
#[allow(clippy::too_many_arguments)]
pub(crate) fn admit_uring_batch_with_socks(
    vfs: &Vfs,
    socks: &mut UnixSocketTable,
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    wake: &Arc<WakeBus>,
    tgid: u32,
    addr_space_gen: u64,
    ring_kfd: u32,
    expected_ring_id: u64,
    expected_sq_head: Option<u32>,
    guest_cq_head: u32,
    ops: Vec<NativeUringOp>,
    cred: PeerCred,
) -> Result<(u64, u32), Errno> {
    let ring_id = ring_id_for_kfd(vfs, tgid, ring_kfd)?;
    if expected_ring_id != 0 && ring_id != expected_ring_id {
        return Err(Errno::EBADF);
    }
    let (as_id, cur_gen) = proc_table.borrow().addr_space(tgid).ok_or(Errno::ESRCH)?;
    if cur_gen != addr_space_gen {
        return Err(Errno::EPERM);
    }
    {
        let mut urings = concurrency.io_urings.borrow_mut();
        let ring = urings.get_owned_mut(ring_id, tgid, addr_space_gen)?;
        if let Some(exp_sq) = expected_sq_head
            && ring.sq_head != exp_sq
        {
            return Err(Errno::EAGAIN);
        }
        ring.observe_cq_head(guest_cq_head)?;
    }
    let mut submitted = 0u32;
    for op in ops {
        let admitted = {
            let mut urings = concurrency.io_urings.borrow_mut();
            let ring = urings.get_owned_mut(ring_id, tgid, addr_space_gen)?;
            match ring.admit_sqe(&op.sqe) {
                Ok(inf) => inf,
                Err(Errno::EAGAIN) if submitted > 0 => break,
                Err(e) => return Err(e),
            }
        };
        submitted += 1;

        if let NativeUringTarget::UnixSock(sock_id) = op.target {
            let sock_op = PendingSockUringOp {
                ring_id,
                op_id: admitted.op_id,
                tgid,
                addr_space_id: as_id,
                addr_space_gen,
                opcode: admitted.opcode,
                sock_id,
                write_data: op.write_data,
                read_segments: op.read_segments,
                op_flags: op.sqe.op_flags,
                cancel_token: admitted.cancel_token,
                cred,
            };
            if let Some((result, cqe_flags, copyout)) = try_sock_uring_op(
                socks,
                &concurrency.accepted_socks,
                &concurrency.next_accept_token,
                &sock_op,
            ) {
                finish_ring_op(
                    vfs,
                    proc_table,
                    &concurrency.io_urings,
                    &concurrency.io_uring_fds,
                    &concurrency.ring_notifies,
                    wake,
                    tgid,
                    ring_id,
                    sock_op.op_id,
                    result,
                    cqe_flags,
                    copyout,
                );
            } else {
                concurrency.pending_sock_uring.borrow_mut().push(sock_op);
            }
            continue;
        }

        spawn_single_non_sock_op(
            vfs,
            proc_table,
            concurrency,
            wake,
            tgid,
            as_id,
            addr_space_gen,
            ring_id,
            admitted.op_id,
            admitted.opcode,
            admitted.cancel_token,
            op,
        );
    }
    Ok((ring_id, submitted))
}

#[allow(clippy::too_many_arguments)]
fn spawn_single_non_sock_op(
    vfs: &Vfs,
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    wake: &Arc<WakeBus>,
    tgid: u32,
    as_id: u64,
    as_gen: u64,
    ring_id: u64,
    op_id: u64,
    opcode: IoUringOpcode,
    cancel_token: CancelToken,
    op: NativeUringOp,
) {
    match opcode {
        IoUringOpcode::Nop => {
            finish_ring_op(
                vfs,
                proc_table,
                &concurrency.io_urings,
                &concurrency.io_uring_fds,
                &concurrency.ring_notifies,
                wake,
                tgid,
                ring_id,
                op_id,
                0,
                0,
                None,
            );
            return;
        }
        IoUringOpcode::AsyncCancel | IoUringOpcode::PollRemove | IoUringOpcode::TimeoutRemove => {
            let target_ud = op.sqe.addr;
            let cancel_all = (op.sqe.op_flags & IORING_ASYNC_CANCEL_ALL) != 0;
            let cancel_any = (op.sqe.op_flags & IORING_ASYNC_CANCEL_ANY) != 0;
            let cur_gen = proc_table.borrow().addr_space(tgid).map(|(_, g)| g);
            let cancelled = {
                let mut urings = concurrency.io_urings.borrow_mut();
                urings.get_mut(ring_id).map_or(0, |ring| {
                    ring.cancel_matching(
                        target_ud,
                        cancel_all,
                        cancel_any,
                        abi_to_neg_wasi(Errno::ECANCELED),
                        cur_gen,
                    )
                })
            };
            // Abort any matching pending async LocalSet futures immediately so cancelled VFS reads
            // cannot consume data after returning `ECANCELED`.
            {
                let mut cancels = concurrency.op_cancels.borrow_mut();
                let urings = concurrency.io_urings.borrow();
                let to_notify: Vec<(u64, u64)> = cancels
                    .keys()
                    .copied()
                    .filter(|&(rid, oid)| {
                        rid == ring_id
                            && urings
                                .get(ring_id)
                                .is_none_or(|r| !r.is_op_in_flight(oid))
                    })
                    .collect();
                for k in to_notify {
                    if let Some(n) = cancels.remove(&k) {
                        n.notify_waiters();
                    }
                }
            }
            // Remove cancelled ops from pending socket queue too.
            concurrency
                .pending_sock_uring
                .borrow_mut()
                .retain(|p| !p.cancel_token.is_cancelled());
            let res = if cancelled > 0 {
                0
            } else {
                abi_to_neg_wasi(Errno::ENOENT)
            };
            finish_ring_op(
                vfs,
                proc_table,
                &concurrency.io_urings,
                &concurrency.io_uring_fds,
                &concurrency.ring_notifies,
                wake,
                tgid,
                ring_id,
                op_id,
                res,
                0,
                None,
            );
            return;
        }
        _ => {}
    }

    let vfs_c = vfs.clone();
    let pt_c = Rc::clone(proc_table);
    let urings_c = Rc::clone(&concurrency.io_urings);
    let fds_c = Rc::clone(&concurrency.io_uring_fds);
    let notifies_c = Rc::clone(&concurrency.ring_notifies);
    let op_cancels_c = Rc::clone(&concurrency.op_cancels);
    let cancel_notify = Rc::new(Notify::new());
    concurrency
        .op_cancels
        .borrow_mut()
        .insert((ring_id, op_id), Rc::clone(&cancel_notify));
    let wake_c = Arc::clone(wake);
    let in_flight_c = Rc::clone(&concurrency.in_flight_io);

    let handle = tokio::task::spawn_local(async move {
        let _guard = InFlightIoGuard::enter(in_flight_c);
        if cancel_token.is_cancelled() {
            op_cancels_c.borrow_mut().remove(&(ring_id, op_id));
            finish_ring_op(
                &vfs_c,
                &pt_c,
                &urings_c,
                &fds_c,
                &notifies_c,
                &wake_c,
                tgid,
                ring_id,
                op_id,
                abi_to_neg_wasi(Errno::ECANCELED),
                0,
                None,
            );
            return;
        }

        let (result, copyout) = tokio::select! {
            biased;
            _ = cancel_notify.notified() => (abi_to_neg_wasi(Errno::ECANCELED), None),
            res = async {
                match opcode {
            IoUringOpcode::Timeout => {
                let dur = op.timeout.unwrap_or_else(|| Duration::from_nanos(op.sqe.offset));
                let step = Duration::from_millis(5);
                let deadline = tokio::time::Instant::now() + dur;
                loop {
                    if cancel_token.is_cancelled() {
                        break (abi_to_neg_wasi(Errno::ECANCELED), None);
                    }
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        break (abi_to_neg_wasi(Errno::ETIMEDOUT), None);
                    }
                    let rem = deadline.saturating_duration_since(now).min(step);
                    tokio::time::sleep(rem).await;
                }
            }
            IoUringOpcode::Read | IoUringOpcode::Readv => {
                let want: usize = op
                    .read_segments
                    .iter()
                    .map(|(_, l)| *l)
                    .fold(0usize, |a, b| a.saturating_add(b))
                    .min(MAX_RING_RW_BYTES as usize);
                match op.target {
                    NativeUringTarget::Kfd(kfd) => {
                        let mut buf = vec![0u8; want];
                        let io_res = if op.sqe.offset == u64::MAX {
                            vfs_c.read(tgid, kfd, &mut buf).await
                        } else {
                            vfs_c.pread(tgid, kfd, &mut buf, op.sqe.offset).await
                        };
                        match io_res {
                            Ok(n) => {
                                buf.truncate(n);
                                let co = if n > 0 && !op.read_segments.is_empty() {
                                    Some(StagedReadCopyout {
                                        tgid,
                                        addr_space_id: as_id,
                                        addr_space_gen: as_gen,
                                        segments: op.read_segments,
                                        data: buf,
                                    })
                                } else {
                                    None
                                };
                                (n as i32, co)
                            }
                            Err(e) => (abi_to_neg_wasi(e), None),
                        }
                    }
                    NativeUringTarget::Pipe(pipe) => {
                        if pipe.is_writer {
                            (abi_to_neg_wasi(Errno::EBADF), None)
                        } else {
                            let mut buf = vec![0u8; want];
                            loop {
                                if cancel_token.is_cancelled() {
                                    break (abi_to_neg_wasi(Errno::ECANCELED), None);
                                }
                                match pipe.buf.read(&mut buf, true, || Ok(())) {
                                    Ok(n) => {
                                        buf.truncate(n);
                                        let co = if n > 0 && !op.read_segments.is_empty() {
                                            Some(StagedReadCopyout {
                                                tgid,
                                                addr_space_id: as_id,
                                                addr_space_gen: as_gen,
                                                segments: op.read_segments,
                                                data: buf,
                                            })
                                        } else {
                                            None
                                        };
                                        break (n as i32, co);
                                    }
                                    Err(Errno::EAGAIN) => {
                                        tokio::time::sleep(Duration::from_millis(2)).await;
                                    }
                                    Err(e) => break (abi_to_neg_wasi(e), None),
                                }
                            }
                        }
                    }
                    _ => (abi_to_neg_wasi(Errno::EBADF), None),
                }
            }
            IoUringOpcode::Write | IoUringOpcode::Writev => match op.target {
                NativeUringTarget::Kfd(kfd) => {
                    let io_res = if op.sqe.offset == u64::MAX {
                        vfs_c.write(tgid, kfd, &op.write_data).await
                    } else {
                        vfs_c.pwrite(tgid, kfd, &op.write_data, op.sqe.offset).await
                    };
                    match io_res {
                        Ok(n) => (n as i32, None),
                        Err(e) => (abi_to_neg_wasi(e), None),
                    }
                }
                NativeUringTarget::Pipe(pipe) => {
                    if !pipe.is_writer {
                        (abi_to_neg_wasi(Errno::EBADF), None)
                    } else {
                        loop {
                            if cancel_token.is_cancelled() {
                                break (abi_to_neg_wasi(Errno::ECANCELED), None);
                            }
                            match pipe.buf.write(&op.write_data, true, || Ok(())) {
                                Ok(n) => break (n as i32, None),
                                Err(Errno::EAGAIN) => {
                                    tokio::time::sleep(Duration::from_millis(2)).await;
                                }
                                Err(e) => break (abi_to_neg_wasi(e), None),
                            }
                        }
                    }
                }
                _ => (abi_to_neg_wasi(Errno::EBADF), None),
            },
            IoUringOpcode::Fsync => match op.target {
                NativeUringTarget::Kfd(kfd) => {
                    let data_only = (op.sqe.op_flags & 1) != 0;
                    let res = if data_only {
                        vfs_c.fdatasync(tgid, kfd).await
                    } else {
                        vfs_c.fsync(tgid, kfd).await
                    };
                    match res {
                        Ok(()) => (0, None),
                        Err(e) => (abi_to_neg_wasi(e), None),
                    }
                }
                _ => (abi_to_neg_wasi(Errno::EINVAL), None),
            },
            IoUringOpcode::PollAdd => {
                let interest = if op.sqe.op_flags == 0 {
                    POLLIN
                } else {
                    op.sqe.op_flags
                };
                match op.target {
                    NativeUringTarget::Kfd(kfd) => match vfs_c.get_file(tgid, kfd) {
                        Ok(file) => {
                            if let Some(anon) = file.anon_inode_file()
                                && let Some(ops) = anon.ops.clone()
                            {
                                loop {
                                    if cancel_token.is_cancelled() {
                                        break (abi_to_neg_wasi(Errno::ECANCELED), None);
                                    }
                                    let mask = interest | POLLERR | POLLHUP;
                                    let cur = ops.poll_events() & mask;
                                    if cur != 0 {
                                        break (cur as i32, None);
                                    }
                                    tokio::select! {
                                        r = ops.wait_ready(interest) => {
                                            match r {
                                                Ok(ev) => break (ev as i32, None),
                                                Err(e) => break (abi_to_neg_wasi(e), None),
                                            }
                                        }
                                        _ = tokio::time::sleep(Duration::from_millis(5)) => {}
                                    }
                                }
                            } else {
                                // Regular files are always ready for requested read/write bits.
                                let ready = interest & (POLLIN | POLLOUT);
                                (ready as i32, None)
                            }
                        }
                        Err(e) => (abi_to_neg_wasi(e), None),
                    },
                    NativeUringTarget::Pipe(pipe) => loop {
                        if cancel_token.is_cancelled() {
                            break (abi_to_neg_wasi(Errno::ECANCELED), None);
                        }
                        let mut revents = 0u32;
                        if (interest & POLLIN) != 0 && !pipe.is_writer {
                            let (ready, _, hup) = pipe.buf.poll(false);
                            if hup {
                                revents |= POLLHUP;
                            }
                            if ready {
                                revents |= POLLIN;
                            }
                        }
                        if (interest & POLLOUT) != 0 && pipe.is_writer {
                            let (ready, _, hup) = pipe.buf.poll(true);
                            if hup {
                                revents |= POLLHUP | POLLERR;
                            } else if ready {
                                revents |= POLLOUT;
                            }
                        }
                        if revents != 0 {
                            break (revents as i32, None);
                        }
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    },
                    _ => (abi_to_neg_wasi(Errno::EBADF), None),
                }
            }
            IoUringOpcode::Send | IoUringOpcode::Recv | IoUringOpcode::Accept => {
                (abi_to_neg_wasi(Errno::ENOTSOCK), None)
            }
            IoUringOpcode::Nop
            | IoUringOpcode::AsyncCancel
            | IoUringOpcode::PollRemove
            | IoUringOpcode::TimeoutRemove => (0, None),
                }
            } => res,
        };
        op_cancels_c.borrow_mut().remove(&(ring_id, op_id));

        finish_ring_op(
            &vfs_c,
            &pt_c,
            &urings_c,
            &fds_c,
            &notifies_c,
            &wake_c,
            tgid,
            ring_id,
            op_id,
            result,
            0,
            copyout,
        );
    });
    concurrency.track_bg_task(handle);
}

/// Nonblocking `LocalSet` wait until `ring_id` has at least `min_complete` ready CQEs (or closes
/// / process exits / no in-flight work remains).
pub(crate) async fn wait_for_ring_cqes(
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    tgid: u32,
    addr_space_gen: u64,
    ring_id: u64,
    min_complete: u32,
) {
    let notify = concurrency.ring_notify(ring_id);
    loop {
        let cur_gen = proc_table.borrow().addr_space(tgid).map(|(_, g)| g);
        if cur_gen != Some(addr_space_gen) {
            return;
        }
        let done = {
            let urings = concurrency.io_urings.borrow();
            match urings.get(ring_id) {
                None => true,
                Some(ring) => {
                    ring.is_closing()
                        || ring.ready_cqe_count() >= min_complete as usize
                        || ring.in_flight_count() == 0
                }
            }
        };
        if done {
            return;
        }
        tokio::select! {
            _ = notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
    }
}

/// Drain ready CQEs and any associated accepted socket handles for `KernelCmd::UringEnter`.
pub(crate) fn collect_uring_enter_reply(
    proc_table: &Rc<RefCell<LocalProcessTable>>,
    concurrency: &NativeConcurrencyRuntime,
    wake: &Arc<WakeBus>,
    tgid: u32,
    addr_space_gen: u64,
    ring_id: u64,
    submitted: u32,
) -> Result<NativeUringEnterReply, Errno> {
    let cur_gen = proc_table.borrow().addr_space(tgid).map(|(_, g)| g);
    let (mut completed, sq_head, cq_tail, cq_overflow, dropped, ready_after) = {
        let mut urings = concurrency.io_urings.borrow_mut();
        let ring = urings.get_owned_mut(ring_id, tgid, addr_space_gen)?;
        let drained = ring.drain_ready_cqes(ring.cq_entries as usize, cur_gen);
        (
            drained,
            ring.sq_head,
            ring.cq_tail,
            ring.cq_overflow,
            ring.dropped,
            ring.ready_cqe_count() as u32,
        )
    };
    if let Some(ufd) = concurrency.io_uring_fds.borrow().get(&ring_id) {
        ufd.set_ready_cqes(ready_after);
    }
    let mut accepted_out = Vec::new();
    {
        let mut acc_map = concurrency.accepted_socks.borrow_mut();
        for (idx, entry) in completed.iter_mut().enumerate() {
            if (entry.cqe.flags & INTERNAL_CQE_ACCEPTED_FLAG) != 0 {
                let token = entry.cqe.flags & !INTERNAL_CQE_ACCEPTED_FLAG;
                entry.cqe.flags = 0;
                if let Some((sock_id, sock_type, nonblock)) = acc_map.remove(&(ring_id, token)) {
                    accepted_out.push((idx, sock_id, sock_type, nonblock));
                }
            }
        }
    }
    if !completed.is_empty() {
        wake.notify();
    }
    Ok(NativeUringEnterReply {
        submitted,
        completed,
        accepted_socks: accepted_out,
        sq_head,
        cq_tail,
        cq_overflow,
        dropped,
    })
}
