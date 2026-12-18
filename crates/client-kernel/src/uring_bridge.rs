//! Browser `wasm-bindgen` bridge for multi-threading (`TaskTable` TGID/TID lifecycle) and
//! `/dev/io-uring` (`anon_inode:[io_uring]` + binary `uring_enter`, Phase 2 Priority 3).

use crate::Kernel;
use crate::vfs_engine::{json_to_js, map_errno};
use abi::io_uring::*;
use abi::{Errno, Error};
use kernel::io_uring::StagedReadCopyout;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::rc::Rc;
use vfs::Vfs;
use vfs::fs::anon_inodes::{POLLHUP, POLLIN, POLLOUT};
use wasm_bindgen::prelude::*;

/// Maximum payload per browser `io_uring` read/write SQE (256 KiB so base64 encoding stays
/// strictly below the 1 MiB host channel ceiling even with batch metadata).
const MAX_RING_RW_BYTES: u32 = 256 * 1024;
/// Maximum total raw copyout bytes drained per `uring_enter` reply (512 KiB -> <= 683 KiB b64).
const MAX_DRAIN_COPYOUT_BYTES: usize = 512 * 1024;
/// Maximum `URING_IOC_*` JSON payload bytes.
const MAX_IO_URING_IOCTL_BYTES: usize = 256 * 1024;

const B64_ENC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ENC[((n >> 18) & 63) as usize] as char);
        out.push(B64_ENC[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ENC[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ENC[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(input: &str) -> Result<Vec<u8>, Errno> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let last = idx + 1 == bytes.len() / 4;
        let v0 = b64_val(chunk[0]).ok_or(Errno::EINVAL)?;
        let v1 = b64_val(chunk[1]).ok_or(Errno::EINVAL)?;
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' {
                return Err(Errno::EINVAL);
            }
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
        } else if chunk[3] == b'=' {
            if !last {
                return Err(Errno::EINVAL);
            }
            let v2 = b64_val(chunk[2]).ok_or(Errno::EINVAL)?;
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
        } else {
            let v2 = b64_val(chunk[2]).ok_or(Errno::EINVAL)?;
            let v3 = b64_val(chunk[3]).ok_or(Errno::EINVAL)?;
            out.push(((v0 << 2) | (v1 >> 4)) as u8);
            out.push((((v1 & 0x0f) << 4) | (v2 >> 2)) as u8);
            out.push((((v2 & 0x03) << 6) | v3) as u8);
        }
    }
    Ok(out)
}

/// Map `abi::Errno` to negative WASI errno for `IoUringCqe.result`.
fn abi_to_neg_wasi(e: Errno) -> i32 {
    let code: u32 = match e {
        Errno::E2BIG => 1,
        Errno::EACCES => 2,
        Errno::EAGAIN => 6,
        Errno::EBADF => 8,
        Errno::EBUSY => 10,
        Errno::ECANCELED => 11,
        Errno::ECHILD => 12,
        Errno::ECONNREFUSED => 14,
        Errno::ECONNRESET => 15,
        Errno::EEXIST => 20,
        Errno::EFBIG => 22,
        Errno::EINTR => 27,
        Errno::EINVAL => 28,
        Errno::EIO => 29,
        Errno::EISCONN => 30,
        Errno::EISDIR => 31,
        Errno::ELOOP => 32,
        Errno::EMFILE => 33,
        Errno::EMLINK => 34,
        Errno::ENAMETOOLONG => 37,
        Errno::ENODEV => 43,
        Errno::ENOENT => 44,
        Errno::ENOEXEC => 45,
        Errno::ENOSPC => 51,
        Errno::ENOSYS => 52,
        Errno::ENOTCONN => 53,
        Errno::ENOTDIR => 54,
        Errno::ENOTEMPTY => 55,
        Errno::ENOTSOCK => 57,
        Errno::EOPNOTSUPP => 58,
        Errno::ENOTTY => 59,
        Errno::ENXIO => 60,
        Errno::EPERM => 63,
        Errno::EPIPE => 64,
        Errno::EPROTONOSUPPORT => 66,
        Errno::ERANGE => 68,
        Errno::EROFS => 69,
        Errno::ESPIPE => 70,
        Errno::ESRCH => 71,
        Errno::ETIMEDOUT => 73,
        Errno::EXDEV => 75,
        _ => 29,
    };
    -(code as i32)
}

fn ring_id_for_kfd(vfs: &Vfs, tgid: u32, kfd: u32) -> Result<u64, Errno> {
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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserUringOpReq {
    opcode: u8,
    #[serde(default)]
    flags: u8,
    #[serde(default)]
    ioprio: u16,
    #[serde(default)]
    fd: i32,
    #[serde(default)]
    offset_lo: u32,
    #[serde(default)]
    offset_hi: u32,
    #[serde(default)]
    addr_lo: u32,
    #[serde(default)]
    addr_hi: u32,
    #[serde(default)]
    len: u32,
    #[serde(default)]
    op_flags: u32,
    #[serde(default)]
    user_data_lo: u32,
    #[serde(default)]
    user_data_hi: u32,
    #[serde(default)]
    buf_index: u16,
    #[serde(default)]
    personality: u16,
    #[serde(default)]
    reserved: [u8; 20],
    /// Optional resolved target kernel fd (when non-negative and not a socket).
    #[serde(default)]
    kfd: Option<u32>,
    /// Optional resolved target AF_UNIX `sock_id`.
    #[serde(default)]
    sock_id: Option<u32>,
    /// Optional base64-encoded write/send payload (for `WRITE`/`WRITEV`/`SEND`).
    #[serde(default)]
    write_data_b64: Option<String>,
    /// Optional snapshotted read destination segments `[(ptr, len), ...]` for `READ`/`READV`/`RECV`.
    #[serde(default)]
    read_segments: Vec<[u32; 2]>,
    /// Optional total read/recv byte count (for `READ`/`READV`/`RECV`).
    #[serde(default)]
    read_len: u32,
}

impl BrowserUringOpReq {
    fn to_sqe(&self) -> IoUringSqe {
        IoUringSqe {
            opcode: self.opcode,
            flags: self.flags,
            ioprio: self.ioprio,
            fd: self.fd,
            offset: u64::from(self.offset_lo) | (u64::from(self.offset_hi) << 32),
            addr: u64::from(self.addr_lo) | (u64::from(self.addr_hi) << 32),
            len: self.len,
            op_flags: self.op_flags,
            user_data: u64::from(self.user_data_lo) | (u64::from(self.user_data_hi) << 32),
            buf_index: self.buf_index,
            personality: self.personality,
            reserved: self.reserved,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserUringEnterReq {
    addr_space_gen: u64,
    #[serde(default)]
    expected_ring_id: Option<u64>,
    #[serde(default)]
    expected_sq_head: Option<u32>,
    #[serde(default)]
    guest_cq_head: u32,
    #[serde(default)]
    flags: u32,
    #[serde(default)]
    ops: Vec<BrowserUringOpReq>,
}

#[derive(Debug, Serialize)]
struct BrowserUringCompletedCqe {
    user_data_lo: u32,
    user_data_hi: u32,
    result: i32,
    flags: u32,
    addr_space_gen: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    segments: Option<Vec<[u32; 2]>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted_sock: Option<Value>,
}

impl Kernel {
    /// Dispatch `/dev/io-uring` and `anon_inode:[io_uring]` ioctls (`0x5457_0901..=0x5457_0907`).
    pub(crate) async fn io_uring_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        raw_fd: u32,
        request: u32,
        arg: Value,
    ) -> std::result::Result<Value, Error> {
        let encoded_len = serde_json::to_vec(&arg)
            .map_err(|_| Errno::EINVAL)?
            .len();
        if encoded_len > MAX_IO_URING_IOCTL_BYTES {
            return Err(Errno::E2BIG.into());
        }
        let file = vfs.get_file(pid, raw_fd)?;
        if file.access() == vfs::Access::Path {
            return Err(Errno::EBADF.into());
        }

        let (io_urings, io_uring_fds, io_uring_accepted) = {
            let rt = self.vfs_rt.borrow();
            (
                Rc::clone(&rt.io_urings),
                Rc::clone(&rt.io_uring_fds),
                Rc::clone(&rt.io_uring_accepted),
            )
        };

        if request == URING_IOC_SETUP {
            let st = vfs.fstat(pid, raw_fd).await?;
            if (st.mode & abi::S_IFMT) != abi::S_IFCHR
                || st.rdev.as_deref() != Some(IO_URING_RDEV)
            {
                return Err(Errno::ENOTTY.into());
            }
            let req: UringSetupRequest =
                serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
            let (as_id, as_gen) = self
                .state
                .borrow()
                .table
                .addr_space(pid)
                .ok_or(Errno::ESRCH)?;
            let (ring_id, sq_entries, cq_entries, sq_ring_off, cq_ring_off, ring_bytes) = {
                let mut urings = io_urings.borrow_mut();
                let ring = urings.create_ring(
                    pid,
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
            let urings_c = Rc::clone(&io_urings);
            let fds_c = Rc::clone(&io_uring_fds);
            let acc_c = Rc::clone(&io_uring_accepted);
            let on_close: Rc<dyn Fn(u64)> = Rc::new(move |rid| {
                let _ = urings_c.borrow_mut().close_ring(rid);
                fds_c.borrow_mut().remove(&rid);
                acc_c.borrow_mut().retain(|(r, _), _| *r != rid);
            });
            let (ring_kfd, ufd) = match vfs.io_uring_fd(pid, ring_id, Some(on_close)) {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = io_urings.borrow_mut().close_ring(ring_id);
                    return Err(e.into());
                }
            };
            io_uring_fds.borrow_mut().insert(ring_id, ufd);
            let resp = UringSetupResponse {
                ring_fd: ring_kfd,
                ring_id,
                sq_entries,
                cq_entries,
                sq_ring_off,
                cq_ring_off,
                ring_bytes,
            };
            return serde_json::to_value(resp).map_err(|_| Errno::EIO.into());
        }

        let ring_id = ring_id_for_kfd(vfs, pid, raw_fd)?;
        let (_, as_gen) = self
            .state
            .borrow()
            .table
            .addr_space(pid)
            .ok_or(Errno::ESRCH)?;

        match request {
            URING_IOC_PARAMS => {
                let mut urings = io_urings.borrow_mut();
                let ring = urings.get_owned_mut(ring_id, pid, as_gen)?;
                serde_json::to_value(ring.params()).map_err(|_| Errno::EIO.into())
            }
            URING_IOC_REGISTER_FILES => {
                let req: UringRegisterFilesRequest =
                    serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                let mut urings = io_urings.borrow_mut();
                let ring = urings.get_owned_mut(ring_id, pid, as_gen)?;
                ring.register_files(req.fds)?;
                Ok(Value::Null)
            }
            URING_IOC_UNREGISTER_FILES => {
                let mut urings = io_urings.borrow_mut();
                let ring = urings.get_owned_mut(ring_id, pid, as_gen)?;
                let _ = ring.unregister_files()?;
                Ok(Value::Null)
            }
            URING_IOC_REGISTER_EVENTFD => {
                let req: UringRegisterEventfdRequest =
                    serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                let ev_file = vfs.get_file(pid, req.eventfd)?;
                if !ev_file
                    .anon_inode_file()
                    .is_some_and(|a| a.label == "[eventfd]")
                {
                    return Err(Errno::EINVAL.into());
                }
                let mut urings = io_urings.borrow_mut();
                let ring = urings.get_owned_mut(ring_id, pid, as_gen)?;
                ring.register_eventfd(req.eventfd)?;
                Ok(Value::Null)
            }
            URING_IOC_UNREGISTER_EVENTFD => {
                let mut urings = io_urings.borrow_mut();
                let ring = urings.get_owned_mut(ring_id, pid, as_gen)?;
                let _ = ring.unregister_eventfd()?;
                Ok(Value::Null)
            }
            URING_IOC_ENTER => {
                let req: UringEnterRequest =
                    serde_json::from_value(arg).map_err(|_| Errno::EINVAL)?;
                if (req.flags & !IORING_ENTER_VALID_FLAGS) != 0 {
                    return Err(Errno::EINVAL.into());
                }
                let mut submitted = 0u32;
                for sqe in req.sqes {
                    let op = {
                        let mut urings = io_urings.borrow_mut();
                        let ring = urings.get_owned_mut(ring_id, pid, as_gen)?;
                        match ring.admit_sqe(&sqe) {
                            Ok(inf) => inf,
                            Err(Errno::EAGAIN) if submitted > 0 => break,
                            Err(e) => return Err(e.into()),
                        }
                    };
                    submitted += 1;
                    let result = match op.opcode {
                        IoUringOpcode::Nop => 0,
                        IoUringOpcode::Timeout => abi_to_neg_wasi(Errno::ETIMEDOUT),
                        IoUringOpcode::Fsync => {
                            let target = if (sqe.flags & IOSQE_FIXED_FILE) != 0 {
                                io_urings
                                    .borrow()
                                    .get(ring_id)
                                    .and_then(|r| r.resolve_fixed_file(sqe.fd).ok())
                            } else if sqe.fd >= 0 {
                                Some(sqe.fd as u32)
                            } else {
                                None
                            };
                            match target {
                                Some(kfd) => {
                                    let res = if (sqe.op_flags & 1) != 0 {
                                        vfs.fdatasync(pid, kfd).await
                                    } else {
                                        vfs.fsync(pid, kfd).await
                                    };
                                    res.err().map_or(0, abi_to_neg_wasi)
                                }
                                None => abi_to_neg_wasi(Errno::EBADF),
                            }
                        }
                        IoUringOpcode::AsyncCancel
                        | IoUringOpcode::PollRemove
                        | IoUringOpcode::TimeoutRemove => abi_to_neg_wasi(Errno::ENOENT),
                        _ => abi_to_neg_wasi(Errno::EOPNOTSUPP),
                    };
                    let cur_gen = self.state.borrow().table.addr_space(pid).map(|(_, g)| g);
                    let (evfd, ready) = {
                        let mut urings = io_urings.borrow_mut();
                        if let Some(ring) = urings.get_mut(ring_id) {
                            let _ = ring.complete_op(op.op_id, result, 0, None, cur_gen);
                            (ring.eventfd(), ring.ready_cqe_count() as u32)
                        } else {
                            (None, 0)
                        }
                    };
                    signal_ring_eventfd(vfs, pid, evfd);
                    if let Some(ufd) = io_uring_fds.borrow().get(&ring_id) {
                        ufd.set_ready_cqes(ready);
                    }
                }
                let cur_gen = self.state.borrow().table.addr_space(pid).map(|(_, g)| g);
                let (cqes, cq_overflow, dropped, ready_after) = {
                    let mut urings = io_urings.borrow_mut();
                    let ring = urings.get_owned_mut(ring_id, pid, as_gen)?;
                    let drained = ring.drain_ready_cqes(ring.cq_entries as usize, cur_gen);
                    let cqes = drained.into_iter().map(|e| e.cqe).collect();
                    (
                        cqes,
                        ring.cq_overflow,
                        ring.dropped,
                        ring.ready_cqe_count() as u32,
                    )
                };
                if let Some(ufd) = io_uring_fds.borrow().get(&ring_id) {
                    ufd.set_ready_cqes(ready_after);
                }
                let resp = UringEnterResponse {
                    submitted,
                    cqes,
                    cq_overflow,
                    dropped,
                };
                serde_json::to_value(resp).map_err(|_| Errno::EIO.into())
            }
            _ => Err(Errno::ENOTTY.into()),
        }
    }
}

#[wasm_bindgen]
impl Kernel {
    /// Admit a new worker thread in thread group `tgid`, enforcing cgroup v2 `pids.max` per task.
    pub fn thread_spawn(
        &self,
        tgid: u32,
        clear_child_tid: Option<u32>,
        initial_mask: u32,
    ) -> Result<JsValue, JsValue> {
        let mut state = self.state.borrow_mut();
        let host = state
            .table
            .proc(tgid)
            .map(|p| p.owner_host.clone())
            .ok_or_else(|| map_errno(Errno::ESRCH))?;
        let info = state
            .table
            .spawn_thread(&host, tgid, clear_child_tid, 0, 0, initial_mask)
            .map_err(|e| map_errno(e.errno))?;
        json_to_js(&json!({
            "tgid": info.tgid,
            "tid": info.tid,
            "addr_space_id": info.addr_space_id,
            "addr_space_gen": info.addr_space_gen,
            "frozen": info.frozen,
            "freeze_gen": info.freeze_gen,
        }))
    }

    /// Record single-thread exit for `(tgid, tid)`, decrementing `pids.current` cleanly.
    pub fn thread_exit(&self, tgid: u32, tid: u32) -> Result<JsValue, JsValue> {
        let mut state = self.state.borrow_mut();
        let host = state
            .table
            .proc(tgid)
            .map(|p| p.owner_host.clone())
            .ok_or_else(|| map_errno(Errno::ESRCH))?;
        let res = state
            .table
            .thread_exit(&host, tid, 0, crate::now_ms())
            .map_err(|e| map_errno(e.errno))?;
        let remaining = state.table.live_tids(tgid).len();
        json_to_js(&json!({
            "tgid": tgid,
            "tid": tid,
            "clear_child_tid": res.thread.clear_child_tid,
            "remaining_threads": remaining,
        }))
    }

    /// Initiate process-wide `exit_group`: blocks late spawns, returns sibling TIDs to terminate.
    pub fn exit_group(
        &self,
        tgid: u32,
        caller_tid: u32,
        code: i32,
        signal: Option<u8>,
    ) -> Result<JsValue, JsValue> {
        let outcome = {
            let mut state = self.state.borrow_mut();
            let host = state
                .table
                .proc(tgid)
                .map(|p| p.owner_host.clone())
                .ok_or_else(|| map_errno(Errno::ESRCH))?;
            state
                .table
                .exit_group(&host, tgid, Some(caller_tid), code, signal)
                .map_err(|e| map_errno(e.errno))?
        };
        {
            let rt = self.vfs_rt.borrow();
            let _ = rt.io_urings.borrow_mut().close_for_tgid(tgid);
        }
        json_to_js(&json!({
            "siblings": outcome.sibling_tids,
        }))
    }

    /// Send a thread-directed signal (`tgkill`) to `(target_tgid, target_tid)`.
    pub fn tgkill(
        &self,
        caller_tgid: u32,
        target_tgid: u32,
        target_tid: u32,
        signal: u8,
    ) -> Result<JsValue, JsValue> {
        let mut state = self.state.borrow_mut();
        let cred = state
            .table
            .proc(caller_tgid)
            .map(|p| p.cred.identity.clone())
            .ok_or_else(|| map_errno(Errno::ESRCH))?;
        let route = state
            .table
            .tgkill(&cred, target_tgid, target_tid, signal, false)
            .map_err(|e| map_errno(e.errno))?;
        let (tids, terminate_group) = match route {
            kernel::task_table::SignalRoute::FatalGroup { tids, .. } => (tids, true),
            kernel::task_table::SignalRoute::DeliveredToTid { tid, .. } => (vec![tid], false),
            kernel::task_table::SignalRoute::QueuedOnGroup { .. } => (Vec::new(), false),
        };
        json_to_js(&json!({
            "tids": tids,
            "terminate_group": terminate_group,
        }))
    }

    /// Query `(addr_space_id, addr_space_gen)` for process `pid`.
    pub fn addr_space(&self, pid: u32) -> Result<JsValue, JsValue> {
        let (id, gen_num) = self
            .state
            .borrow()
            .table
            .addr_space(pid)
            .ok_or_else(|| map_errno(Errno::ESRCH))?;
        json_to_js(&json!({
            "addr_space_id": id,
            "addr_space_gen": gen_num,
        }))
    }

    /// Poll readiness on an `anon_inodefs` descriptor (e.g. `anon_inode:[io_uring]`).
    pub fn anon_poll(&self, pid: u32, kfd: u32) -> Result<u32, JsValue> {
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let file = vfs.get_file(pid, kfd).map_err(map_errno)?;
        let mask = file
            .anon_inode_file()
            .and_then(|a| a.ops.as_ref())
            .map_or(POLLIN | POLLOUT, |ops| ops.poll_events());
        Ok(mask)
    }

    /// Query authoritative kernel ring metadata + fixed-file bindings for `os.uring_enter`.
    pub fn uring_ring_meta(&self, pid: u32, ring_kfd: u32) -> Result<JsValue, JsValue> {
        let (vfs, io_urings) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), Rc::clone(&rt.io_urings))
        };
        let ring_id = ring_id_for_kfd(&vfs, pid, ring_kfd).map_err(map_errno)?;
        let (_, as_gen) = self
            .state
            .borrow()
            .table
            .addr_space(pid)
            .ok_or_else(|| map_errno(Errno::ESRCH))?;
        let mut urings = io_urings.borrow_mut();
        let ring = urings
            .get_owned_mut(ring_id, pid, as_gen)
            .map_err(map_errno)?;
        let p = ring.params();
        let mut fixed = Vec::with_capacity(p.fixed_files as usize);
        for idx in 0..p.fixed_files {
            fixed.push(ring.resolve_fixed_file(idx as i32).ok());
        }
        json_to_js(&json!({
            "ring_id": p.ring_id,
            "addr_space_id": ring.addr_space_id,
            "addr_space_gen": ring.addr_space_gen,
            "ring_addr": p.ring_addr,
            "ring_bytes": p.ring_bytes,
            "sq_entries": p.sq_entries,
            "cq_entries": p.cq_entries,
            "sq_ring_off": p.sq_ring_off,
            "cq_ring_off": p.cq_ring_off,
            "sq_head": p.sq_head,
            "cq_tail": p.cq_tail,
            "fixed_files": fixed,
        }))
    }

    /// Submit a batch of snapshotted SQEs from guest ring memory and return drained CQEs + copyouts.
    pub async fn uring_enter(
        &self,
        pid: u32,
        ring_kfd: u32,
        req_json: String,
    ) -> Result<JsValue, JsValue> {
        let req: BrowserUringEnterReq =
            serde_json::from_str(&req_json).map_err(|_| map_errno(Errno::EINVAL))?;
        if (req.flags & !IORING_ENTER_VALID_FLAGS) != 0 {
            return Err(map_errno(Errno::EINVAL));
        }
        let (vfs, io_urings, io_uring_fds, io_uring_accepted, unix_sock) = {
            let rt = self.vfs_rt.borrow();
            (
                rt.vfs.clone(),
                Rc::clone(&rt.io_urings),
                Rc::clone(&rt.io_uring_fds),
                Rc::clone(&rt.io_uring_accepted),
                Rc::clone(&rt.unix_sock),
            )
        };
        let ring_id = ring_id_for_kfd(&vfs, pid, ring_kfd).map_err(map_errno)?;
        if let Some(exp_rid) = req.expected_ring_id
            && exp_rid != ring_id
        {
            return Err(map_errno(Errno::EBADF));
        }
        let (as_id, cur_gen) = self
            .state
            .borrow()
            .table
            .addr_space(pid)
            .ok_or_else(|| map_errno(Errno::ESRCH))?;
        if cur_gen != req.addr_space_gen {
            return Err(map_errno(Errno::EPERM));
        }
        {
            let mut urings = io_urings.borrow_mut();
            let ring = urings
                .get_owned_mut(ring_id, pid, req.addr_space_gen)
                .map_err(map_errno)?;
            if let Some(exp_sq) = req.expected_sq_head
                && ring.sq_head != exp_sq
            {
                return Err(map_errno(Errno::EAGAIN));
            }
            ring.observe_cq_head(req.guest_cq_head).map_err(map_errno)?;
        }

        let mut submitted = 0u32;
        for op in req.ops {
            let sqe = op.to_sqe();
            let write_data = match op.write_data_b64.as_deref() {
                Some(b64) if !b64.is_empty() => {
                    let bytes = b64_decode(b64).map_err(map_errno)?;
                    if bytes.len() > MAX_RING_RW_BYTES as usize {
                        return Err(map_errno(Errno::EINVAL));
                    }
                    bytes
                }
                _ => Vec::new(),
            };
            let admitted = {
                let mut urings = io_urings.borrow_mut();
                let ring = urings
                    .get_owned_mut(ring_id, pid, req.addr_space_gen)
                    .map_err(map_errno)?;
                match ring.admit_sqe(&sqe) {
                    Ok(inf) => inf,
                    Err(Errno::EAGAIN) if submitted > 0 => break,
                    Err(e) => return Err(map_errno(e)),
                }
            };
            submitted += 1;

            let mut acc_flag: u32 = 0;
            let (result, copyout) = match admitted.opcode {
                IoUringOpcode::Nop => (0, None),
                IoUringOpcode::Timeout => (abi_to_neg_wasi(Errno::ETIMEDOUT), None),
                IoUringOpcode::AsyncCancel
                | IoUringOpcode::PollRemove
                | IoUringOpcode::TimeoutRemove => (abi_to_neg_wasi(Errno::ENOENT), None),
                IoUringOpcode::Read | IoUringOpcode::Readv => {
                    let want = op.read_len.min(MAX_RING_RW_BYTES) as usize;
                    if let Some(kfd) = op.kfd {
                        let mut buf = vec![0u8; want];
                        let io_res = if sqe.offset == u64::MAX {
                            vfs.read(pid, kfd, &mut buf).await
                        } else {
                            vfs.pread(pid, kfd, &mut buf, sqe.offset).await
                        };
                        match io_res {
                            Ok(n) => {
                                buf.truncate(n);
                                let segs: Vec<(u32, usize)> = op
                                    .read_segments
                                    .iter()
                                    .map(|&[p, l]| (p, l as usize))
                                    .collect();
                                let co = if n > 0 {
                                    Some(StagedReadCopyout {
                                        tgid: pid,
                                        addr_space_id: as_id,
                                        addr_space_gen: req.addr_space_gen,
                                        segments: segs,
                                        data: buf,
                                    })
                                } else {
                                    None
                                };
                                (n as i32, co)
                            }
                            Err(e) => (abi_to_neg_wasi(e), None),
                        }
                    } else {
                        (abi_to_neg_wasi(Errno::EBADF), None)
                    }
                }
                IoUringOpcode::Write | IoUringOpcode::Writev => {
                    if let Some(kfd) = op.kfd {
                        let io_res = if sqe.offset == u64::MAX {
                            vfs.write(pid, kfd, &write_data).await
                        } else {
                            vfs.pwrite(pid, kfd, &write_data, sqe.offset).await
                        };
                        match io_res {
                            Ok(n) => (n as i32, None),
                            Err(e) => (abi_to_neg_wasi(e), None),
                        }
                    } else {
                        (abi_to_neg_wasi(Errno::EBADF), None)
                    }
                }
                IoUringOpcode::Fsync => {
                    if let Some(kfd) = op.kfd {
                        let res = if (sqe.op_flags & 1) != 0 {
                            vfs.fdatasync(pid, kfd).await
                        } else {
                            vfs.fsync(pid, kfd).await
                        };
                        (res.err().map_or(0, abi_to_neg_wasi), None)
                    } else {
                        (abi_to_neg_wasi(Errno::EBADF), None)
                    }
                }
                IoUringOpcode::PollAdd => {
                    let interest = if sqe.op_flags == 0 {
                        POLLIN
                    } else {
                        sqe.op_flags
                    };
                    if let Some(kfd) = op.kfd {
                        match vfs.get_file(pid, kfd) {
                            Ok(file) => {
                                let mask = file
                                    .anon_inode_file()
                                    .and_then(|a| a.ops.as_ref())
                                    .map_or(POLLIN | POLLOUT, |ops| ops.poll_events());
                                ((mask & (interest | POLLHUP)) as i32, None)
                            }
                            Err(e) => (abi_to_neg_wasi(e), None),
                        }
                    } else {
                        (abi_to_neg_wasi(Errno::EBADF), None)
                    }
                }
                IoUringOpcode::Accept => {
                    if let Some(sid) = op.sock_id {
                        let cred = self.kernel_peer_cred(pid).map_err(map_errno)?;
                        match unix_sock.borrow_mut().accept(pid, sid, cred) {
                            Ok(acc) => {
                                io_uring_accepted.borrow_mut().insert(
                                    (ring_id, admitted.op_id),
                                    json!({
                                        "sockId": acc.sock_id,
                                        "nonblock": (sqe.op_flags & abi::socket::SOCK_NONBLOCK) != 0,
                                        "cloexec": (sqe.op_flags & abi::socket::SOCK_CLOEXEC) != 0,
                                    }),
                                );
                                acc_flag = admitted.op_id as u32;
                                (0, None)
                            }
                            Err(e) => (abi_to_neg_wasi(e), None),
                        }
                    } else {
                        (abi_to_neg_wasi(Errno::ENOTSOCK), None)
                    }
                }
                IoUringOpcode::Send | IoUringOpcode::Recv => {
                    (abi_to_neg_wasi(Errno::EOPNOTSUPP), None)
                }
            };

            let live_gen = self.state.borrow().table.addr_space(pid).map(|(_, g)| g);
            let (evfd, ready) = {
                let mut urings = io_urings.borrow_mut();
                if let Some(ring) = urings.get_mut(ring_id) {
                    let _ = ring.complete_op(admitted.op_id, result, acc_flag, copyout, live_gen);
                    (ring.eventfd(), ring.ready_cqe_count() as u32)
                } else {
                    (None, 0)
                }
            };
            signal_ring_eventfd(&vfs, pid, evfd);
            if let Some(ufd) = io_uring_fds.borrow().get(&ring_id) {
                ufd.set_ready_cqes(ready);
            }
        }

        let live_gen = self.state.borrow().table.addr_space(pid).map(|(_, g)| g);
        let (drained, sq_head, cq_tail, cq_overflow, dropped, ready_after) = {
            let mut urings = io_urings.borrow_mut();
            let ring = urings
                .get_owned_mut(ring_id, pid, req.addr_space_gen)
                .map_err(map_errno)?;
            let drained = ring.drain_ready_cqes_bounded(
                ring.cq_entries as usize,
                MAX_DRAIN_COPYOUT_BYTES,
                live_gen,
            );
            (
                drained,
                ring.sq_head,
                ring.cq_tail,
                ring.cq_overflow,
                ring.dropped,
                ring.ready_cqe_count() as u32,
            )
        };
        if let Some(ufd) = io_uring_fds.borrow().get(&ring_id) {
            ufd.set_ready_cqes(ready_after);
        }

        let mut completed = Vec::with_capacity(drained.len());
        let mut acc_map = io_uring_accepted.borrow_mut();
        for entry in drained {
            let mut acc_sock = None;
            let mut flags = entry.cqe.flags;
            if flags != 0
                && let Some(val) = acc_map.remove(&(ring_id, u64::from(flags)))
            {
                acc_sock = Some(val);
                flags = 0;
            }
            let (data_b64, segments, cqe_gen) = match entry.copyout {
                Some(co) => {
                    let segs = co
                        .segments
                        .into_iter()
                        .map(|(p, l)| [p, l as u32])
                        .collect();
                    (Some(b64_encode(&co.data)), Some(segs), co.addr_space_gen)
                }
                None => (None, None, req.addr_space_gen),
            };
            completed.push(BrowserUringCompletedCqe {
                user_data_lo: entry.cqe.user_data as u32,
                user_data_hi: (entry.cqe.user_data >> 32) as u32,
                result: entry.cqe.result,
                flags,
                addr_space_gen: cqe_gen,
                data_b64,
                segments,
                accepted_sock: acc_sock,
            });
        }

        json_to_js(&json!({
            "submitted": submitted,
            "sq_head": sq_head,
            "cq_tail": cq_tail,
            "cq_overflow": cq_overflow,
            "dropped": dropped,
            "ready_remaining": ready_after,
            "completed": completed,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_uring_b64_and_lossless_64bit_fields() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"hello browser io_uring!",
            &[0u8, 1, 2, 253, 254, 255],
        ] {
            let enc = b64_encode(sample);
            let dec = b64_decode(&enc).expect("valid base64");
            assert_eq!(dec.as_slice(), sample);
        }
        assert!(b64_decode("bad!").is_err());

        // Distinct 64-bit tags 2^53 and 2^53 + 1 MUST NOT collapse!
        let tag_a: u64 = 1u64 << 53;
        let tag_b: u64 = (1u64 << 53) + 1;
        let req_a: BrowserUringOpReq = serde_json::from_value(json!({
            "opcode": 0,
            "user_data_lo": tag_a as u32,
            "user_data_hi": (tag_a >> 32) as u32,
            "offset_lo": u32::MAX,
            "offset_hi": u32::MAX,
        }))
        .unwrap();
        let req_b: BrowserUringOpReq = serde_json::from_value(json!({
            "opcode": 0,
            "user_data_lo": tag_b as u32,
            "user_data_hi": (tag_b >> 32) as u32,
        }))
        .unwrap();
        assert_eq!(req_a.to_sqe().user_data, tag_a);
        assert_eq!(req_b.to_sqe().user_data, tag_b);
        assert_ne!(req_a.to_sqe().user_data, req_b.to_sqe().user_data);
        assert_eq!(req_a.to_sqe().offset, u64::MAX);
    }
}
