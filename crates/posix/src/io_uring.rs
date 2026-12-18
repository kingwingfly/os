//! Guest POSIX/WASI API for `/dev/io-uring`, binary `os.uring_enter` submission/completion rings,
//! thread identity (`gettid`), `exit_group`, and futex synchronization (`Phase 2 Priority 3`).

use crate::{OsCallError, value_call};
use abi::Errno;
pub use abi::io_uring::{
    IORING_ASYNC_CANCEL_ALL, IORING_ASYNC_CANCEL_ANY, IORING_ENTER_GETEVENTS,
    IORING_ENTER_SQ_WAKEUP, IOSQE_FIXED_FILE, IoUringCqe, IoUringHeader, IoUringOpcode, IoUringSqe,
    URING_CQE_SIZE, URING_HEADER_MAGIC, URING_HEADER_SIZE, URING_HEADER_VERSION, URING_IOC_ENTER,
    URING_IOC_PARAMS, URING_IOC_REGISTER_EVENTFD, URING_IOC_REGISTER_FILES, URING_IOC_SETUP,
    URING_IOC_UNREGISTER_EVENTFD, URING_IOC_UNREGISTER_FILES, MAX_CQ_ENTRIES,
    MAX_SQ_ENTRIES, URING_SQE_SIZE, UringParamsResponse, UringRegisterEventfdRequest,
    UringRegisterFilesRequest, UringSetupRequest, UringSetupResponse, ring_layout,
};
use serde_json::json;
use std::fs::OpenOptions;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "wasi")]
use std::os::wasi::io::AsRawFd;

#[cfg(target_os = "wasi")]
#[link(wasm_import_module = "os")]
unsafe extern "C" {
    #[link_name = "gettid"]
    fn os_gettid() -> i32;
    #[link_name = "exit_group"]
    fn os_exit_group(code: i32) -> !;
    #[link_name = "futex_wait"]
    fn os_futex_wait(addr: u32, expected: u32, timeout_ns: i64) -> u32;
    #[link_name = "futex_wake"]
    fn os_futex_wake(addr: u32, max_wake: u32, out_woken_ptr: u32) -> u32;
    #[link_name = "futex_requeue"]
    fn os_futex_requeue(
        addr: u32,
        max_wake: u32,
        max_requeue: u32,
        dst_addr: u32,
        out_woken_ptr: u32,
    ) -> u32;
    #[link_name = "uring_enter"]
    fn os_uring_enter(ring_fd: u32, to_submit: u32, min_complete: u32, flags: u32) -> i32;
}

/// 64-byte aligned backing block guaranteeing `URING_HEADER_SIZE` alignment for shared ring memory.
#[repr(C, align(64))]
#[derive(Clone, Copy)]
struct AlignedBlock64([u8; 64]);

/// Return the calling thread's kernel TID (`tid == pid` on the initial thread).
pub fn gettid() -> u32 {
    #[cfg(target_os = "wasi")]
    {
        unsafe { os_gettid() as u32 }
    }
    #[cfg(not(target_os = "wasi"))]
    {
        std::process::id()
    }
}

/// Terminate the entire calling thread group with exit code `code`.
pub fn exit_group(code: i32) -> ! {
    #[cfg(target_os = "wasi")]
    {
        unsafe { os_exit_group(code) }
    }
    #[cfg(not(target_os = "wasi"))]
    {
        std::process::exit(code)
    }
}

/// Block until `*word != expected`, woken by `futex_wake`/`futex_requeue`, signal (`EINTR`), or
/// `timeout` (`ETIMEDOUT`).
pub fn futex_wait(word: &AtomicU32, expected: u32, timeout: Option<Duration>) -> io::Result<()> {
    #[cfg(target_os = "wasi")]
    {
        let timeout_ns = match timeout {
            None => -1i64,
            Some(d) => i64::try_from(d.as_nanos()).unwrap_or(i64::MAX),
        };
        let addr = (word as *const AtomicU32 as usize) as u32;
        let rc = unsafe { os_futex_wait(addr, expected, timeout_ns) };
        if rc == 0 {
            Ok(())
        } else {
            Err(wasi_errno_io(rc))
        }
    }
    #[cfg(not(target_os = "wasi"))]
    {
        let _ = (word, expected, timeout);
        Err(io::Error::other(OsCallError(abi::Error::from(
            Errno::ENOSYS,
        ))))
    }
}

/// Wake up to `max_wake` waiters parked on `word`.
pub fn futex_wake(word: &AtomicU32, max_wake: u32) -> io::Result<u32> {
    #[cfg(target_os = "wasi")]
    {
        let mut woken = 0u32;
        let addr = (word as *const AtomicU32 as usize) as u32;
        let out_ptr = (&mut woken as *mut u32 as usize) as u32;
        let rc = unsafe { os_futex_wake(addr, max_wake, out_ptr) };
        if rc == 0 {
            Ok(woken)
        } else {
            Err(wasi_errno_io(rc))
        }
    }
    #[cfg(not(target_os = "wasi"))]
    {
        let _ = (word, max_wake);
        Err(io::Error::other(OsCallError(abi::Error::from(
            Errno::ENOSYS,
        ))))
    }
}

/// Wake up to `max_wake` waiters on `src` and requeue up to `max_requeue` remaining waiters to `dst`.
pub fn futex_requeue(
    src: &AtomicU32,
    max_wake: u32,
    max_requeue: u32,
    dst: &AtomicU32,
) -> io::Result<u32> {
    #[cfg(target_os = "wasi")]
    {
        let mut moved = 0u32;
        let src_addr = (src as *const AtomicU32 as usize) as u32;
        let dst_addr = (dst as *const AtomicU32 as usize) as u32;
        let out_ptr = (&mut moved as *mut u32 as usize) as u32;
        let rc = unsafe { os_futex_requeue(src_addr, max_wake, max_requeue, dst_addr, out_ptr) };
        if rc == 0 {
            Ok(moved)
        } else {
            Err(wasi_errno_io(rc))
        }
    }
    #[cfg(not(target_os = "wasi"))]
    {
        let _ = (src, max_wake, max_requeue, dst);
        Err(io::Error::other(OsCallError(abi::Error::from(
            Errno::ENOSYS,
        ))))
    }
}

#[cfg(target_os = "wasi")]
fn wasi_errno_io(rc: u32) -> io::Error {
    let errno = crate::wasi_libc::wasi_errno_to_abi(rc as i32).unwrap_or(Errno::EIO);
    io::Error::other(OsCallError(abi::Error::from(errno)))
}

/// Guest handle to an active `anon_inode:[io_uring]` submission/completion ring backed by a
/// 64-byte-aligned linear-memory ring buffer.
pub struct IoUring {
    ring_fd: u32,
    ring_id: u64,
    sq_entries: u32,
    cq_entries: u32,
    sq_ring_off: u32,
    cq_ring_off: u32,
    blocks: Box<[AlignedBlock64]>,
    pending_sqes: u32,
}

impl IoUring {
    /// Open `/dev/io-uring`, allocate a 64-byte-aligned ring buffer in guest memory, and execute
    /// `URING_IOC_SETUP`.
    pub fn setup(sq_entries: u32, cq_entries: u32, flags: u32) -> io::Result<Self> {
        let (_, _, sq_ring_off, cq_ring_off, ring_bytes) = ring_layout(sq_entries, cq_entries)
            .map_err(|e| io::Error::other(OsCallError(abi::Error::from(e))))?;
        let block_count = (ring_bytes as usize).div_ceil(64);
        let mut blocks = vec![AlignedBlock64([0u8; 64]); block_count].into_boxed_slice();
        let ring_addr = (blocks.as_mut_ptr() as usize) as u32;

        let dev = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/io-uring")?;
        let req = UringSetupRequest {
            sq_entries,
            cq_entries,
            ring_addr,
            ring_bytes,
            flags,
        };
        let val = value_call(abi::Call::Ioctl {
            fd: (dev.as_raw_fd() as u32).into(),
            request: URING_IOC_SETUP,
            arg: serde_json::to_value(&req)
                .map_err(|_| io::Error::other(OsCallError(abi::Error::from(Errno::EINVAL))))?,
        })?;
        let resp: UringSetupResponse = serde_json::from_value(val)
            .map_err(|_| io::Error::other(OsCallError(abi::Error::from(Errno::EIO))))?;
        debug_assert_eq!(resp.sq_ring_off, sq_ring_off);
        debug_assert_eq!(resp.cq_ring_off, cq_ring_off);
        Ok(Self {
            ring_fd: resp.ring_fd,
            ring_id: resp.ring_id,
            sq_entries: resp.sq_entries,
            cq_entries: resp.cq_entries,
            sq_ring_off: resp.sq_ring_off,
            cq_ring_off: resp.cq_ring_off,
            blocks,
            pending_sqes: 0,
        })
    }

    pub fn raw_fd(&self) -> u32 {
        self.ring_fd
    }

    pub fn ring_id(&self) -> u64 {
        self.ring_id
    }

    fn header_word(&self, byte_offset: u32) -> &AtomicU32 {
        let ptr = unsafe { (self.blocks.as_ptr() as *const u8).add(byte_offset as usize) };
        // SAFETY: `self.blocks` is 64-byte aligned, >= 64 bytes long, and `byte_offset` is a
        // 4-byte-aligned offset within `IoUringHeader`.
        unsafe { &*(ptr as *const AtomicU32) }
    }

    fn as_bytes_mut(&mut self) -> &mut [u8] {
        let len = self.blocks.len() * 64;
        unsafe { std::slice::from_raw_parts_mut(self.blocks.as_mut_ptr() as *mut u8, len) }
    }

    fn as_bytes(&self) -> &[u8] {
        let len = self.blocks.len() * 64;
        unsafe { std::slice::from_raw_parts(self.blocks.as_ptr() as *const u8, len) }
    }

    /// Enqueue one 64-byte `IoUringSqe` into the guest Submission Queue.
    pub fn push_sqe(&mut self, sqe: &IoUringSqe) -> io::Result<()> {
        let sq_head = self.header_word(IoUringHeader::OFF_SQ_HEAD).load(Ordering::Acquire);
        let sq_tail = self.header_word(IoUringHeader::OFF_SQ_TAIL).load(Ordering::Relaxed);
        if sq_tail.wrapping_sub(sq_head) >= self.sq_entries {
            return Err(io::Error::other(OsCallError(abi::Error::from(Errno::EAGAIN))));
        }
        let mask = self.sq_entries.saturating_sub(1);
        let slot = (sq_tail & mask) as usize;
        let off = self.sq_ring_off as usize + slot * URING_SQE_SIZE;
        let encoded = sqe.encode();
        self.as_bytes_mut()[off..off + URING_SQE_SIZE].copy_from_slice(&encoded);
        self.header_word(IoUringHeader::OFF_SQ_TAIL)
            .store(sq_tail.wrapping_add(1), Ordering::Release);
        self.pending_sqes = self.pending_sqes.saturating_add(1);
        Ok(())
    }

    /// Submit queued SQEs and optionally wait for `min_complete` CQEs via `os.uring_enter`.
    pub fn enter(&mut self, min_complete: u32, flags: u32) -> io::Result<u32> {
        let to_submit = self.pending_sqes;
        #[cfg(target_os = "wasi")]
        {
            let rc = unsafe { os_uring_enter(self.ring_fd, to_submit, min_complete, flags) };
            if rc < 0 {
                return Err(wasi_errno_io((-rc) as u32));
            }
            let submitted = rc as u32;
            self.pending_sqes = self.pending_sqes.saturating_sub(submitted);
            Ok(submitted)
        }
        #[cfg(not(target_os = "wasi"))]
        {
            let _ = (to_submit, min_complete, flags);
            Err(io::Error::other(OsCallError(abi::Error::from(
                Errno::ENOSYS,
            ))))
        }
    }

    /// Pop the next ready 16-byte `IoUringCqe` from the guest Completion Queue, if any.
    pub fn pop_cqe(&mut self) -> Option<IoUringCqe> {
        let cq_head = self.header_word(IoUringHeader::OFF_CQ_HEAD).load(Ordering::Relaxed);
        let cq_tail = self.header_word(IoUringHeader::OFF_CQ_TAIL).load(Ordering::Acquire);
        if cq_head == cq_tail {
            return None;
        }
        let mask = self.cq_entries.saturating_sub(1);
        let slot = (cq_head & mask) as usize;
        let off = self.cq_ring_off as usize + slot * URING_CQE_SIZE;
        let cqe = IoUringCqe::decode(&self.as_bytes()[off..off + URING_CQE_SIZE]).ok()?;
        self.header_word(IoUringHeader::OFF_CQ_HEAD)
            .store(cq_head.wrapping_add(1), Ordering::Release);
        Some(cqe)
    }

    /// Register a bounded fixed-file table (`IOSQE_FIXED_FILE`) on this ring.
    pub fn register_files(&self, fds: &[i32]) -> io::Result<()> {
        let req = UringRegisterFilesRequest { fds: fds.to_vec() };
        let _ = value_call(abi::Call::Ioctl {
            fd: self.ring_fd.into(),
            request: URING_IOC_REGISTER_FILES,
            arg: serde_json::to_value(&req)
                .map_err(|_| io::Error::other(OsCallError(abi::Error::from(Errno::EINVAL))))?,
        })?;
        Ok(())
    }

    /// Unregister the fixed-file table on this ring.
    pub fn unregister_files(&self) -> io::Result<()> {
        let _ = value_call(abi::Call::Ioctl {
            fd: self.ring_fd.into(),
            request: URING_IOC_UNREGISTER_FILES,
            arg: json!({}),
        })?;
        Ok(())
    }

    /// Bind an `eventfd` descriptor to be signaled whenever a CQE becomes ready.
    pub fn register_eventfd(&self, eventfd: u32) -> io::Result<()> {
        let req = UringRegisterEventfdRequest { eventfd };
        let _ = value_call(abi::Call::Ioctl {
            fd: self.ring_fd.into(),
            request: URING_IOC_REGISTER_EVENTFD,
            arg: serde_json::to_value(&req)
                .map_err(|_| io::Error::other(OsCallError(abi::Error::from(Errno::EINVAL))))?,
        })?;
        Ok(())
    }

    /// Unbind any registered `eventfd`.
    pub fn unregister_eventfd(&self) -> io::Result<()> {
        let _ = value_call(abi::Call::Ioctl {
            fd: self.ring_fd.into(),
            request: URING_IOC_UNREGISTER_EVENTFD,
            arg: json!({}),
        })?;
        Ok(())
    }

    /// Query authoritative kernel ring parameters and overflow/drop counters.
    pub fn params(&self) -> io::Result<UringParamsResponse> {
        let val = value_call(abi::Call::Ioctl {
            fd: self.ring_fd.into(),
            request: URING_IOC_PARAMS,
            arg: json!({}),
        })?;
        serde_json::from_value(val)
            .map_err(|_| io::Error::other(OsCallError(abi::Error::from(Errno::EIO))))
    }
}

impl Drop for IoUring {
    fn drop(&mut self) {
        let _ = value_call(abi::Call::Close {
            fd: self.ring_fd.into(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_ring_sqe_push_and_cqe_pop_roundtrip() {
        let (_, _, sq_off, cq_off, ring_bytes) = ring_layout(4, 8).unwrap();
        let blocks = vec![AlignedBlock64([0u8; 64]); (ring_bytes as usize).div_ceil(64)]
            .into_boxed_slice();
        assert_eq!((blocks.as_ptr() as usize) % 64, 0);

        let mut ring = IoUring {
            ring_fd: 9999,
            ring_id: 1,
            sq_entries: 4,
            cq_entries: 8,
            sq_ring_off: sq_off,
            cq_ring_off: cq_off,
            blocks,
            pending_sqes: 0,
        };
        let hdr = IoUringHeader::new(4, 8, 0).encode();
        ring.as_bytes_mut()[..URING_HEADER_SIZE].copy_from_slice(&hdr);

        let sqe = IoUringSqe {
            opcode: IoUringOpcode::Nop.as_u8(),
            user_data: 0xDEAD_BEEF,
            ..Default::default()
        };
        ring.push_sqe(&sqe).unwrap();
        assert_eq!(ring.pending_sqes, 1);

        // Simulate kernel publishing a CQE at slot 0.
        let cqe = IoUringCqe {
            user_data: 0xDEAD_BEEF,
            result: 0,
            flags: 0,
        };
        ring.as_bytes_mut()[cq_off as usize..cq_off as usize + URING_CQE_SIZE]
            .copy_from_slice(&cqe.encode());
        ring.header_word(IoUringHeader::OFF_CQ_TAIL)
            .store(1, Ordering::Release);

        assert_eq!(ring.pop_cqe(), Some(cqe));
        assert_eq!(ring.pop_cqe(), None);

        // Prevent Drop from attempting a live syscall in host unit test.
        std::mem::forget(ring);
    }
}
