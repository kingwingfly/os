//! Kernel-internal `pipefs` (`PIPEFS_MAGIC`, mirroring Linux `fs/pipe.c`).
//!
//! Backs `pipe(2)` / `pipe2(2)` descriptors with a shared `(st_dev, st_ino)` `S_IFIFO` inode on
//! `pipefs`, a portable 64 KiB POSIX ring buffer (`PIPE_BUF = 4096` atomic writes, `F_GETPIPE_SZ`
//! / `F_SETPIPE_SZ` capacity control), and an optional browser `SharedArrayBuffer` `ArenaSlot`
//! fast path.

use crate::net::unix_sock::{ArenaSlot, PipeEnd};
use crate::Result;
use abi::Errno;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::poll_fn;
use std::rc::Rc;
use std::task::{Poll, Waker};

/// Standard Linux default pipe buffer capacity (64 KiB).
pub const PIPE_CAPACITY: usize = 65_536;
/// POSIX atomic pipe write threshold (`PIPE_BUF`).
pub const PIPE_BUF: usize = 4_096;
/// Maximum configurable pipe capacity (`F_SETPIPE_SZ`, 1 MiB — Linux `fs.pipe-max-size` default).
pub const PIPE_MAX_CAPACITY: usize = 1024 * 1024;

/// Portable single-threaded POSIX pipe ring buffer (Linux `struct pipe_inode_info`).
pub struct PipeChannel {
    buf: RefCell<VecDeque<u8>>,
    capacity: Cell<usize>,
    readers: Cell<usize>,
    writers: Cell<usize>,
    read_waiters: RefCell<Vec<Waker>>,
    write_waiters: RefCell<Vec<Waker>>,
    arena_slot: Option<ArenaSlot>,
}

impl PipeChannel {
    /// Create a fresh in-memory POSIX pipe channel with 1 reader and 1 writer.
    pub fn new() -> Rc<Self> {
        Self::with_capacity(PIPE_CAPACITY)
    }

    /// Create a fresh in-memory POSIX pipe channel with custom capacity.
    pub fn with_capacity(capacity: usize) -> Rc<Self> {
        Rc::new(Self {
            buf: RefCell::new(VecDeque::new()),
            capacity: Cell::new(capacity.clamp(PIPE_BUF, PIPE_MAX_CAPACITY)),
            readers: Cell::new(1),
            writers: Cell::new(1),
            read_waiters: RefCell::new(Vec::new()),
            write_waiters: RefCell::new(Vec::new()),
            arena_slot: None,
        })
    }

    /// Create a `pipefs` channel carrying an external fast-path `SharedArrayBuffer` `ArenaSlot`.
    pub fn with_arena_slot(slot: ArenaSlot) -> Rc<Self> {
        Rc::new(Self {
            buf: RefCell::new(VecDeque::new()),
            capacity: Cell::new(PIPE_CAPACITY),
            readers: Cell::new(1),
            writers: Cell::new(1),
            read_waiters: RefCell::new(Vec::new()),
            write_waiters: RefCell::new(Vec::new()),
            arena_slot: Some(slot),
        })
    }

    pub fn arena_slot(&self) -> Option<ArenaSlot> {
        self.arena_slot
    }

    /// `F_GETPIPE_SZ`: current pipe buffer capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.capacity.get()
    }

    /// `F_SETPIPE_SZ`: resize pipe buffer capacity (rounded up to power-of-two pages, clamped to
    /// `[PIPE_BUF, PIPE_MAX_CAPACITY]`; returns `EBUSY` if smaller than currently buffered bytes).
    pub fn set_capacity(&self, requested: usize) -> Result<usize> {
        let rounded = requested
            .max(PIPE_BUF)
            .checked_next_power_of_two()
            .unwrap_or(PIPE_MAX_CAPACITY)
            .min(PIPE_MAX_CAPACITY);
        if rounded < self.buf.borrow().len() {
            return Err(Errno::EBUSY);
        }
        let grew = rounded > self.capacity.get();
        self.capacity.set(rounded);
        if grew {
            self.wake_writers();
        }
        Ok(rounded)
    }

    /// `FIONREAD`: number of unread bytes currently queued in the pipe.
    pub fn buffered_len(&self) -> usize {
        self.buf.borrow().len()
    }

    pub fn reader_count(&self) -> usize {
        self.readers.get()
    }

    pub fn writer_count(&self) -> usize {
        self.writers.get()
    }

    pub(crate) fn close_end(&self, end: PipeEnd) {
        match end {
            PipeEnd::Read => {
                let next = self.readers.get().saturating_sub(1);
                self.readers.set(next);
                if next == 0 {
                    self.wake_writers();
                }
            }
            PipeEnd::Write => {
                let next = self.writers.get().saturating_sub(1);
                self.writers.set(next);
                if next == 0 {
                    self.wake_readers();
                }
            }
        }
    }

    fn wake_readers(&self) {
        for w in self.read_waiters.borrow_mut().drain(..) {
            w.wake();
        }
    }

    fn wake_writers(&self) {
        for w in self.write_waiters.borrow_mut().drain(..) {
            w.wake();
        }
    }

    pub async fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        poll_fn(|cx| {
            let mut q = self.buf.borrow_mut();
            if !q.is_empty() {
                let n = out.len().min(q.len());
                for slot in out.iter_mut().take(n) {
                    *slot = q.pop_front().expect("non-empty pipe queue");
                }
                drop(q);
                self.wake_writers();
                return Poll::Ready(Ok(n));
            }
            if self.writers.get() == 0 {
                return Poll::Ready(Ok(0));
            }
            if nonblock {
                return Poll::Ready(Err(Errno::EAGAIN));
            }
            self.read_waiters.borrow_mut().push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }

    pub async fn write(&self, data: &[u8], nonblock: bool) -> Result<usize> {
        if self.readers.get() == 0 {
            return Err(Errno::EPIPE);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let atomic = data.len() <= PIPE_BUF;
        poll_fn(|cx| {
            if self.readers.get() == 0 {
                return Poll::Ready(Err(Errno::EPIPE));
            }
            let mut q = self.buf.borrow_mut();
            let free = self.capacity.get().saturating_sub(q.len());
            if atomic {
                if free >= data.len() {
                    q.extend(data.iter().copied());
                    drop(q);
                    self.wake_readers();
                    return Poll::Ready(Ok(data.len()));
                }
            } else if free > 0 {
                let n = free.min(data.len());
                q.extend(data[..n].iter().copied());
                drop(q);
                self.wake_readers();
                return Poll::Ready(Ok(n));
            }
            if nonblock {
                return Poll::Ready(Err(Errno::EAGAIN));
            }
            self.write_waiters.borrow_mut().push(cx.waker().clone());
            Poll::Pending
        })
        .await
    }
}

/// Pipe end descriptor attached to a `pipefs`-backed [`crate::File`].
#[derive(Clone)]
pub struct PipeFile {
    pub channel: Rc<PipeChannel>,
    pub end: PipeEnd,
}
