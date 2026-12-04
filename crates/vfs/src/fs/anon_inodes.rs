//! Kernel-internal `anon_inodefs` (`ANON_INODE_FS_MAGIC`, mirroring Linux `fs/anon_inodes.c`)
//! plus standard Linux anonymous-inode kernel objects:
//! - [`EventFd`] (`fs/eventfd.c` -> `anon_inode:[eventfd]`)
//! - [`TimerFd`] (`fs/timerfd.c` -> `anon_inode:[timerfd]`)
//! - [`SignalFd`] (`fs/signalfd.c` -> `anon_inode:[signalfd]`)
//! - [`EpollFd`] (`fs/eventpoll.c` -> `anon_inode:[eventpoll]`)
//! - [`PidFd`] (`kernel/fork.c` -> `anon_inode:[pidfd]`)

use crate::file::WaitQueue;
use crate::{BoxFuture, Fd, Result};
use abi::Errno;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use std::task::Poll;

/// Operations implemented by an `anon_inodefs` kernel object.
pub trait AnonInodeOps {
    fn read(&self, _buf: &mut [u8], _nonblock: bool) -> Result<usize> {
        Err(Errno::EINVAL)
    }
    fn write(&self, _buf: &[u8], _nonblock: bool) -> Result<usize> {
        Err(Errno::EINVAL)
    }
    fn read_async<'a>(&'a self, buf: &'a mut [u8], nonblock: bool) -> BoxFuture<'a, usize> {
        Box::pin(async move { self.read(buf, nonblock) })
    }
    fn write_async<'a>(&'a self, buf: &'a [u8], nonblock: bool) -> BoxFuture<'a, usize> {
        Box::pin(async move { self.write(buf, nonblock) })
    }
    /// Extra lines appended to `/proc/<pid>/fdinfo/<fd>` (e.g. `eventfd-count:`, `Pid:`, `tfd:`).
    fn fdinfo(&self) -> Option<String> {
        None
    }
    fn on_close(&self) {}
}

async fn wait_io(
    queue: &WaitQueue,
    nonblock: bool,
    mut attempt: impl FnMut() -> Result<usize>,
) -> Result<usize> {
    queue
        .wait(|| match attempt() {
            Err(Errno::EAGAIN) if !nonblock => Poll::Pending,
            result => Poll::Ready(result),
        })
        .await
}

/// Anonymous kernel inode payload attached to an `anon_inodefs`-backed [`crate::File`].
#[derive(Clone)]
pub struct AnonInodeFile {
    /// Linux-style bracketed or plain label (e.g. `"[eventpoll]"`, `"[eventfd]"`).
    pub label: String,
    pub ops: Option<Rc<dyn AnonInodeOps>>,
}

/// Linux `eventfd(2)` (`anon_inode:[eventfd]`, 64-bit unsigned counter with optional semaphore mode).
pub struct EventFd {
    counter: Cell<u64>,
    semaphore: bool,
    readers: WaitQueue,
    writers: WaitQueue,
}

impl EventFd {
    pub const MAX_COUNTER: u64 = u64::MAX - 1;

    pub fn new(initval: u64, semaphore: bool) -> Rc<Self> {
        Rc::new(Self {
            counter: Cell::new(initval.min(Self::MAX_COUNTER)),
            semaphore,
            readers: WaitQueue::default(),
            writers: WaitQueue::default(),
        })
    }

    pub fn count(&self) -> u64 {
        self.counter.get()
    }

    pub fn into_file(self: Rc<Self>) -> AnonInodeFile {
        AnonInodeFile {
            label: "[eventfd]".into(),
            ops: Some(self),
        }
    }
}

impl AnonInodeOps for EventFd {
    fn read_async<'a>(&'a self, buf: &'a mut [u8], nonblock: bool) -> BoxFuture<'a, usize> {
        Box::pin(wait_io(&self.readers, nonblock, move || {
            self.read(buf, true)
        }))
    }
    fn write_async<'a>(&'a self, buf: &'a [u8], nonblock: bool) -> BoxFuture<'a, usize> {
        Box::pin(wait_io(&self.writers, nonblock, move || {
            self.write(buf, true)
        }))
    }
    fn read(&self, buf: &mut [u8], _nonblock: bool) -> Result<usize> {
        if buf.len() < 8 {
            return Err(Errno::EINVAL);
        }
        let cur = self.counter.get();
        if cur == 0 {
            return Err(Errno::EAGAIN);
        }
        let out = if self.semaphore {
            self.counter.set(cur - 1);
            1u64
        } else {
            self.counter.set(0);
            cur
        };
        buf[..8].copy_from_slice(&out.to_le_bytes());
        self.writers.wake_all();
        Ok(8)
    }

    fn write(&self, buf: &[u8], _nonblock: bool) -> Result<usize> {
        if buf.len() < 8 {
            return Err(Errno::EINVAL);
        }
        let add = u64::from_le_bytes(buf[..8].try_into().expect("8 bytes"));
        if add == u64::MAX {
            return Err(Errno::EINVAL);
        }
        let cur = self.counter.get();
        if add > Self::MAX_COUNTER - cur {
            return Err(Errno::EAGAIN);
        }
        self.counter.set(cur + add);
        self.readers.wake_all();
        Ok(8)
    }

    fn fdinfo(&self) -> Option<String> {
        Some(format!("eventfd-count:\t{:x}\n", self.counter.get()))
    }
}

/// Linux `timerfd_create(2)` (`anon_inode:[timerfd]`).
/// The injected clock is sampled on demand and wakes blocked readers when `notify_clock()` is
/// invoked upon deadline expiry or when `settime()` arms/re-arms a due deadline.
pub struct TimerFd {
    clock_id: u32,
    now_ns: Rc<dyn Fn() -> u64>,
    on_deadline: Option<Rc<dyn Fn(Option<u64>)>>,
    state: RefCell<TimerFdState>,
    readers: WaitQueue,
}

#[derive(Default)]
struct TimerFdState {
    next_expiry_ns: Option<u64>,
    interval_ns: u64,
    pending_ticks: u64,
}

impl TimerFd {
    pub fn new(clock_id: u32, now_ns: Rc<dyn Fn() -> u64>) -> Rc<Self> {
        Rc::new(Self {
            clock_id,
            now_ns,
            on_deadline: None,
            state: RefCell::new(TimerFdState::default()),
            readers: WaitQueue::default(),
        })
    }

    /// Create a [`TimerFd`] with a host deadline callback invoked whenever the next absolute
    /// expiry timestamp changes (`Some(deadline_ns)` when armed, `None` when disarmed).
    pub fn with_deadline_hook(
        clock_id: u32,
        now_ns: Rc<dyn Fn() -> u64>,
        on_deadline: Rc<dyn Fn(Option<u64>)>,
    ) -> Rc<Self> {
        Rc::new(Self {
            clock_id,
            now_ns,
            on_deadline: Some(on_deadline),
            state: RefCell::new(TimerFdState::default()),
            readers: WaitQueue::default(),
        })
    }

    /// Return the currently armed absolute expiry deadline in nanoseconds, if any.
    pub fn next_expiry_ns(&self) -> Option<u64> {
        self.state.borrow().next_expiry_ns
    }

    /// Arm (or disarm when `initial_ns == 0`) the timer relative to the current clock.
    pub fn settime(&self, initial_ns: u64, interval_ns: u64) {
        let next_expiry = {
            let mut st = self.state.borrow_mut();
            st.pending_ticks = 0;
            st.interval_ns = interval_ns;
            if initial_ns == 0 {
                st.next_expiry_ns = None;
            } else {
                st.next_expiry_ns = Some((self.now_ns)().saturating_add(initial_ns));
            }
            st.next_expiry_ns
        };
        self.notify_deadline(next_expiry);
        self.notify_clock();
    }

    /// Notify the timer that the clock may have reached or passed its armed deadline,
    /// advancing pending expirations, re-arming periodic intervals, and waking blocked readers.
    pub fn notify_clock(&self) {
        let (has_ticks, deadline_changed) = self.advance();
        if let Some(next_deadline) = deadline_changed {
            self.notify_deadline(next_deadline);
        }
        if has_ticks {
            self.readers.wake_all();
        }
    }

    fn notify_deadline(&self, deadline: Option<u64>) {
        if let Some(hook) = &self.on_deadline {
            hook(deadline);
        }
    }

    /// Return `(remaining_ns, interval_ns)` matching `timerfd_gettime(2)`.
    pub fn gettime(&self) -> (u64, u64) {
        let (_, deadline_changed) = self.advance();
        if let Some(next_deadline) = deadline_changed {
            self.notify_deadline(next_deadline);
        }
        let st = self.state.borrow();
        let now = (self.now_ns)();
        let rem = st
            .next_expiry_ns
            .map_or(0, |exp| exp.saturating_sub(now));
        (rem, st.interval_ns)
    }

    /// Advance pending expirations against `now_ns`. Returns `(has_pending_ticks, deadline_update)`.
    fn advance(&self) -> (bool, Option<Option<u64>>) {
        let now = (self.now_ns)();
        let mut st = self.state.borrow_mut();
        let mut deadline_changed = None;
        if let Some(exp) = st.next_expiry_ns
            && now >= exp
        {
            if st.interval_ns > 0 {
                let elapsed = now - exp;
                let ticks = 1 + elapsed / st.interval_ns;
                st.pending_ticks = st.pending_ticks.saturating_add(ticks);
                st.next_expiry_ns = Some(exp.saturating_add(ticks.saturating_mul(st.interval_ns)));
            } else {
                st.pending_ticks = st.pending_ticks.saturating_add(1);
                st.next_expiry_ns = None;
            }
            deadline_changed = Some(st.next_expiry_ns);
        }
        (st.pending_ticks > 0, deadline_changed)
    }

    pub fn into_file(self: Rc<Self>) -> AnonInodeFile {
        AnonInodeFile {
            label: "[timerfd]".into(),
            ops: Some(self),
        }
    }
}

impl AnonInodeOps for TimerFd {
    fn read_async<'a>(&'a self, buf: &'a mut [u8], nonblock: bool) -> BoxFuture<'a, usize> {
        Box::pin(wait_io(&self.readers, nonblock, move || {
            self.read(buf, true)
        }))
    }

    fn read(&self, buf: &mut [u8], _nonblock: bool) -> Result<usize> {
        if buf.len() < 8 {
            return Err(Errno::EINVAL);
        }
        let (_, deadline_changed) = self.advance();
        if let Some(next_deadline) = deadline_changed {
            self.notify_deadline(next_deadline);
        }
        let mut st = self.state.borrow_mut();
        if st.pending_ticks == 0 {
            return Err(Errno::EAGAIN);
        }
        let ticks = st.pending_ticks;
        st.pending_ticks = 0;
        buf[..8].copy_from_slice(&ticks.to_le_bytes());
        Ok(8)
    }

    fn fdinfo(&self) -> Option<String> {
        let (_, deadline_changed) = self.advance();
        if let Some(next_deadline) = deadline_changed {
            self.notify_deadline(next_deadline);
        }
        let st = self.state.borrow();
        Some(format!(
            "clockid:\t{}\nticks:\t{}\nsettime flags:\t00\n",
            self.clock_id, st.pending_ticks
        ))
    }
}

/// Fixed 128-byte Linux `struct signalfd_siginfo` wire size.
pub const SIGNALFD_SIGINFO_SIZE: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueuedSignal {
    pub signo: u32,
    pub sender_pid: u32,
    pub sender_uid: u32,
}

/// Linux `signalfd(2)` (`anon_inode:[signalfd]`).
pub struct SignalFd {
    mask: Cell<u64>,
    queue: RefCell<VecDeque<QueuedSignal>>,
    readers: WaitQueue,
}

impl SignalFd {
    pub fn new(mask: u64) -> Rc<Self> {
        Rc::new(Self {
            mask: Cell::new(mask),
            queue: RefCell::new(VecDeque::new()),
            readers: WaitQueue::default(),
        })
    }

    pub fn set_mask(&self, mask: u64) {
        self.mask.set(mask);
    }

    pub fn mask(&self) -> u64 {
        self.mask.get()
    }

    /// Enqueue a pending signal if its bit `(1 << (signo - 1))` is selected by the mask.
    pub fn deliver(&self, sig: QueuedSignal) -> bool {
        if sig.signo == 0 || sig.signo > 64 {
            return false;
        }
        let bit = 1u64 << (sig.signo - 1);
        if (self.mask.get() & bit) == 0 {
            return false;
        }
        self.queue.borrow_mut().push_back(sig);
        self.readers.wake_all();
        true
    }

    pub fn into_file(self: Rc<Self>) -> AnonInodeFile {
        AnonInodeFile {
            label: "[signalfd]".into(),
            ops: Some(self),
        }
    }
}

impl AnonInodeOps for SignalFd {
    fn read_async<'a>(&'a self, buf: &'a mut [u8], nonblock: bool) -> BoxFuture<'a, usize> {
        Box::pin(wait_io(&self.readers, nonblock, move || {
            self.read(buf, true)
        }))
    }
    fn read(&self, buf: &mut [u8], _nonblock: bool) -> Result<usize> {
        if buf.len() < SIGNALFD_SIGINFO_SIZE {
            return Err(Errno::EINVAL);
        }
        let mut q = self.queue.borrow_mut();
        let Some(sig) = q.pop_front() else {
            return Err(Errno::EAGAIN);
        };
        let slot = &mut buf[..SIGNALFD_SIGINFO_SIZE];
        slot.fill(0);
        // Linux `struct signalfd_siginfo` offsets: ssi_signo@0, ssi_pid@12, ssi_uid@16.
        slot[0..4].copy_from_slice(&sig.signo.to_le_bytes());
        slot[12..16].copy_from_slice(&sig.sender_pid.to_le_bytes());
        slot[16..20].copy_from_slice(&sig.sender_uid.to_le_bytes());
        Ok(SIGNALFD_SIGINFO_SIZE)
    }

    fn fdinfo(&self) -> Option<String> {
        Some(format!("sigmask:\t{:016x}\n", self.mask.get()))
    }
}

/// One interest-list entry registered in an [`EpollFd`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpollEntry {
    pub fd: Fd,
    pub events: u32,
    pub data: u64,
}

/// Linux `epoll_create1(2)` (`anon_inode:[eventpoll]`).
pub struct EpollFd {
    entries: RefCell<BTreeMap<Fd, EpollEntry>>,
}

impl EpollFd {
    pub fn new() -> Rc<Self> {
        Rc::new(Self {
            entries: RefCell::new(BTreeMap::new()),
        })
    }

    pub fn ctl_add(&self, fd: Fd, events: u32, data: u64) -> Result<()> {
        let mut map = self.entries.borrow_mut();
        if map.contains_key(&fd) {
            return Err(Errno::EEXIST);
        }
        map.insert(fd, EpollEntry { fd, events, data });
        Ok(())
    }

    pub fn ctl_mod(&self, fd: Fd, events: u32, data: u64) -> Result<()> {
        let mut map = self.entries.borrow_mut();
        let entry = map.get_mut(&fd).ok_or(Errno::ENOENT)?;
        entry.events = events;
        entry.data = data;
        Ok(())
    }

    pub fn ctl_del(&self, fd: Fd) -> Result<()> {
        self.entries
            .borrow_mut()
            .remove(&fd)
            .map(|_| ())
            .ok_or(Errno::ENOENT)
    }

    pub fn entries(&self) -> Vec<EpollEntry> {
        self.entries.borrow().values().copied().collect()
    }

    pub fn into_file(self: Rc<Self>) -> AnonInodeFile {
        AnonInodeFile {
            label: "[eventpoll]".into(),
            ops: Some(self),
        }
    }
}

impl AnonInodeOps for EpollFd {
    fn fdinfo(&self) -> Option<String> {
        let mut out = String::new();
        for entry in self.entries.borrow().values() {
            out.push_str(&format!(
                "tfd:\t{} events:\t{:x} data:\t{:x}\n",
                entry.fd, entry.events, entry.data
            ));
        }
        Some(out)
    }
}

/// Linux `pidfd_open(2)` (`anon_inode:[pidfd]`).
pub struct PidFd {
    pid: u32,
}

impl PidFd {
    pub fn new(pid: u32) -> Rc<Self> {
        Rc::new(Self { pid })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn into_file(self: Rc<Self>) -> AnonInodeFile {
        AnonInodeFile {
            label: "[pidfd]".into(),
            ops: Some(self),
        }
    }
}

impl AnonInodeOps for PidFd {
    fn fdinfo(&self) -> Option<String> {
        Some(format!("Pid:\t{}\n", self.pid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Waker};

    #[test]
    fn event_and_signal_reads_deregister_on_cancellation_and_delivery() {
        let event = EventFd::new(0, false);
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = [0; 8];
        for _ in 0..2 {
            let mut read = event.read_async(&mut buf, false);
            assert!(read.as_mut().poll(&mut cx).is_pending());
            assert!(read.as_mut().poll(&mut cx).is_pending());
            assert_eq!(event.readers.len(), 1);
            drop(read);
            assert_eq!(event.readers.len(), 0);
        }
        let mut read = event.read_async(&mut buf, false);
        assert!(read.as_mut().poll(&mut cx).is_pending());
        event.write(&1u64.to_le_bytes(), true).unwrap();
        assert_eq!(read.as_mut().poll(&mut cx), Poll::Ready(Ok(8)));
        let signal = SignalFd::new(1);
        let mut info = [0; SIGNALFD_SIGINFO_SIZE];
        let mut read = signal.read_async(&mut info, false);
        assert!(read.as_mut().poll(&mut cx).is_pending());
        assert!(signal.deliver(QueuedSignal {
            signo: 1,
            sender_pid: 7,
            sender_uid: 1000
        }));
        assert_eq!(
            read.as_mut().poll(&mut cx),
            Poll::Ready(Ok(SIGNALFD_SIGINFO_SIZE))
        );
        assert_eq!(signal.readers.len(), 0);
    }

    #[test]
    fn blocking_timerfd_waits_for_expiry_rearms_and_wakes_readers() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::Wake;

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let clock = Rc::new(Cell::new(1_000u64));
        let deadlines = Rc::new(RefCell::new(Vec::<Option<u64>>::new()));
        let timer = TimerFd::with_deadline_hook(
            1,
            {
                let c = Rc::clone(&clock);
                Rc::new(move || c.get())
            },
            {
                let d = Rc::clone(&deadlines);
                Rc::new(move |exp| d.borrow_mut().push(exp))
            },
        );

        let waker_ctr = Arc::new(CountWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&waker_ctr));
        let mut cx = Context::from_waker(&waker);

        // Non-blocking read returns EAGAIN immediately before expiry.
        timer.settime(500, 200);
        assert_eq!(timer.next_expiry_ns(), Some(1_500));
        assert_eq!(*deadlines.borrow(), vec![Some(1_500)]);
        let mut buf = [0u8; 8];
        assert_eq!(
            crate::now_or_never(timer.read_async(&mut buf, true)),
            Some(Err(Errno::EAGAIN))
        );

        // Blocking read parks cleanly and does NOT wake before expiry.
        let mut read_fut = timer.read_async(&mut buf, false);
        assert!(read_fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(timer.readers.len(), 1);
        clock.set(1_499);
        timer.notify_clock();
        assert_eq!(waker_ctr.0.load(Ordering::SeqCst), 0);
        assert!(read_fut.as_mut().poll(&mut cx).is_pending());

        // Advancing clock past 1500 + 200*2 (=1900) expires 3 ticks, rearms to 2100, and wakes reader.
        clock.set(1_950);
        timer.notify_clock();
        assert_eq!(waker_ctr.0.load(Ordering::SeqCst), 1);
        assert_eq!(timer.next_expiry_ns(), Some(2_100));
        assert_eq!(*deadlines.borrow(), vec![Some(1_500), Some(2_100)]);
        assert_eq!(read_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(8)));
        drop(read_fut);
        assert_eq!(u64::from_le_bytes(buf), 3);
        assert_eq!(timer.readers.len(), 0);

        // Rearming with a shorter one-shot deadline notifies hook and wakes on expiry.
        let mut read_fut2 = timer.read_async(&mut buf, false);
        assert!(read_fut2.as_mut().poll(&mut cx).is_pending());
        timer.settime(50, 0);
        assert_eq!(timer.next_expiry_ns(), Some(2_000));
        clock.set(2_000);
        timer.notify_clock();
        assert_eq!(read_fut2.as_mut().poll(&mut cx), Poll::Ready(Ok(8)));
        drop(read_fut2);
        assert_eq!(u64::from_le_bytes(buf), 1);
        assert_eq!(timer.next_expiry_ns(), None);

        // Cancellation cleanly removes the waiter.
        let mut cancelled = timer.read_async(&mut buf, false);
        assert!(cancelled.as_mut().poll(&mut cx).is_pending());
        assert_eq!(timer.readers.len(), 1);
        drop(cancelled);
        assert_eq!(timer.readers.len(), 0);
    }
}
