#![forbid(unsafe_code)]
//! Portable kernel async readiness & timer reactor (Phase 2 Priority 3).
//!
//! Coordinates nonblocking I/O readiness registrations (edge & level triggered),
//! monotonic deadline timers, cancellation tokens, and exactly-once operation completion
//! across both native (`os-native` `tokio::LocalSet`) and browser (`client-kernel`).

use abi::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Waker;

/// Linux-compatible readiness poll flags (`poll(2)` / `epoll(7)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PollEvents(pub u32);

impl PollEvents {
    pub const EMPTY: Self = Self(0);
    pub const IN: Self = Self(0x0001);
    pub const PRI: Self = Self(0x0002);
    pub const OUT: Self = Self(0x0004);
    pub const ERR: Self = Self(0x0008);
    pub const HUP: Self = Self(0x0010);
    pub const NVAL: Self = Self(0x0020);
    pub const RDHUP: Self = Self(0x2000);
    /// Edge-triggered delivery mode (matches Linux `EPOLLET`).
    pub const EPOLLET: Self = Self(1 << 31);
    /// One-shot delivery mode (matches Linux `EPOLLONESHOT`).
    pub const ONESHOT: Self = Self(1 << 30);

    pub const ALWAYS_REPORTED: Self = Self(Self::ERR.0 | Self::HUP.0 | Self::NVAL.0);
    pub const EVENT_MASK: Self = Self(
        Self::IN.0 | Self::PRI.0 | Self::OUT.0 | Self::ERR.0 | Self::HUP.0 | Self::NVAL.0 | Self::RDHUP.0,
    );

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn is_edge_triggered(self) -> bool {
        (self.0 & Self::EPOLLET.0) != 0
    }

    pub const fn is_oneshot(self) -> bool {
        (self.0 & Self::ONESHOT.0) != 0
    }

    /// Mask of reportable readiness bits matching `interest` (always including `ERR | HUP | NVAL`).
    pub const fn match_interest(current: Self, interest: Self) -> Self {
        let mask = (interest.0 & Self::EVENT_MASK.0) | Self::ALWAYS_REPORTED.0;
        Self(current.0 & mask)
    }
}

/// Monotonic unique identifier for an in-flight reactor operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReactorOpId(pub u64);

/// Cooperative cancellation token attached to every in-flight reactor operation.
#[derive(Clone, Debug)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

impl CancelToken {
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn cancel(&self) -> bool {
        !self.cancelled.swap(true, Ordering::SeqCst)
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Terminal or pending lifecycle state of a [`ReactorOp`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReactorOpState {
    Pending,
    Completed(i32),
    Cancelled,
    TimedOut,
}

impl ReactorOpState {
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// Tracked in-flight asynchronous kernel operation.
#[derive(Clone, Debug)]
pub struct ReactorOp {
    pub op_id: ReactorOpId,
    pub tgid: u32,
    pub tid: u32,
    pub addr_space_gen: u64,
    pub ring_id: Option<u64>,
    pub user_data: u64,
    pub deadline_ns: Option<u64>,
    pub cancel_token: CancelToken,
    pub state: ReactorOpState,
}

/// One registered readiness listener on a kernel readiness source (fd, socket, pipe, anon_inode).
#[derive(Debug)]
struct ReadinessSub {
    reg_id: u64,
    op_id: Option<ReactorOpId>,
    interest: PollEvents,
    last_observed: PollEvents,
    armed: bool,
    waker: Option<Waker>,
}

/// Notification produced when a readiness source changes state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadinessWake {
    pub source_id: u64,
    pub reg_id: u64,
    pub op_id: Option<ReactorOpId>,
    pub events: PollEvents,
}

/// Portable kernel async reactor coordinating in-flight ops, timers, and edge/level readiness.
#[derive(Debug, Default)]
pub struct KernelReactor {
    next_op_id: u64,
    next_reg_id: u64,
    ops: BTreeMap<ReactorOpId, ReactorOp>,
    timers: BTreeSet<(u64, ReactorOpId)>,
    readiness_state: BTreeMap<u64, PollEvents>,
    readiness_subs: BTreeMap<u64, Vec<ReadinessSub>>,
    reg_to_source: BTreeMap<u64, u64>,
    op_to_regs: BTreeMap<ReactorOpId, Vec<u64>>,
}

impl KernelReactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Submit a new in-flight operation with optional monotonic `deadline_ns`.
    pub fn submit_op(
        &mut self,
        tgid: u32,
        tid: u32,
        addr_space_gen: u64,
        ring_id: Option<u64>,
        user_data: u64,
        deadline_ns: Option<u64>,
    ) -> ReactorOp {
        self.next_op_id = self.next_op_id.saturating_add(1).max(1);
        let op_id = ReactorOpId(self.next_op_id);
        let op = ReactorOp {
            op_id,
            tgid,
            tid,
            addr_space_gen,
            ring_id,
            user_data,
            deadline_ns,
            cancel_token: CancelToken::new(),
            state: ReactorOpState::Pending,
        };
        if let Some(dl) = deadline_ns {
            self.timers.insert((dl, op_id));
        }
        self.ops.insert(op_id, op.clone());
        op
    }

    /// Inspect an active or recently completed operation.
    pub fn get_op(&self, op_id: ReactorOpId) -> Option<&ReactorOp> {
        self.ops.get(&op_id)
    }

    /// Number of currently pending (non-terminal) operations.
    pub fn pending_count(&self) -> usize {
        self.ops
            .values()
            .filter(|op| !op.state.is_terminal())
            .count()
    }

    /// Transition `op_id` to `Completed(result)` exactly once.
    ///
    /// Returns `Some(ReactorOp)` if this call won the completion race, or `None` if the op was
    /// already completed, cancelled, timed out, or unknown.
    pub fn complete_once(&mut self, op_id: ReactorOpId, result: i32) -> Option<ReactorOp> {
        let op = self.ops.get_mut(&op_id)?;
        if op.state.is_terminal() {
            return None;
        }
        op.state = ReactorOpState::Completed(result);
        let completed = op.clone();
        self.cleanup_op_indices(op_id, completed.deadline_ns);
        self.ops.remove(&op_id);
        Some(completed)
    }

    /// Cancel `op_id` if still pending; guarantees exactly-once terminal transition.
    pub fn cancel_op(&mut self, op_id: ReactorOpId) -> Option<ReactorOp> {
        let op = self.ops.get_mut(&op_id)?;
        if op.state.is_terminal() {
            return None;
        }
        op.cancel_token.cancel();
        op.state = ReactorOpState::Cancelled;
        let cancelled = op.clone();
        self.cleanup_op_indices(op_id, cancelled.deadline_ns);
        self.ops.remove(&op_id);
        Some(cancelled)
    }

    /// Cancel all pending ops belonging to `tgid` (e.g. on `exit_group` or fatal signal).
    pub fn cancel_for_tgid(&mut self, tgid: u32) -> Vec<ReactorOp> {
        let ids: Vec<ReactorOpId> = self
            .ops
            .values()
            .filter(|op| op.tgid == tgid && !op.state.is_terminal())
            .map(|op| op.op_id)
            .collect();
        ids.into_iter()
            .filter_map(|id| self.cancel_op(id))
            .collect()
    }

    /// Cancel all pending ops belonging to a specific `ring_id` (e.g. on `io_uring` close).
    pub fn cancel_for_ring(&mut self, ring_id: u64) -> Vec<ReactorOp> {
        let ids: Vec<ReactorOpId> = self
            .ops
            .values()
            .filter(|op| op.ring_id == Some(ring_id) && !op.state.is_terminal())
            .map(|op| op.op_id)
            .collect();
        ids.into_iter()
            .filter_map(|id| self.cancel_op(id))
            .collect()
    }

    /// Return the earliest armed timer deadline in nanoseconds, if any.
    pub fn next_deadline_ns(&self) -> Option<u64> {
        self.timers.first().map(|(dl, _)| *dl)
    }

    /// Drain all operations whose deadline is `<= now_ns`, transitioning each pending op to
    /// `TimedOut` exactly once.
    pub fn drain_expired(&mut self, now_ns: u64) -> Vec<ReactorOp> {
        let mut expired = Vec::new();
        while let Some(&(dl, op_id)) = self.timers.first() {
            if dl > now_ns {
                break;
            }
            self.timers.pop_first();
            if let Some(op) = self.ops.get_mut(&op_id)
                && !op.state.is_terminal()
            {
                op.cancel_token.cancel();
                op.state = ReactorOpState::TimedOut;
                let timed = op.clone();
                self.cleanup_op_indices(op_id, None);
                self.ops.remove(&op_id);
                expired.push(timed);
            }
        }
        expired
    }

    /// Register interest in readiness `events` on `source_id`.
    ///
    /// Performs subscribe-then-recheck: if `source_id` already has matching readiness bits in
    /// level mode (or initial edge state), immediately returns `Some(matched)` alongside `reg_id`.
    pub fn register_readiness(
        &mut self,
        source_id: u64,
        interest: PollEvents,
        op_id: Option<ReactorOpId>,
        waker: Option<Waker>,
    ) -> Result<(u64, Option<PollEvents>), Errno> {
        if let Some(id) = op_id
            && !self.ops.contains_key(&id)
        {
            return Err(Errno::ENOENT);
        }
        self.next_reg_id = self.next_reg_id.saturating_add(1).max(1);
        let reg_id = self.next_reg_id;
        let current = self
            .readiness_state
            .get(&source_id)
            .copied()
            .unwrap_or(PollEvents::EMPTY);
        let matched = PollEvents::match_interest(current, interest);
        let immediate = (!matched.is_empty()).then_some(matched);
        let armed = !(interest.is_oneshot() && immediate.is_some());

        let sub = ReadinessSub {
            reg_id,
            op_id,
            interest,
            last_observed: current,
            armed,
            waker: if immediate.is_some() { None } else { waker },
        };
        self.readiness_subs.entry(source_id).or_default().push(sub);
        self.reg_to_source.insert(reg_id, source_id);
        if let Some(id) = op_id {
            self.op_to_regs.entry(id).or_default().push(reg_id);
        }
        Ok((reg_id, immediate))
    }

    /// Remove an existing readiness registration by `reg_id`.
    pub fn unregister_readiness(&mut self, reg_id: u64) -> bool {
        let Some(source_id) = self.reg_to_source.remove(&reg_id) else {
            return false;
        };
        if let Some(list) = self.readiness_subs.get_mut(&source_id) {
            if let Some(pos) = list.iter().position(|s| s.reg_id == reg_id) {
                let removed = list.remove(pos);
                if let Some(op_id) = removed.op_id
                    && let Some(regs) = self.op_to_regs.get_mut(&op_id)
                {
                    regs.retain(|&r| r != reg_id);
                }
            }
            if list.is_empty() {
                self.readiness_subs.remove(&source_id);
            }
            return true;
        }
        false
    }

    /// Update the live readiness bitmask for `source_id` and return all triggered wakes, firing
    /// stored `Waker`s for suspended async tasks.
    ///
    /// - Level-triggered subscribers fire whenever `match_interest(new_events, interest) != 0`.
    /// - Edge-triggered (`EPOLLET`) subscribers fire only on newly raised bits (`new & !prev`).
    /// - One-shot (`ONESHOT`) subscribers disarm automatically after firing once.
    pub fn notify_readiness(&mut self, source_id: u64, new_events: PollEvents) -> Vec<ReadinessWake> {
        self.readiness_state.insert(source_id, new_events);
        let mut wakes = Vec::new();
        let Some(subs) = self.readiness_subs.get_mut(&source_id) else {
            return wakes;
        };
        for sub in subs.iter_mut() {
            if !sub.armed {
                sub.last_observed = new_events;
                continue;
            }
            let matched = PollEvents::match_interest(new_events, sub.interest);
            let triggered = if sub.interest.is_edge_triggered() {
                let rising = PollEvents(new_events.0 & !sub.last_observed.0);
                PollEvents::match_interest(rising, sub.interest)
            } else {
                matched
            };
            sub.last_observed = new_events;
            if !triggered.is_empty() {
                if sub.interest.is_oneshot() {
                    sub.armed = false;
                }
                if let Some(w) = sub.waker.take() {
                    w.wake();
                }
                wakes.push(ReadinessWake {
                    source_id,
                    reg_id: sub.reg_id,
                    op_id: sub.op_id,
                    events: triggered,
                });
            }
        }
        wakes
    }

    /// Remove cached readiness state and notify subscribers with `POLLHUP` when a source closes.
    pub fn close_source(&mut self, source_id: u64) -> Vec<ReadinessWake> {
        let wakes = self.notify_readiness(source_id, PollEvents::HUP);
        self.readiness_state.remove(&source_id);
        if let Some(subs) = self.readiness_subs.remove(&source_id) {
            for sub in subs {
                self.reg_to_source.remove(&sub.reg_id);
                if let Some(op_id) = sub.op_id
                    && let Some(regs) = self.op_to_regs.get_mut(&op_id)
                {
                    regs.retain(|&r| r != sub.reg_id);
                }
            }
        }
        wakes
    }

    fn cleanup_op_indices(&mut self, op_id: ReactorOpId, deadline_ns: Option<u64>) {
        if let Some(dl) = deadline_ns {
            self.timers.remove(&(dl, op_id));
        }
        if let Some(regs) = self.op_to_regs.remove(&op_id) {
            for reg_id in regs {
                self.unregister_readiness(reg_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    struct CountWaker(AtomicUsize);
    impl Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn reactor_exactly_once_completion_vs_cancel_and_timeout() {
        let mut r = KernelReactor::new();
        let op1 = r.submit_op(10, 10, 1, Some(1), 0xaa, Some(1_000));
        let op2 = r.submit_op(10, 11, 1, Some(1), 0xbb, Some(2_000));
        assert_eq!(r.pending_count(), 2);
        assert_eq!(r.next_deadline_ns(), Some(1_000));

        // Completing op1 wins; subsequent cancel & timer expiry must NOT double-complete it.
        let done = r.complete_once(op1.op_id, 42).expect("first complete");
        assert_eq!(done.state, ReactorOpState::Completed(42));
        assert!(r.cancel_op(op1.op_id).is_none());
        assert!(r.drain_expired(1_500).is_empty());

        // op2 expires at 2_000 and sets cancel token.
        let expired = r.drain_expired(2_000);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].op_id, op2.op_id);
        assert_eq!(expired[0].state, ReactorOpState::TimedOut);
        assert!(op2.cancel_token.is_cancelled());
        assert!(r.complete_once(op2.op_id, 0).is_none());
        assert_eq!(r.pending_count(), 0);
    }

    #[test]
    fn reactor_level_edge_oneshot_readiness_and_waker_firing() {
        let mut r = KernelReactor::new();
        let counter = Arc::new(CountWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&counter));

        // Subscribe level-triggered POLLIN and edge-triggered POLLIN|EPOLLET|ONESHOT on source 7.
        let (reg_lvl, imm1) = r
            .register_readiness(7, PollEvents::IN, None, Some(waker.clone()))
            .unwrap();
        assert!(imm1.is_none());
        let (reg_edge, imm2) = r
            .register_readiness(
                7,
                PollEvents::IN.union(PollEvents::EPOLLET).union(PollEvents::ONESHOT),
                None,
                Some(waker),
            )
            .unwrap();
        assert!(imm2.is_none());

        // Raising POLLIN wakes both subscribers and invokes wakers.
        let w1 = r.notify_readiness(7, PollEvents::IN);
        assert_eq!(w1.len(), 2);
        assert_eq!(counter.0.load(Ordering::SeqCst), 2);

        // Repeated level state still notifies level subscriber, but NOT disarmed edge+oneshot.
        let w2 = r.notify_readiness(7, PollEvents::IN);
        assert_eq!(w2.len(), 1);
        assert_eq!(w2[0].reg_id, reg_lvl);

        assert!(r.unregister_readiness(reg_edge));
        // Closing source reports POLLHUP to remaining level subscriber and cleans up.
        let closed = r.close_source(7);
        assert_eq!(closed.len(), 1);
        assert!(closed[0].events.contains(PollEvents::HUP));
        assert!(!r.unregister_readiness(reg_lvl));
    }

    #[test]
    fn reactor_bulk_cancel_by_tgid_and_ring() {
        let mut r = KernelReactor::new();
        let a = r.submit_op(20, 20, 1, Some(9), 1, None);
        let b = r.submit_op(20, 21, 1, Some(9), 2, Some(5_000));
        let c = r.submit_op(30, 30, 2, Some(10), 3, None);

        let cancelled_ring = r.cancel_for_ring(9);
        assert_eq!(cancelled_ring.len(), 2);
        assert!(a.cancel_token.is_cancelled());
        assert!(b.cancel_token.is_cancelled());
        assert!(!c.cancel_token.is_cancelled());
        assert_eq!(r.pending_count(), 1);

        let cancelled_tgid = r.cancel_for_tgid(30);
        assert_eq!(cancelled_tgid.len(), 1);
        assert_eq!(r.pending_count(), 0);
    }
}
