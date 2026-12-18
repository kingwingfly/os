#![forbid(unsafe_code)]
//! Portable kernel `FutexTable` supporting `FUTEX_WAIT`, `FUTEX_WAKE`, and `FUTEX_REQUEUE`
//! scoped strictly by `(addr_space_id, addr_space_gen, aligned_addr, width)` (Phase 2 Priority 3).
//!
//! Designed to prevent lost wakeups (atomic compare-expected-and-enqueue inside the table mutex),
//! support address-space/TGID isolation, handle `ETIMEDOUT` / `EINTR` / `EAGAIN` cleanly, and
//! compile cleanly on both native Linux (`Condvar` blocking wait) and `wasm32` (cooperative wait
//! queue state).

use abi::Errno;
use abi::io_uring::FUTEX_BITSET_MATCH_ANY;
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Width of a futex synchronization word.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FutexWidth {
    Bits32,
    Bits64,
}

impl FutexWidth {
    pub const fn alignment(self) -> u32 {
        match self {
            Self::Bits32 => 4,
            Self::Bits64 => 8,
        }
    }
}

/// Address-space-isolated futex bucket key.
///
/// Two processes with distinct `(addr_space_id, addr_space_gen)` NEVER cross-wake even at the
/// same guest linear memory offset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FutexKey {
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub addr: u32,
    pub width: FutexWidth,
}

impl FutexKey {
    pub fn new(
        addr_space_id: u64,
        addr_space_gen: u64,
        addr: u32,
        width: FutexWidth,
    ) -> Result<Self, Errno> {
        if addr % width.alignment() != 0 {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            addr_space_id,
            addr_space_gen,
            addr,
            width,
        })
    }
}

/// Terminal disposition of a queued futex waiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FutexWaitOutcome {
    Waiting,
    Woken,
    Interrupted,
}

/// Shared synchronization slot for one blocked futex waiter.
#[derive(Debug)]
pub struct FutexWaiterSlot {
    pub id: u64,
    pub tid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub bitset: u32,
    state: Mutex<FutexWaitOutcome>,
    cv: Condvar,
}

impl FutexWaiterSlot {
    fn new(id: u64, tid: u32, addr_space_id: u64, addr_space_gen: u64, bitset: u32) -> Arc<Self> {
        Arc::new(Self {
            id,
            tid,
            addr_space_id,
            addr_space_gen,
            bitset,
            state: Mutex::new(FutexWaitOutcome::Waiting),
            cv: Condvar::new(),
        })
    }

    pub fn outcome(&self) -> FutexWaitOutcome {
        *self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set_outcome(&self, next: FutexWaitOutcome) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if *g != FutexWaitOutcome::Waiting {
            return false;
        }
        *g = next;
        self.cv.notify_all();
        true
    }

    /// Nudge a waiting thread so it re-checks external predicates (e.g. `cgroup.freeze` / signals)
    /// without consuming its woken state.
    pub fn nudge(&self) {
        let _g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }
}

/// Result of [`FutexTable::requeue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexRequeueResult {
    pub woken: u32,
    pub requeued: u32,
}

#[derive(Debug, Default)]
struct FutexTableInner {
    next_id: u64,
    buckets: BTreeMap<FutexKey, VecDeque<Arc<FutexWaiterSlot>>>,
    waiter_keys: BTreeMap<u64, FutexKey>,
    tid_waiters: BTreeMap<u32, Vec<u64>>,
}

/// Thread-safe, address-space-scoped futex wait/wake/requeue table.
#[derive(Debug, Default)]
pub struct FutexTable {
    inner: Mutex<FutexTableInner>,
}

impl FutexTable {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Atomically validate `*key == expected` via `read_current` while holding the table lock and
    /// enqueue a waiter if equal.
    ///
    /// Running the guest atomic load inside the mutex guarantees zero lost-wakeup races against
    /// concurrent [`Self::wake`] / [`Self::requeue`] calls!
    pub fn prepare_wait_with<F>(
        &self,
        key: FutexKey,
        tid: u32,
        expected: u64,
        bitset: u32,
        read_current: F,
    ) -> Result<Arc<FutexWaiterSlot>, Errno>
    where
        F: FnOnce() -> Result<u64, Errno>,
    {
        if bitset == 0 {
            return Err(Errno::EINVAL);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let actual = read_current()?;
        if actual != expected {
            return Err(Errno::EAGAIN);
        }
        inner.next_id = inner.next_id.saturating_add(1).max(1);
        let id = inner.next_id;
        let slot = FutexWaiterSlot::new(id, tid, key.addr_space_id, key.addr_space_gen, bitset);
        inner
            .buckets
            .entry(key)
            .or_default()
            .push_back(Arc::clone(&slot));
        inner.waiter_keys.insert(id, key);
        inner.tid_waiters.entry(tid).or_default().push(id);
        Ok(slot)
    }

    /// Convenience non-closure variant when caller already synchronized memory access.
    pub fn prepare_wait(
        &self,
        key: FutexKey,
        tid: u32,
        current_val: u64,
        expected_val: u64,
        bitset: u32,
    ) -> Result<Arc<FutexWaiterSlot>, Errno> {
        self.prepare_wait_with(key, tid, expected_val, bitset, || Ok(current_val))
    }

    /// Park the calling OS thread on `slot` until woken, interrupted, timed out, or
    /// `should_interrupt()` returns `true` (e.g. pending signal, `exit_group`, or `cgroup.freeze`).
    ///
    /// Always unregisters `slot` cleanly before returning `ETIMEDOUT` or `EINTR`.
    pub fn wait_slot_blocking<P>(
        &self,
        slot: &Arc<FutexWaiterSlot>,
        timeout: Option<Duration>,
        mut should_interrupt: P,
    ) -> Result<(), Errno>
    where
        P: FnMut() -> bool,
    {
        let deadline = timeout.map(|d| Instant::now() + d);
        loop {
            let cur = slot.outcome();
            match cur {
                FutexWaitOutcome::Woken => return Ok(()),
                FutexWaitOutcome::Interrupted => {
                    self.remove_waiter(slot.id);
                    return Err(Errno::EINTR);
                }
                FutexWaitOutcome::Waiting => {}
            }
            if should_interrupt() {
                return if self.try_cancel_waiter(slot) {
                    Err(Errno::EINTR)
                } else if slot.outcome() == FutexWaitOutcome::Woken {
                    Ok(())
                } else {
                    Err(Errno::EINTR)
                };
            }
            let slice = match deadline {
                Some(dl) => {
                    let now = Instant::now();
                    if now >= dl {
                        return if self.try_cancel_waiter(slot) {
                            Err(Errno::ETIMEDOUT)
                        } else if slot.outcome() == FutexWaitOutcome::Woken {
                            Ok(())
                        } else {
                            Err(Errno::EINTR)
                        };
                    }
                    dl.saturating_duration_since(now)
                        .min(Duration::from_millis(10))
                }
                None => Duration::from_millis(10),
            };
            let g = slot.state.lock().unwrap_or_else(|e| e.into_inner());
            if *g != FutexWaitOutcome::Waiting {
                continue;
            }
            let _ = slot.cv.wait_timeout(g, slice);
        }
    }

    /// Complete `FUTEX_WAIT` in one call: atomically checks `read_current() == expected`,
    /// enqueues, and blocks until woken, timed out (`ETIMEDOUT`), or interrupted (`EINTR`).
    pub fn wait_blocking<F, P>(
        &self,
        key: FutexKey,
        tid: u32,
        expected: u64,
        bitset: u32,
        timeout: Option<Duration>,
        read_current: F,
        should_interrupt: P,
    ) -> Result<(), Errno>
    where
        F: FnOnce() -> Result<u64, Errno>,
        P: FnMut() -> bool,
    {
        let slot = self.prepare_wait_with(key, tid, expected, bitset, read_current)?;
        self.wait_slot_blocking(&slot, timeout, should_interrupt)
    }

    /// Wake up to `max_wake` FIFO waiters on `key` whose bitset intersects `bitset`.
    pub fn wake(&self, key: FutexKey, max_wake: u32, bitset: u32) -> Result<u32, Errno> {
        if bitset == 0 {
            return Err(Errno::EINVAL);
        }
        if max_wake == 0 {
            return Ok(0);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut woken = 0u32;
        let mut to_wake = Vec::new();
        let mut remove_bucket = false;

        if let Some(queue) = inner.buckets.get_mut(&key) {
            let mut idx = 0usize;
            while idx < queue.len() && woken < max_wake {
                if (queue[idx].bitset & bitset) != 0 {
                    if let Some(slot) = queue.remove(idx) {
                        to_wake.push(slot);
                        woken += 1;
                    }
                } else {
                    idx += 1;
                }
            }
            remove_bucket = queue.is_empty();
        }
        if remove_bucket {
            inner.buckets.remove(&key);
        }
        let mut actual_woken = 0u32;
        for slot in &to_wake {
            inner.waiter_keys.remove(&slot.id);
            if let Some(list) = inner.tid_waiters.get_mut(&slot.tid) {
                list.retain(|&id| id != slot.id);
                if list.is_empty() {
                    inner.tid_waiters.remove(&slot.tid);
                }
            }
            // Commit terminal outcome atomically BEFORE releasing `self.inner` (strict lock
            // order: `inner -> slot.state`) so a racing timeout/interrupt can never return
            // `ETIMEDOUT`/`EINTR` for a waiter we counted as woken.
            if slot.set_outcome(FutexWaitOutcome::Woken) {
                actual_woken += 1;
            }
        }
        drop(inner);
        Ok(actual_woken)
    }

    /// Wake all waiters on `key` (equivalent to `wake(key, u32::MAX, FUTEX_BITSET_MATCH_ANY)`).
    pub fn wake_all(&self, key: FutexKey) -> u32 {
        self.wake(key, u32::MAX, FUTEX_BITSET_MATCH_ANY)
            .unwrap_or(0)
    }

    /// Atomically wake up to `max_wake` waiters on `src` and move up to `max_requeue` remaining
    /// waiters from `src` to `dst` within the same address space.
    pub fn requeue(
        &self,
        src: FutexKey,
        dst: FutexKey,
        max_wake: u32,
        max_requeue: u32,
    ) -> Result<FutexRequeueResult, Errno> {
        if src.addr_space_id != dst.addr_space_id
            || src.addr_space_gen != dst.addr_space_gen
            || src.width != dst.width
        {
            return Err(Errno::EINVAL);
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut to_wake = Vec::new();
        let mut to_move = Vec::new();
        let mut remove_src = false;

        if let Some(src_q) = inner.buckets.get_mut(&src) {
            while to_wake.len() < max_wake as usize {
                let Some(slot) = src_q.pop_front() else {
                    break;
                };
                to_wake.push(slot);
            }
            if src != dst {
                while to_move.len() < max_requeue as usize {
                    let Some(slot) = src_q.pop_front() else {
                        break;
                    };
                    to_move.push(slot);
                }
            }
            remove_src = src_q.is_empty();
        }
        if remove_src {
            inner.buckets.remove(&src);
        }

        let mut woken = 0u32;
        for slot in &to_wake {
            inner.waiter_keys.remove(&slot.id);
            if let Some(list) = inner.tid_waiters.get_mut(&slot.tid) {
                list.retain(|&id| id != slot.id);
                if list.is_empty() {
                    inner.tid_waiters.remove(&slot.tid);
                }
            }
            if slot.set_outcome(FutexWaitOutcome::Woken) {
                woken += 1;
            }
        }

        let requeued = to_move.len() as u32;
        if !to_move.is_empty() {
            let mut moved_ids = Vec::with_capacity(to_move.len());
            for slot in &to_move {
                moved_ids.push(slot.id);
            }
            {
                let dst_q = inner.buckets.entry(dst).or_default();
                for slot in to_move {
                    dst_q.push_back(slot);
                }
            }
            for id in moved_ids {
                inner.waiter_keys.insert(id, dst);
            }
        }
        drop(inner);
        Ok(FutexRequeueResult { woken, requeued })
    }

    /// Atomically transition `slot` from `Waiting -> Interrupted` and dequeue it under `self.inner`.
    /// Returns `true` iff this call won the terminal transition; returns `false` if a concurrent
    /// `wake`/`requeue` already committed `Woken` (preventing lost wakeups on racing timeout/EINTR).
    pub fn try_cancel_waiter(&self, slot: &Arc<FutexWaiterSlot>) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !slot.set_outcome(FutexWaitOutcome::Interrupted) {
            return false;
        }
        Self::remove_waiter_locked(&mut inner, slot.id);
        true
    }

    fn remove_waiter_locked(inner: &mut FutexTableInner, waiter_id: u64) -> bool {
        let Some(key) = inner.waiter_keys.remove(&waiter_id) else {
            return false;
        };
        let mut removed_tid = None;
        let mut remove_bucket = false;
        if let Some(queue) = inner.buckets.get_mut(&key) {
            if let Some(pos) = queue.iter().position(|s| s.id == waiter_id) {
                let slot = queue.remove(pos).unwrap();
                removed_tid = Some(slot.tid);
            }
            remove_bucket = queue.is_empty();
        }
        if remove_bucket {
            inner.buckets.remove(&key);
        }
        if let Some(tid) = removed_tid
            && let Some(list) = inner.tid_waiters.get_mut(&tid)
        {
            list.retain(|&id| id != waiter_id);
            if list.is_empty() {
                inner.tid_waiters.remove(&tid);
            }
        }
        true
    }

    /// Remove a waiter by `waiter_id` if still queued (used on timeout or cancellation).
    pub fn remove_waiter(&self, waiter_id: u64) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::remove_waiter_locked(&mut inner, waiter_id)
    }

    /// Interrupt all futex waits belonging to `tid` with `EINTR` (used for signals / exit / freeze).
    pub fn interrupt_tid(&self, tid: u32) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ids) = inner.tid_waiters.remove(&tid) else {
            return 0;
        };
        let mut count = 0usize;
        for id in ids {
            if let Some(key) = inner.waiter_keys.remove(&id) {
                let mut remove_bucket = false;
                if let Some(q) = inner.buckets.get_mut(&key) {
                    if let Some(pos) = q.iter().position(|s| s.id == id) {
                        let slot = q.remove(pos).unwrap();
                        if slot.set_outcome(FutexWaitOutcome::Interrupted) {
                            count += 1;
                        }
                    }
                    remove_bucket = q.is_empty();
                }
                if remove_bucket {
                    inner.buckets.remove(&key);
                }
            }
        }
        count
    }

    /// Interrupt every waiter belonging to `(addr_space_id, addr_space_gen)` (used on `exit_group`
    /// or fatal process termination).
    pub fn interrupt_addr_space(&self, addr_space_id: u64, addr_space_gen: u64) -> usize {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let keys: Vec<FutexKey> = inner
            .buckets
            .keys()
            .copied()
            .filter(|k| k.addr_space_id == addr_space_id && k.addr_space_gen == addr_space_gen)
            .collect();
        let mut count = 0usize;
        for key in keys {
            if let Some(q) = inner.buckets.remove(&key) {
                for slot in q {
                    inner.waiter_keys.remove(&slot.id);
                    if let Some(list) = inner.tid_waiters.get_mut(&slot.tid) {
                        list.retain(|&id| id != slot.id);
                        if list.is_empty() {
                            inner.tid_waiters.remove(&slot.tid);
                        }
                    }
                    if slot.set_outcome(FutexWaitOutcome::Interrupted) {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    /// Number of queued waiters currently parked on `key`.
    pub fn waiter_count(&self, key: FutexKey) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buckets
            .get(&key)
            .map_or(0, VecDeque::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn futex_alignment_eagain_tgid_isolation_and_requeue() {
        assert_eq!(
            FutexKey::new(1, 1, 2, FutexWidth::Bits32),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            FutexKey::new(1, 1, 4, FutexWidth::Bits64),
            Err(Errno::EINVAL)
        );

        let tbl = FutexTable::new();
        let k1 = FutexKey::new(1, 1, 0x100, FutexWidth::Bits32).unwrap();
        let k1_dst = FutexKey::new(1, 1, 0x104, FutexWidth::Bits32).unwrap();
        let k_other_tgid = FutexKey::new(2, 1, 0x100, FutexWidth::Bits32).unwrap();

        // Value mismatch -> EAGAIN without enqueuing.
        assert_eq!(
            tbl.prepare_wait(k1, 10, 99, 0, FUTEX_BITSET_MATCH_ANY)
                .unwrap_err(),
            Errno::EAGAIN
        );
        assert_eq!(tbl.waiter_count(k1), 0);

        // Enqueue 3 waiters in addr_space 1 and 1 waiter in addr_space 2 at the same offset.
        let s1 = tbl
            .prepare_wait(k1, 10, 0, 0, FUTEX_BITSET_MATCH_ANY)
            .unwrap();
        let s2 = tbl
            .prepare_wait(k1, 11, 0, 0, FUTEX_BITSET_MATCH_ANY)
            .unwrap();
        let s3 = tbl
            .prepare_wait(k1, 12, 0, 0, FUTEX_BITSET_MATCH_ANY)
            .unwrap();
        let s_other = tbl
            .prepare_wait(k_other_tgid, 20, 0, 0, FUTEX_BITSET_MATCH_ANY)
            .unwrap();

        // Requeue: wake 1, requeue 2 from k1 -> k1_dst; addr_space 2 MUST stay untouched!
        let rq = tbl.requeue(k1, k1_dst, 1, 2).unwrap();
        assert_eq!(rq, FutexRequeueResult { woken: 1, requeued: 2 });
        assert_eq!(s1.outcome(), FutexWaitOutcome::Woken);
        assert_eq!(s2.outcome(), FutexWaitOutcome::Waiting);
        assert_eq!(s3.outcome(), FutexWaitOutcome::Waiting);
        assert_eq!(s_other.outcome(), FutexWaitOutcome::Waiting);
        assert_eq!(tbl.waiter_count(k1), 0);
        assert_eq!(tbl.waiter_count(k1_dst), 2);
        assert_eq!(tbl.waiter_count(k_other_tgid), 1);

        // Wake all on k1_dst wakes s2 & s3, still leaving addr_space 2 isolated.
        assert_eq!(tbl.wake_all(k1_dst), 2);
        assert_eq!(s2.outcome(), FutexWaitOutcome::Woken);
        assert_eq!(s3.outcome(), FutexWaitOutcome::Woken);
        assert_eq!(s_other.outcome(), FutexWaitOutcome::Waiting);

        // Interrupting tid 20 marks s_other Interrupted.
        assert_eq!(tbl.interrupt_tid(20), 1);
        assert_eq!(s_other.outcome(), FutexWaitOutcome::Interrupted);
        assert_eq!(tbl.waiter_count(k_other_tgid), 0);
    }

    #[test]
    fn futex_blocking_wait_timeout_and_concurrent_wake() {
        let tbl = FutexTable::new();
        let key = FutexKey::new(7, 1, 0x200, FutexWidth::Bits32).unwrap();
        let word = Arc::new(AtomicU32::new(0));

        // Short timeout returns ETIMEDOUT and cleans up queue.
        let res = tbl.wait_blocking(
            key,
            100,
            0,
            FUTEX_BITSET_MATCH_ANY,
            Some(Duration::from_millis(15)),
            || Ok(u64::from(word.load(Ordering::Acquire))),
            || false,
        );
        assert_eq!(res, Err(Errno::ETIMEDOUT));
        assert_eq!(tbl.waiter_count(key), 0);

        // Concurrent thread wakes waiter cleanly with zero lost wakeups.
        let tbl2 = Arc::clone(&tbl);
        let word2 = Arc::clone(&word);
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            word2.store(1, Ordering::Release);
            tbl2.wake(key, 1, FUTEX_BITSET_MATCH_ANY).unwrap()
        });
        let w = tbl.wait_blocking(
            key,
            101,
            0,
            FUTEX_BITSET_MATCH_ANY,
            Some(Duration::from_secs(2)),
            || Ok(u64::from(word.load(Ordering::Acquire))),
            || false,
        );
        assert!(w.is_ok() || w == Err(Errno::EAGAIN));
        let _ = t.join().unwrap();
        assert_eq!(word.load(Ordering::Acquire), 1);
    }
}
