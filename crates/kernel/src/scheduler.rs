//! Portable hierarchical cgroup v2 CPU scheduler (`cpu.max` bandwidth buckets + `cpu.weight`
//! weighted fair queueing + hierarchical `cpu.stat` accounting).
//!
//! Zero OS-thread / zero DOM / zero `wasm-bindgen` dependencies so `os-native` Wasmtime epoch
//! callbacks, browser Worker execution checkpoints, and deterministic unit tests share one
//! authoritative scheduling algorithm.

use crate::cgroup_accounting::{CgroupId, CpuQuota, CpuStat, DEFAULT_CPU_WEIGHT};
use std::collections::{BTreeMap, BTreeSet};

/// Default scheduling quantum requested per epoch/checkpoint (4 ms = 4,000 µs).
pub const DEFAULT_SLICE_USEC: u64 = 4_000;
/// Minimum non-zero execution slice granted when weighted down by active siblings (500 µs).
pub const MIN_SLICE_USEC: u64 = 500;
/// Virtual runtime lead above which a heavier/lagging sibling is favored via brief WFQ pacing.
pub const WFQ_LAG_THRESHOLD_USEC: u128 = 4_000;

/// Policy snapshot for one cgroup node along a task's ancestor chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupSchedNode {
    pub id: CgroupId,
    pub parent_id: Option<CgroupId>,
    pub quota: Option<CpuQuota>,
    pub weight: u32,
}

/// Scheduling outcome returned by [`CgroupScheduler::request_slice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceDecision {
    /// Execution granted for `slice_usec` microseconds under `period_gen`.
    Granted { slice_usec: u64, period_gen: u64 },
    /// Task must park until `wake_at_usec` because `throttled_cgroup` exhausted its period quota
    /// (or yielded briefly for sibling WFQ fairness when `quota_throttled == false`).
    Throttled {
        wake_at_usec: u64,
        throttled_cgroup: CgroupId,
        quota_throttled: bool,
    },
}

#[derive(Clone, Debug)]
struct CgroupBucket {
    parent_id: Option<CgroupId>,
    quota: Option<CpuQuota>,
    weight: u32,
    period_start_usec: u64,
    period_consumed_usec: u64,
    period_gen: u64,
    throttled_in_period: bool,
    throttled_since_usec: Option<u64>,
    vruntime: u128,
    stat: CpuStat,
    active_pids: BTreeSet<u32>,
}

impl CgroupBucket {
    fn new(node: &CgroupSchedNode, now_usec: u64) -> Self {
        Self {
            parent_id: node.parent_id,
            quota: node.quota,
            weight: node.weight.max(1),
            period_start_usec: now_usec,
            period_consumed_usec: 0,
            period_gen: 1,
            throttled_in_period: false,
            throttled_since_usec: None,
            vruntime: 0,
            stat: CpuStat::default(),
            active_pids: BTreeSet::new(),
        }
    }

    fn refill_if_due(&mut self, now_usec: u64) {
        let Some(quota) = self.quota else {
            // Unlimited: clear any stale throttle latch.
            if let Some(since) = self.throttled_since_usec.take() {
                self.stat.throttled_usec = self
                    .stat
                    .throttled_usec
                    .saturating_add(now_usec.saturating_sub(since));
            }
            self.throttled_in_period = false;
            return;
        };
        if quota.quota_usec.is_none() {
            if let Some(since) = self.throttled_since_usec.take() {
                self.stat.throttled_usec = self
                    .stat
                    .throttled_usec
                    .saturating_add(now_usec.saturating_sub(since));
            }
            self.throttled_in_period = false;
            return;
        }
        let period = quota.period_usec.max(1);
        let next_start = self.period_start_usec.saturating_add(period);
        if now_usec < next_start {
            return;
        }
        if let Some(since) = self.throttled_since_usec.take() {
            let throttle_end = next_start.min(now_usec);
            self.stat.throttled_usec = self
                .stat
                .throttled_usec
                .saturating_add(throttle_end.saturating_sub(since));
        }
        let elapsed = now_usec.saturating_sub(self.period_start_usec);
        let periods_elapsed = elapsed / period;
        // Count periods during which this cgroup had active consumption or active tasks.
        if self.period_consumed_usec > 0 || self.throttled_in_period || !self.active_pids.is_empty()
        {
            self.stat.nr_periods = self.stat.nr_periods.saturating_add(1);
        }
        self.period_start_usec = self
            .period_start_usec
            .saturating_add(periods_elapsed.saturating_mul(period));
        self.period_consumed_usec = 0;
        self.throttled_in_period = false;
        self.period_gen = self.period_gen.saturating_add(1);
    }

    fn remaining_quota(&self) -> Option<u64> {
        let quota = self.quota?.quota_usec?;
        Some(quota.saturating_sub(self.period_consumed_usec))
    }

    fn period_end_usec(&self) -> u64 {
        let period = self
            .quota
            .map_or(crate::cgroup_accounting::DEFAULT_CPU_PERIOD_USEC, |q| {
                q.period_usec.max(1)
            });
        self.period_start_usec.saturating_add(period)
    }

    fn live_stat(&self, now_usec: u64) -> CpuStat {
        let mut st = self.stat;
        if let Some(since) = self.throttled_since_usec {
            let cap_end = self.period_end_usec().min(now_usec);
            st.throttled_usec = st
                .throttled_usec
                .saturating_add(cap_end.saturating_sub(since));
        }
        st
    }
}

/// Idle expiration threshold (20 ms) after which a task that has not requested a slice is
/// automatically evicted from `active_pids` so sleeping or frozen siblings can never starve peers.
const ACTIVE_TASK_IDLE_EXPIRE_USEC: u64 = 20_000;

/// Recorded per-task slice reservation capturing exact `(CgroupId, period_gen)` pairs so
/// refunds on unused execution time can NEVER credit a refilled period or a post-migration cgroup.
#[derive(Clone, Debug, Default)]
struct TaskSchedGrant {
    reserved_slice_usec: u64,
    ancestor_gens: Vec<(CgroupId, u64)>,
}

/// Hierarchical `cpu.max` + `cpu.weight` scheduler keyed by stable [`CgroupId`].
#[derive(Clone, Debug, Default)]
pub struct CgroupScheduler {
    buckets: BTreeMap<CgroupId, CgroupBucket>,
    last_active_usec: BTreeMap<u32, u64>,
    pending_grants: BTreeMap<u32, TaskSchedGrant>,
}

impl CgroupScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Synchronize policy for a cgroup while preserving any outstanding `period_consumed_usec`
    /// debt in the current period and accumulated `cpu.stat` / `vruntime`.
    pub fn sync_cgroup(&mut self, node: CgroupSchedNode, now_usec: u64) {
        let entry = self
            .buckets
            .entry(node.id)
            .or_insert_with(|| CgroupBucket::new(&node, now_usec));
        entry.parent_id = node.parent_id;
        entry.weight = node.weight.max(1);
        let prev_limited = entry.quota.is_some_and(|q| q.is_limited());
        let next_limited = node.quota.is_some_and(|q| q.is_limited());
        entry.quota = node.quota;
        if !prev_limited && next_limited {
            // Fresh quota period starts now if previously unlimited.
            entry.period_start_usec = now_usec;
            entry.period_consumed_usec = 0;
            entry.throttled_in_period = false;
            entry.throttled_since_usec = None;
        } else if !next_limited {
            if let Some(since) = entry.throttled_since_usec.take() {
                entry.stat.throttled_usec = entry
                    .stat
                    .throttled_usec
                    .saturating_add(now_usec.saturating_sub(since));
            }
            entry.throttled_in_period = false;
        } else if let Some(rem) = entry.remaining_quota()
            && rem > 0
            && let Some(since) = entry.throttled_since_usec.take()
        {
            // Raising quota mid-period wakes throttled tasks immediately!
            entry.stat.throttled_usec = entry
                .stat
                .throttled_usec
                .saturating_add(now_usec.saturating_sub(since));
        }
    }

    pub fn remove_cgroup(&mut self, id: CgroupId) {
        self.buckets.remove(&id);
    }

    pub fn prune_except(&mut self, live: &BTreeSet<CgroupId>) {
        self.buckets.retain(|id, _| live.contains(id));
    }

    /// Mark a PID runnable or inactive along its ancestor chain.
    pub fn set_task_active(&mut self, ancestors: &[CgroupId], pid: u32, active: bool) {
        if !active {
            self.last_active_usec.remove(&pid);
            for b in self.buckets.values_mut() {
                b.active_pids.remove(&pid);
            }
            return;
        }
        for &id in ancestors {
            if let Some(b) = self.buckets.get_mut(&id) {
                b.active_pids.insert(pid);
            }
        }
    }

    /// Move a task's active membership between cgroups WITHOUT resetting consumed ancestor quota!
    pub fn migrate_task(&mut self, pid: u32, old_ancestors: &[CgroupId], new_ancestors: &[CgroupId]) {
        let was_active = self.last_active_usec.contains_key(&pid);
        for &id in old_ancestors {
            if !new_ancestors.contains(&id)
                && let Some(b) = self.buckets.get_mut(&id)
            {
                b.active_pids.remove(&pid);
            }
        }
        if was_active {
            for &id in new_ancestors {
                if let Some(b) = self.buckets.get_mut(&id) {
                    b.active_pids.insert(pid);
                }
            }
        }
    }

    /// Remove a terminated PID from all active runnable sets and pending slice grants.
    pub fn remove_task(&mut self, pid: u32) {
        self.last_active_usec.remove(&pid);
        self.pending_grants.remove(&pid);
        for b in self.buckets.values_mut() {
            b.active_pids.remove(&pid);
        }
    }

    fn evict_stale_active_tasks(&mut self, now_usec: u64, keep_pid: u32) {
        let stale: Vec<u32> = self
            .last_active_usec
            .iter()
            .filter(|&(&p, &ts)| {
                p != keep_pid && now_usec.saturating_sub(ts) > ACTIVE_TASK_IDLE_EXPIRE_USEC
            })
            .map(|(&p, _)| p)
            .collect();
        for p in stale {
            self.last_active_usec.remove(&p);
            for b in self.buckets.values_mut() {
                b.active_pids.remove(&p);
            }
        }
    }

    /// Request a bounded execution slice for `pid` along its full ancestor chain (from `/` down to
    /// the task's leaf cgroup).
    ///
    /// - Atomically checks and reserves budget from EVERY finite-quota ancestor.
    /// - If ANY ancestor has exhausted its quota for the current period, records throttle stats
    ///   and returns [`SliceDecision::Throttled`] without deducting budget from any ancestor.
    /// - Applies hierarchical sibling `cpu.weight` WFQ fairness so heavier siblings obtain
    ///   proportionally larger/earlier execution grants.
    pub fn request_slice(
        &mut self,
        ancestors: &[CgroupSchedNode],
        pid: u32,
        now_usec: u64,
        requested_quantum_usec: u64,
    ) -> SliceDecision {
        let quantum = requested_quantum_usec.max(MIN_SLICE_USEC);
        self.evict_stale_active_tasks(now_usec, pid);
        self.last_active_usec.insert(pid, now_usec);
        for node in ancestors {
            let entry = self
                .buckets
                .entry(node.id)
                .or_insert_with(|| CgroupBucket::new(node, now_usec));
            entry.parent_id = node.parent_id;
            entry.weight = node.weight.max(1);
            if entry.quota != node.quota {
                let prev_limited = entry.quota.is_some_and(|q| q.is_limited());
                entry.quota = node.quota;
                if !prev_limited && node.quota.is_some_and(|q| q.is_limited()) {
                    entry.period_start_usec = now_usec;
                    entry.period_consumed_usec = 0;
                    entry.throttled_in_period = false;
                }
            }
            entry.active_pids.insert(pid);
            entry.refill_if_due(now_usec);
        }

        // 1. Check hierarchical `cpu.max` quota across ALL ancestors before reserving anything.
        let mut throttled: Option<(u64, CgroupId)> = None;
        let mut min_remaining: Option<u64> = None;
        let mut combined_gen = 0u64;

        for node in ancestors {
            let b = self.buckets.get_mut(&node.id).unwrap();
            combined_gen = combined_gen.wrapping_add(b.period_gen);
            if let Some(rem) = b.remaining_quota() {
                if rem == 0 {
                    if !b.throttled_in_period {
                        b.throttled_in_period = true;
                        b.stat.nr_throttled = b.stat.nr_throttled.saturating_add(1);
                    }
                    b.throttled_since_usec.get_or_insert(now_usec);
                    let wake_at = b.period_end_usec().max(now_usec.saturating_add(MIN_SLICE_USEC));
                    throttled = Some(match throttled {
                        Some((prev_wake, prev_id)) if prev_wake >= wake_at => (prev_wake, prev_id),
                        _ => (wake_at, node.id),
                    });
                } else {
                    min_remaining = Some(min_remaining.map_or(rem, |cur| cur.min(rem)));
                }
            }
        }

        if let Some((wake_at_usec, throttled_cgroup)) = throttled {
            return SliceDecision::Throttled {
                wake_at_usec,
                throttled_cgroup,
                quota_throttled: true,
            };
        }

        // 2. Hierarchical Weighted Fair Queueing (WFQ) across active sibling cgroups.
        let mut effective_slice = quantum;
        for node in ancestors {
            let Some(parent_id) = node.parent_id else {
                continue;
            };
            let self_bucket = &self.buckets[&node.id];
            let self_weight = u64::from(self_bucket.weight.max(1));
            let self_vruntime = self_bucket.vruntime;

            let mut sibling_weight_sum = self_weight;
            let mut min_sibling_vruntime = self_vruntime;
            let mut has_active_unthrottled_sibling = false;

            for (&sib_id, sib) in &self.buckets {
                if sib_id == node.id || sib.parent_id != Some(parent_id) {
                    continue;
                }
                if sib.active_pids.is_empty() {
                    continue;
                }
                if sib.remaining_quota() == Some(0) {
                    continue;
                }
                has_active_unthrottled_sibling = true;
                sibling_weight_sum = sibling_weight_sum.saturating_add(u64::from(sib.weight.max(1)));
                if sib.vruntime < min_sibling_vruntime {
                    min_sibling_vruntime = sib.vruntime;
                }
            }

            if has_active_unthrottled_sibling {
                if self_vruntime.saturating_sub(min_sibling_vruntime) > WFQ_LAG_THRESHOLD_USEC {
                    // Brief WFQ yield so lagging / higher-weight sibling catches up without starvation.
                    let lag_us = self_vruntime
                        .saturating_sub(min_sibling_vruntime)
                        .min(u128::from(quantum)) as u64;
                    let delay = lag_us.clamp(MIN_SLICE_USEC, quantum);
                    return SliceDecision::Throttled {
                        wake_at_usec: now_usec.saturating_add(delay),
                        throttled_cgroup: node.id,
                        quota_throttled: false,
                    };
                }
                let weighted = ((u128::from(effective_slice) * u128::from(self_weight))
                    / u128::from(sibling_weight_sum.max(1))) as u64;
                effective_slice = weighted.clamp(MIN_SLICE_USEC, effective_slice);
            }
        }

        if let Some(rem) = min_remaining {
            effective_slice = effective_slice.min(rem).max(1);
        }

        // 3. Commit slice reservation atomically across all finite-quota ancestors and record the
        // exact `(CgroupId, period_gen)` tuple so late refunds never corrupt another period or cgroup.
        let mut ancestor_gens = Vec::with_capacity(ancestors.len());
        for node in ancestors {
            let b = self.buckets.get_mut(&node.id).unwrap();
            if b.quota.is_some_and(|q| q.is_limited()) {
                if b.period_consumed_usec == 0 && b.stat.nr_periods == 0 {
                    b.stat.nr_periods = 1;
                }
                b.period_consumed_usec = b.period_consumed_usec.saturating_add(effective_slice);
                ancestor_gens.push((node.id, b.period_gen));
            }
        }
        self.pending_grants.insert(
            pid,
            TaskSchedGrant {
                reserved_slice_usec: effective_slice,
                ancestor_gens,
            },
        );

        SliceDecision::Granted {
            slice_usec: effective_slice,
            period_gen: combined_gen,
        }
    }

    /// Account executed `(user_usec, system_usec)` for `pid` hierarchically across `ancestors`,
    /// reconciling unused reserved slice time strictly against the exact `(CgroupId, period_gen)`
    /// buckets that granted it (never refunding across a period refill or cgroup migration!).
    pub fn account_execution_for_pid(
        &mut self,
        pid: u32,
        current_ancestors: &[CgroupId],
        user_usec: u64,
        system_usec: u64,
        reserved_slice_usec: u64,
        now_usec: u64,
    ) {
        let actual = user_usec.saturating_add(system_usec);
        let grant = self.pending_grants.remove(&pid);

        for &id in current_ancestors {
            let Some(b) = self.buckets.get_mut(&id) else {
                continue;
            };
            b.refill_if_due(now_usec);
            b.stat.charge_time(user_usec, system_usec);
            let weight = u128::from(b.weight.max(1));
            let delta_vruntime = (u128::from(actual).saturating_mul(u128::from(DEFAULT_CPU_WEIGHT)))
                / weight;
            b.vruntime = b.vruntime.saturating_add(delta_vruntime);
        }

        if let Some(g) = grant {
            let reserved = if reserved_slice_usec > 0 {
                reserved_slice_usec.min(g.reserved_slice_usec)
            } else {
                g.reserved_slice_usec
            };
            for (cg_id, granted_gen) in g.ancestor_gens {
                let Some(b) = self.buckets.get_mut(&cg_id) else {
                    continue;
                };
                b.refill_if_due(now_usec);
                if b.quota.is_some_and(|q| q.is_limited()) && b.period_gen == granted_gen {
                    if actual < reserved {
                        let unused = reserved - actual;
                        b.period_consumed_usec = b.period_consumed_usec.saturating_sub(unused);
                    } else if actual > reserved {
                        let overshoot = actual - reserved;
                        b.period_consumed_usec = b.period_consumed_usec.saturating_add(overshoot);
                    }
                }
            }
        } else if actual > 0 {
            // Unreserved execution (e.g. initial execution before first slice): charge consumption
            // against current limited ancestors without ever issuing an unbacked refund.
            for &id in current_ancestors {
                let Some(b) = self.buckets.get_mut(&id) else {
                    continue;
                };
                if b.quota.is_some_and(|q| q.is_limited()) {
                    b.period_consumed_usec = b.period_consumed_usec.saturating_add(actual);
                }
            }
        }
    }

    /// Account executed `(user_usec, system_usec)` hierarchically across `ancestors`, returning
    /// unused reserved slice time ONLY when no period refill occurred, and updating WFQ `vruntime`.
    pub fn account_execution(
        &mut self,
        ancestors: &[CgroupId],
        user_usec: u64,
        system_usec: u64,
        reserved_slice_usec: u64,
        now_usec: u64,
    ) {
        let actual = user_usec.saturating_add(system_usec);
        for &id in ancestors {
            let Some(b) = self.buckets.get_mut(&id) else {
                continue;
            };
            let gen_before = b.period_gen;
            b.refill_if_due(now_usec);
            let same_period = b.period_gen == gen_before;
            b.stat.charge_time(user_usec, system_usec);
            if b.quota.is_some_and(|q| q.is_limited()) && same_period {
                if actual < reserved_slice_usec {
                    let unused = reserved_slice_usec - actual;
                    b.period_consumed_usec = b.period_consumed_usec.saturating_sub(unused);
                } else if actual > reserved_slice_usec {
                    let overshoot = actual - reserved_slice_usec;
                    b.period_consumed_usec = b.period_consumed_usec.saturating_add(overshoot);
                }
            }
            let weight = u128::from(b.weight.max(1));
            let delta_vruntime = (u128::from(actual).saturating_mul(u128::from(DEFAULT_CPU_WEIGHT)))
                / weight;
            b.vruntime = b.vruntime.saturating_add(delta_vruntime);
        }
    }

    /// Return the live `cpu.stat` snapshot for `id` at `now_usec`.
    pub fn cpu_stat(&self, id: CgroupId, now_usec: u64) -> CpuStat {
        self.buckets
            .get(&id)
            .map(|b| b.live_stat(now_usec))
            .unwrap_or_default()
    }

    /// Return the current `vruntime` for `id` (for diagnostics and deterministic fairness tests).
    pub fn vruntime(&self, id: CgroupId) -> u128 {
        self.buckets.get(&id).map_or(0, |b| b.vruntime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: u64, parent: Option<u64>, quota: Option<(u64, u64)>, weight: u32) -> CgroupSchedNode {
        CgroupSchedNode {
            id: CgroupId(id),
            parent_id: parent.map(CgroupId),
            quota: quota.map(|(q, p)| CpuQuota {
                quota_usec: Some(q),
                period_usec: p,
            }),
            weight,
        }
    }

    #[test]
    fn hierarchical_cpu_max_throttles_parent_and_child_and_refills_next_period() {
        let mut sched = CgroupScheduler::new();
        let root = node(1, None, None, 100);
        let parent = node(2, Some(1), Some((10_000, 100_000)), 100); // 10ms / 100ms
        let child = node(3, Some(2), Some((20_000, 100_000)), 100); // looser than parent
        let chain = [root.clone(), parent.clone(), child.clone()];
        let ids = [CgroupId(1), CgroupId(2), CgroupId(3)];

        // Consume 4ms + 4ms + 2ms = 10ms (parent's tighter limit hits first!).
        for expected in [4_000, 4_000, 2_000] {
            match sched.request_slice(&chain, 10, 1_000, 4_000) {
                SliceDecision::Granted { slice_usec, .. } => {
                    assert_eq!(slice_usec, expected);
                    sched.account_execution(&ids, slice_usec, 0, slice_usec, 1_000);
                }
                other => panic!("expected Granted({expected}), got {other:?}"),
            }
        }

        // Next slice in same period MUST be throttled by parent until 101_000 µs.
        match sched.request_slice(&chain, 10, 20_000, 4_000) {
            SliceDecision::Throttled {
                wake_at_usec,
                throttled_cgroup,
                quota_throttled,
            } => {
                assert!(quota_throttled);
                assert_eq!(throttled_cgroup, CgroupId(2));
                assert_eq!(wake_at_usec, 101_000);
            }
            other => panic!("expected Throttled, got {other:?}"),
        }

        // At 101_000 µs, period refills and throttled_usec is recorded!
        match sched.request_slice(&chain, 10, 101_000, 4_000) {
            SliceDecision::Granted { slice_usec, .. } => assert_eq!(slice_usec, 4_000),
            other => panic!("expected Granted after refill, got {other:?}"),
        }
        let parent_stat = sched.cpu_stat(CgroupId(2), 101_000);
        assert_eq!(parent_stat.usage_usec, 10_000);
        assert_eq!(parent_stat.user_usec, 10_000);
        assert_eq!(parent_stat.nr_throttled, 1);
        assert_eq!(parent_stat.throttled_usec, 81_000);
        assert!(parent_stat.nr_periods >= 2);
    }

    #[test]
    fn unused_slice_returns_and_migration_never_resets_ancestor_quota() {
        let mut sched = CgroupScheduler::new();
        let root = node(1, None, None, 100);
        let parent = node(2, Some(1), Some((5_000, 100_000)), 100);
        let c1 = node(3, Some(2), None, 100);
        let c2 = node(4, Some(2), None, 100);

        // Request 4ms, only use 1ms -> 3ms returned to parent.
        let s1 = match sched.request_slice(&[root.clone(), parent.clone(), c1.clone()], 10, 0, 4_000) {
            SliceDecision::Granted { slice_usec, .. } => slice_usec,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(s1, 4_000);
        sched.account_execution(&[CgroupId(1), CgroupId(2), CgroupId(3)], 1_000, 0, s1, 1_000);

        // Migrate task from c1 -> c2 under same parent; parent still has 1ms consumed (4ms left).
        sched.migrate_task(
            10,
            &[CgroupId(1), CgroupId(2), CgroupId(3)],
            &[CgroupId(1), CgroupId(2), CgroupId(4)],
        );
        let s2 = match sched.request_slice(&[root.clone(), parent.clone(), c2.clone()], 10, 2_000, 4_000) {
            SliceDecision::Granted { slice_usec, .. } => slice_usec,
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(s2, 4_000);
        sched.account_execution(&[CgroupId(1), CgroupId(2), CgroupId(4)], 4_000, 0, s2, 6_000);

        // Parent quota (5ms) is now exhausted even after migration!
        assert!(matches!(
            sched.request_slice(&[root, parent, c2], 10, 6_000, 4_000),
            SliceDecision::Throttled {
                quota_throttled: true,
                throttled_cgroup: CgroupId(2),
                ..
            }
        ));
    }

    #[test]
    fn cpu_weight_wfq_favors_heavier_sibling_proportionally() {
        let mut sched = CgroupScheduler::new();
        let root = node(1, None, None, 100);
        let heavy = node(2, Some(1), None, 400);
        let light = node(3, Some(1), None, 100);

        let heavy_chain = [root.clone(), heavy.clone()];
        let light_chain = [root.clone(), light.clone()];

        // Register both as active siblings.
        let mut heavy_total = 0u64;
        let mut light_total = 0u64;
        let mut now = 0u64;
        for _ in 0..40 {
            if let SliceDecision::Granted { slice_usec, .. } =
                sched.request_slice(&heavy_chain, 10, now, 4_000)
            {
                sched.account_execution(&[CgroupId(1), CgroupId(2)], slice_usec, 0, slice_usec, now);
                heavy_total += slice_usec;
                now += slice_usec;
            }
            if let SliceDecision::Granted { slice_usec, .. } =
                sched.request_slice(&light_chain, 11, now, 4_000)
            {
                sched.account_execution(&[CgroupId(1), CgroupId(3)], slice_usec, 0, slice_usec, now);
                light_total += slice_usec;
                now += slice_usec;
            }
        }
        // Heavy (weight 400) should receive roughly 3x-5x the CPU time of light (weight 100).
        assert!(
            heavy_total > light_total * 2,
            "expected heavy_total ({heavy_total}) >> light_total ({light_total})"
        );
    }
}
