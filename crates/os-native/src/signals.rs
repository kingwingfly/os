//! Per-process POSIX standard signal state (`1..=31`), matching `web/wasi/signals.mjs`,
//! plus shared lock-free/Condvar cgroup v2 freeze, throttle, and `host_critical_depth` gating.

use os_kernel::cgroup_accounting::{CgroupId, CpuStat};
use os_kernel::proc_table::LocalProcessTable;
use os_kernel::scheduler::{CgroupSchedNode, CgroupScheduler, SliceDecision};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const SA_RESTART: u32 = 0x1000_0000;
pub const SA_NODEFER: u32 = 0x4000_0000;
pub const SA_RESETHAND: u32 = 0x8000_0000;

pub const SIG_DFL: i32 = 0;
pub const SIG_IGN: i32 = 1;
pub const SIG_CATCH: i32 = 2;

pub const UNMASKABLE: u32 = bit(9) | bit(19); // SIGKILL, SIGSTOP

pub const fn bit(sig: u8) -> u32 {
    if sig == 0 || sig >= 32 {
        0
    } else {
        1u32 << (sig - 1)
    }
}

pub const fn is_valid_signal(sig: u32) -> bool {
    sig >= 1 && sig < 32
}

pub const fn is_ignored_by_default(sig: u8) -> bool {
    matches!(sig, 17 | 23 | 28) // SIGCHLD, SIGURG, SIGWINCH
}

pub const fn is_stopped_by_default(sig: u8) -> bool {
    matches!(sig, 19..=22) // SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SigAction {
    pub kind: i32,
    pub mask: u32,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub struct SignalSnapshot {
    pub actions: [SigAction; 32],
    pub mask: u32,
    pub callback: Option<String>,
}

/// Thread-safe shared cgroup v2 CPU scheduler + `cpu.stat` runtime shared between `KernelActor`
/// and guest Wasmtime OS threads so epoch callbacks enforce `cpu.max` / `cpu.weight` without ever
/// blocking on `KernelActor`'s single-threaded command channel.
#[derive(Debug)]
pub struct NativeCgroupRuntime {
    boot_instant: Instant,
    inner: Mutex<NativeCgroupRuntimeInner>,
}

#[derive(Debug, Default)]
struct NativeCgroupRuntimeInner {
    sched: CgroupScheduler,
    pid_ancestors: HashMap<u32, Vec<CgroupSchedNode>>,
    path_ids: HashMap<String, CgroupId>,
}

impl NativeCgroupRuntime {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            boot_instant: Instant::now(),
            inner: Mutex::new(NativeCgroupRuntimeInner::default()),
        })
    }

    pub fn now_usec(&self) -> u64 {
        u64::try_from(self.boot_instant.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// Synchronize cgroup policies and live PID memberships from `LocalProcessTable` while
    /// preserving outstanding per-period quota consumption and accumulated `cpu.stat`.
    pub fn sync_from_table(&self, tbl: &LocalProcessTable) {
        let now_usec = self.now_usec();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.path_ids.clear();
        let cgroups = tbl.cgroups();
        for path in cgroups.all_paths() {
            if let Some(g) = cgroups.get(&path) {
                inner.path_ids.insert(path.clone(), g.id);
                let nodes = cgroups.ancestors_sched_nodes(&path);
                if let Some(leaf) = nodes.into_iter().last() {
                    inner.sched.sync_cgroup(leaf, now_usec);
                }
            }
        }
        let live_ids = cgroups.live_ids();
        inner.sched.prune_except(&live_ids);

        inner.pid_ancestors.clear();
        for pid in tbl.all_pids() {
            if let Some(proc) = tbl.proc(pid)
                && proc.state != abi::ProcState::Zombie
            {
                let nodes = cgroups.ancestors_sched_nodes(&proc.cgroup);
                for tid in tbl.live_tids(pid) {
                    inner.pid_ancestors.insert(tid, nodes.clone());
                }
            }
        }
    }

    /// Request the next bounded CPU execution slice for `pid`.
    pub fn request_slice(&self, pid: u32, quantum_usec: u64) -> (SliceDecision, u64) {
        let now_usec = self.now_usec();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(nodes) = inner.pid_ancestors.get(&pid).cloned() else {
            return (
                SliceDecision::Granted {
                    slice_usec: quantum_usec,
                    period_gen: 0,
                },
                now_usec,
            );
        };
        let decision = inner.sched.request_slice(&nodes, pid, now_usec, quantum_usec);
        (decision, now_usec)
    }

    /// Account executed `(user_usec, system_usec)` for `pid` and reconcile unused slice budget.
    pub fn account_execution(
        &self,
        pid: u32,
        user_usec: u64,
        system_usec: u64,
        reserved_slice_usec: u64,
    ) {
        let now_usec = self.now_usec();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(ids) = inner
            .pid_ancestors
            .get(&pid)
            .map(|nodes| nodes.iter().map(|n| n.id).collect::<Vec<_>>())
        else {
            return;
        };
        inner.sched.account_execution_for_pid(
            pid,
            &ids,
            user_usec,
            system_usec,
            reserved_slice_usec,
            now_usec,
        );
    }

    /// Mark `pid` runnable or parked/sleeping in the hierarchical CPU scheduler so sleeping or
    /// frozen siblings never starve active peers under `cpu.weight`.
    pub fn set_task_active(&self, pid: u32, active: bool) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<CgroupId> = inner
            .pid_ancestors
            .get(&pid)
            .map(|nodes| nodes.iter().map(|n| n.id).collect())
            .unwrap_or_default();
        inner.sched.set_task_active(&ids, pid, active);
    }

    pub fn remove_pid(&self, pid: u32) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.pid_ancestors.remove(&pid);
        inner.sched.remove_task(pid);
    }

    pub fn cpu_stat_for_path(&self, path: &str) -> Option<CpuStat> {
        let now_usec = self.now_usec();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let id = *inner.path_ids.get(path)?;
        Some(inner.sched.cpu_stat(id, now_usec))
    }

    /// Copy live `cpu.stat` counters into `LocalProcessTable` for `CgroupFs` / `Call::CgroupStat`.
    pub fn sync_stats_into_table(&self, tbl: &mut LocalProcessTable) {
        let now_usec = self.now_usec();
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let snapshots: Vec<(String, CpuStat)> = inner
            .path_ids
            .iter()
            .map(|(path, &id)| (path.clone(), inner.sched.cpu_stat(id, now_usec)))
            .collect();
        drop(inner);
        for (path, st) in snapshots {
            if let Ok(norm) = os_kernel::local_cgroups::normalize_cgroup_path(&path)
                && let Some(existing) = tbl.cgroups().get(&norm).map(|g| g.cpu_stat)
            {
                let merged = CpuStat {
                    usage_usec: existing.usage_usec.max(st.usage_usec),
                    user_usec: existing.user_usec.max(st.user_usec),
                    system_usec: existing.system_usec.max(st.system_usec),
                    nr_periods: existing.nr_periods.max(st.nr_periods),
                    nr_throttled: existing.nr_throttled.max(st.nr_throttled),
                    throttled_usec: existing.throttled_usec.max(st.throttled_usec),
                };
                tbl.set_cgroup_cpu_stat(&norm, merged);
            }
        }
    }
}

/// RAII guard incrementing `SignalControl::host_critical_depth` while a guest thread executes a
/// non-preemptible host/kernel/VFS critical section so `cgroup.freeze` / CPU throttling never
/// parks while holding host locks.
pub struct HostCriticalGuard<'a> {
    ctrl: &'a SignalControl,
}

impl Drop for HostCriticalGuard<'_> {
    fn drop(&mut self) {
        self.ctrl.host_critical_depth.fetch_sub(1, Ordering::Release);
    }
}

/// Shared signal & cgroup execution control block between Kernel Actor and Guest Thread.
pub struct SignalControl {
    /// Bit 0x100 => force killed (`killed_sig = word & 0xff`).
    /// Value 1 => stopped by job-control signal (`SIGSTOP`/`SIGTSTP`/`SIGTTIN`/`SIGTTOU`).
    /// Value 0 => running.
    state: AtomicU32,
    pub stop_cause: AtomicU32,
    pub pending: AtomicU32,
    pub mask: AtomicU32,
    pub ignored: AtomicU32,
    pub caught: AtomicU32,
    freeze_requested: AtomicBool,
    freeze_gen: AtomicU64,
    freeze_acked_gen: AtomicU64,
    freeze_parked: AtomicBool,
    host_critical_depth: AtomicU32,
    cgroup_rt: OnceLock<Arc<NativeCgroupRuntime>>,
    lock: Mutex<u64>,
    cv: Condvar,
}

pub const CTRL_STOPPED: u32 = 1;
pub const CTRL_KILLED: u32 = 0x100;

impl SignalControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: AtomicU32::new(0),
            stop_cause: AtomicU32::new(19),
            pending: AtomicU32::new(0),
            mask: AtomicU32::new(0),
            ignored: AtomicU32::new(0),
            caught: AtomicU32::new(0),
            freeze_requested: AtomicBool::new(false),
            freeze_gen: AtomicU64::new(0),
            freeze_acked_gen: AtomicU64::new(0),
            freeze_parked: AtomicBool::new(false),
            host_critical_depth: AtomicU32::new(0),
            cgroup_rt: OnceLock::new(),
            lock: Mutex::new(0),
            cv: Condvar::new(),
        })
    }

    pub fn bind_cgroup_runtime(&self, rt: Arc<NativeCgroupRuntime>) {
        let _ = self.cgroup_rt.set(rt);
    }

    pub fn cgroup_runtime(&self) -> Option<&Arc<NativeCgroupRuntime>> {
        self.cgroup_rt.get()
    }

    pub fn set_freeze(&self, frozen: bool, freeze_gen: u64) {
        self.freeze_gen.store(freeze_gen, Ordering::SeqCst);
        self.freeze_requested.store(frozen, Ordering::SeqCst);
        if !frozen {
            self.freeze_parked.store(false, Ordering::SeqCst);
            self.freeze_acked_gen.store(freeze_gen, Ordering::SeqCst);
        }
        self.wake();
    }

    pub fn is_freeze_requested(&self) -> bool {
        self.freeze_requested.load(Ordering::SeqCst)
    }

    pub fn freeze_gen(&self) -> u64 {
        self.freeze_gen.load(Ordering::SeqCst)
    }

    pub fn mark_freeze_parked(&self, parked: bool, ack_gen: u64) {
        self.freeze_acked_gen.store(ack_gen, Ordering::SeqCst);
        self.freeze_parked.store(parked, Ordering::SeqCst);
    }

    pub fn is_freeze_parked(&self) -> bool {
        self.freeze_parked.load(Ordering::SeqCst)
    }

    pub fn freeze_acked_gen(&self) -> u64 {
        self.freeze_acked_gen.load(Ordering::SeqCst)
    }

    pub fn enter_host_critical(&self) -> HostCriticalGuard<'_> {
        self.host_critical_depth.fetch_add(1, Ordering::Acquire);
        HostCriticalGuard { ctrl: self }
    }

    pub fn in_host_critical(&self) -> bool {
        self.host_critical_depth.load(Ordering::Acquire) > 0
    }

    pub fn notify_sched_change(&self) {
        self.wake();
    }

    pub fn wake(&self) {
        let mut g = self.lock.lock().unwrap();
        *g = g.wrapping_add(1);
        self.cv.notify_all();
    }

    pub fn wait_timeout(&self, dur: Duration) {
        let g = self.lock.lock().unwrap();
        let _ = self.cv.wait_timeout(g, dur);
    }

    pub fn mark_killed(&self, sig: u8) {
        self.kill(sig);
    }

    fn kill(&self, sig: u8) {
        let _ = self
            .state
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
                (old & CTRL_KILLED == 0).then_some(CTRL_KILLED | u32::from(sig))
            });
        self.wake();
    }

    pub fn try_stop(&self, sig: u8) -> bool {
        self.stop_cause.store(u32::from(sig), Ordering::SeqCst);
        let stopped = self
            .state
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |old| {
                (old & CTRL_KILLED == 0).then_some(CTRL_STOPPED)
            })
            .is_ok();
        self.wake();
        stopped
    }

    fn resume(&self) {
        let _ = self
            .state
            .compare_exchange(CTRL_STOPPED, 0, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// Deliver a signal from the kernel to this process.
    pub fn deliver(&self, sig: u8) {
        if sig == 0 || sig >= 32 {
            return;
        }
        let b = bit(sig);
        match sig {
            9 => self.kill(sig),
            19 => {
                self.try_stop(sig);
            }
            18 => {
                // SIGCONT resumes stopped process and discards pending stop signals.
                let stop_bits = bit(19) | bit(20) | bit(21) | bit(22);
                self.pending.fetch_and(!stop_bits, Ordering::SeqCst);
                self.resume();
                if (self.ignored.load(Ordering::SeqCst) & b) == 0 {
                    self.pending.fetch_or(b, Ordering::SeqCst);
                }
                self.wake();
            }
            _ => {
                if (self.ignored.load(Ordering::SeqCst) & b) == 0 {
                    self.pending.fetch_or(b, Ordering::SeqCst);
                    self.wake();
                }
            }
        }
    }

    pub fn killed_signal(&self) -> Option<u8> {
        let w = self.state.load(Ordering::SeqCst);
        if (w & CTRL_KILLED) != 0 {
            Some((w & 0xff) as u8)
        } else {
            None
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.state.load(Ordering::SeqCst) == CTRL_STOPPED
    }
}

/// Thread-owned signal table coupled to the shared `SignalControl`.
pub struct ProcessSignals {
    pub ctrl: Arc<SignalControl>,
    pub actions: [SigAction; 32],
    pub callback: Option<String>,
    pub delivered_count: u64,
}

impl ProcessSignals {
    pub fn new(ctrl: Arc<SignalControl>, snapshot: Option<SignalSnapshot>, is_exec: bool) -> Self {
        let mut this = Self {
            ctrl,
            actions: [SigAction::default(); 32],
            callback: None,
            delivered_count: 0,
        };
        if let Some(snap) = snapshot {
            this.actions = snap.actions;
            this.callback = snap.callback;
            this.set_mask(snap.mask);
            if is_exec {
                this.on_exec();
            }
        }
        this.publish();
        this
    }

    pub fn publish(&self) {
        let mut ignored = 0u32;
        let mut caught = 0u32;
        for n in 1u8..32 {
            match self.actions[n as usize].kind {
                SIG_IGN => ignored |= bit(n),
                SIG_CATCH => caught |= bit(n),
                _ => {}
            }
        }
        self.ctrl.ignored.store(ignored, Ordering::SeqCst);
        self.ctrl.caught.store(caught, Ordering::SeqCst);
    }

    pub fn mask(&self) -> u32 {
        self.ctrl.mask.load(Ordering::SeqCst)
    }

    pub fn set_mask(&self, value: u32) {
        self.ctrl
            .mask
            .store(value & 0x7fff_ffff & !UNMASKABLE, Ordering::SeqCst);
    }

    pub fn pending_blocked(&self) -> u32 {
        self.ctrl.pending.load(Ordering::SeqCst) & self.mask()
    }

    pub fn action(&mut self, n: u32, kind: i32, mask: u32, flags: u32) -> i32 {
        if !is_valid_signal(n) || !(-1..=2).contains(&kind) {
            return -(crate::errno::WASI_EINVAL as i32);
        }
        if kind == -1 {
            return self.actions[n as usize].kind;
        }
        let b = bit(n as u8);
        if (UNMASKABLE & b) != 0 || (flags & !(SA_RESTART | SA_NODEFER | SA_RESETHAND)) != 0 {
            return -(crate::errno::WASI_EINVAL as i32);
        }
        self.actions[n as usize] = SigAction {
            kind,
            mask: mask & !UNMASKABLE,
            flags,
        };
        if kind == SIG_IGN {
            self.ctrl.pending.fetch_and(!b, Ordering::SeqCst);
        }
        self.publish();
        0
    }

    pub fn queue(&self, n: u32) -> u32 {
        if !is_valid_signal(n) {
            return crate::errno::WASI_EINVAL;
        }
        self.ctrl.deliver(n as u8);
        0
    }

    pub fn take(&self) -> Option<(u8, SigAction)> {
        loop {
            let pend = self.ctrl.pending.load(Ordering::SeqCst);
            let ready = pend & !self.mask();
            if ready == 0 {
                return None;
            }
            let lowest_bit = ready.isolate_lowest_one();
            let sig = (lowest_bit.trailing_zeros() + 1) as u8;
            let prev = self.ctrl.pending.fetch_and(!lowest_bit, Ordering::SeqCst);
            if (prev & lowest_bit) != 0 {
                return Some((sig, self.actions[sig as usize]));
            }
        }
    }

    pub fn snapshot(&self) -> SignalSnapshot {
        SignalSnapshot {
            actions: self.actions,
            mask: self.mask(),
            callback: self.callback.clone(),
        }
    }

    pub fn on_exec(&mut self) {
        self.callback = None;
        for action in &mut self.actions {
            if action.kind != SIG_IGN {
                *action = SigAction::default();
            }
        }
        self.publish();
    }

    pub fn is_suppressed(&self, sig: u8) -> bool {
        if sig == 0 || sig >= 32 {
            return false;
        }
        self.actions[sig as usize].kind == SIG_IGN || (self.mask() & bit(sig)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_mask_and_unmaskable_sigkill() {
        let ctrl = SignalControl::new();
        let mut sigs = ProcessSignals::new(Arc::clone(&ctrl), None, true);
        sigs.action(10, SIG_CATCH, 0, 0); // SIGUSR1
        sigs.set_mask(bit(10) | bit(9)); // SIGKILL bit must be stripped
        assert_eq!(sigs.mask() & bit(9), 0, "SIGKILL cannot be masked");
        ctrl.deliver(10);
        assert!(sigs.take().is_none(), "masked SIGUSR1 must remain pending");
        sigs.set_mask(0);
        let (sig, act) = sigs.take().expect("unmasked SIGUSR1 must be delivered");
        assert_eq!(sig, 10);
        assert_eq!(act.kind, SIG_CATCH);
        ctrl.deliver(9);
        assert_eq!(ctrl.killed_signal(), Some(9));
    }
}

#[test]
fn kill_is_irreversible_during_job_control_races() {
    let ctrl = SignalControl::new();
    std::thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..1000 {
                ctrl.deliver(19);
                ctrl.deliver(18);
            }
        });
        s.spawn(|| {
            for _ in 0..1000 {
                ctrl.try_stop(20);
            }
        });
        ctrl.deliver(9);
    });
    assert!(!ctrl.try_stop(21));
    assert_eq!(ctrl.killed_signal(), Some(9));
}
