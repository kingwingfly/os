#![forbid(unsafe_code)]
//! Multi-thread `TGID`/`TID` task table (`TaskTable`) integrated with `LocalProcessTable`
//! and cgroup v2 (`pids.max` per task/thread, `memory.max` once per TGID, multi-thread signals,
//! `exit_group`, `clear_child_tid`, and generation-safe address spaces) (Phase 2 Priority 3).

use abi::{Errno, PendingSignal, SIGKILL, SIGSTOP};
use std::collections::{BTreeMap, BTreeSet};

/// Execution lifecycle state of an individual thread (`TaskEntry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    Running,
    Sleeping,
    Stopped,
    Frozen,
    Exiting,
    Exited,
}

/// Per-thread schedulable task entry belonging to a [`ThreadGroup`] (`TGID`).
#[derive(Clone, Debug)]
pub struct TaskEntry {
    pub tid: u32,
    pub tgid: u32,
    pub is_leader: bool,
    pub state: TaskState,
    pub signal_mask: u32,
    pub pending_signals: Vec<PendingSignal>,
    /// Optional guest linear memory address cleared (`*addr = 0`) + futex-woken on thread exit.
    pub clear_child_tid: Option<u32>,
    pub tls_base: u32,
    pub stack_ptr: u32,
    /// Last cgroup freeze generation acknowledged by this thread at a safe point.
    pub freeze_ack_gen: u64,
    /// True while this thread is parked acknowledging its cgroup's effective freeze.
    pub frozen_parked: bool,
    /// Nesting depth inside host/kernel/VFS critical sections; MUST be 0 before freeze parking.
    pub host_critical_depth: u32,
    pub exit_code: Option<i32>,
}

/// Shared process/thread-group identity (`TGID`) owning one linear address space generation.
#[derive(Clone, Debug)]
pub struct ThreadGroup {
    pub tgid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub live_tids: BTreeSet<u32>,
    pub exiting_group: bool,
    pub group_exit_code: Option<i32>,
    pub group_exit_signal: Option<u8>,
}

/// Result returned when an individual thread exits via `thread_exit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadExitOutcome {
    pub tgid: u32,
    pub tid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub clear_child_tid: Option<u32>,
    pub was_last_thread: bool,
    pub group_exit_code: i32,
    pub group_exit_signal: Option<u8>,
}

/// Result returned when a thread initiates `exit_group(code)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitGroupOutcome {
    pub tgid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    /// Live sibling TIDs (excluding the caller, if specified) that must be interrupted/terminated.
    pub sibling_tids: Vec<u32>,
    pub code: i32,
    pub signal: Option<u8>,
}

/// Routing decision for multi-thread POSIX signal delivery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignalRoute {
    /// Fatal signal terminating the entire thread group (all live TIDs must unwind).
    FatalGroup {
        tgid: u32,
        tids: Vec<u32>,
        signal: u8,
    },
    /// Directed or selected delivery to one specific live TID.
    DeliveredToTid { tgid: u32, tid: u32, signal: u8 },
    /// Process-directed signal remained group-pending because every live thread currently masks it.
    QueuedOnGroup { tgid: u32, signal: u8 },
}

const UNMASKABLE_BITS: u32 = (1u32 << (SIGKILL - 1)) | (1u32 << (SIGSTOP - 1));

const fn sig_bit(sig: u8) -> u32 {
    if sig == 0 || sig >= 32 {
        0
    } else {
        1u32 << (sig - 1)
    }
}

/// Portable multi-thread `TGID`/`TID` task table.
#[derive(Clone, Debug, Default)]
pub struct TaskTable {
    next_addr_space_id: u64,
    groups: BTreeMap<u32, ThreadGroup>,
    tasks: BTreeMap<u32, TaskEntry>,
}

impl TaskTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a newly created process (`tgid`) with its initial main thread (`tid == tgid`)
    /// and a fresh `(addr_space_id, addr_space_gen = 1)`.
    pub fn register_process(&mut self, tgid: u32) -> (u64, u64) {
        self.next_addr_space_id = self.next_addr_space_id.saturating_add(1).max(1);
        let addr_space_id = self.next_addr_space_id;
        let addr_space_gen = 1u64;
        let mut live_tids = BTreeSet::new();
        live_tids.insert(tgid);
        self.groups.insert(
            tgid,
            ThreadGroup {
                tgid,
                addr_space_id,
                addr_space_gen,
                live_tids,
                exiting_group: false,
                group_exit_code: None,
                group_exit_signal: None,
            },
        );
        self.tasks.insert(
            tgid,
            TaskEntry {
                tid: tgid,
                tgid,
                is_leader: true,
                state: TaskState::Running,
                signal_mask: 0,
                pending_signals: Vec::new(),
                clear_child_tid: None,
                tls_base: 0,
                stack_ptr: 0,
                freeze_ack_gen: 0,
                frozen_parked: false,
                host_critical_depth: 0,
                exit_code: None,
            },
        );
        (addr_space_id, addr_space_gen)
    }

    /// Remove a reaped/terminated process and all of its task entries, invalidating its
    /// `(addr_space_id, addr_space_gen)` so any stale async completions discard cleanly.
    pub fn remove_process(&mut self, tgid: u32) -> Option<(u64, u64)> {
        let group = self.groups.remove(&tgid)?;
        for tid in &group.live_tids {
            self.tasks.remove(tid);
        }
        self.tasks.retain(|_, t| t.tgid != tgid);
        Some((group.addr_space_id, group.addr_space_gen))
    }

    /// Validate and advance address-space generation on `execve`.
    ///
    /// Rejects multi-threaded `execve` cleanly with `EAGAIN` per MVP rules.
    pub fn on_exec(&mut self, tgid: u32) -> Result<(u64, u64), Errno> {
        let group = self.groups.get_mut(&tgid).ok_or(Errno::ESRCH)?;
        if group.live_tids.len() > 1 {
            return Err(Errno::EAGAIN);
        }
        group.addr_space_gen = group.addr_space_gen.saturating_add(1).max(1);
        group.exiting_group = false;
        group.group_exit_code = None;
        group.group_exit_signal = None;
        Ok((group.addr_space_id, group.addr_space_gen))
    }

    /// Register a new worker thread `tid` inside existing thread group `tgid`.
    ///
    /// Fails with `ESRCH` if `tgid` is missing or already in `exit_group`, or `EEXIST` if `tid`
    /// is already live.
    pub fn spawn_thread(
        &mut self,
        tgid: u32,
        tid: u32,
        clear_child_tid: Option<u32>,
        tls_base: u32,
        stack_ptr: u32,
        initial_signal_mask: u32,
    ) -> Result<(TaskEntry, u64, u64), Errno> {
        if tid == 0 || self.tasks.contains_key(&tid) || self.groups.contains_key(&tid) {
            return Err(Errno::EEXIST);
        }
        let group = self.groups.get_mut(&tgid).ok_or(Errno::ESRCH)?;
        if group.exiting_group || group.live_tids.is_empty() {
            return Err(Errno::ESRCH);
        }
        let entry = TaskEntry {
            tid,
            tgid,
            is_leader: false,
            state: TaskState::Running,
            signal_mask: initial_signal_mask & !UNMASKABLE_BITS,
            pending_signals: Vec::new(),
            clear_child_tid,
            tls_base,
            stack_ptr,
            freeze_ack_gen: 0,
            frozen_parked: false,
            host_critical_depth: 0,
            exit_code: None,
        };
        group.live_tids.insert(tid);
        let pair = (group.addr_space_id, group.addr_space_gen);
        self.tasks.insert(tid, entry.clone());
        Ok((entry, pair.0, pair.1))
    }

    /// Exit a single thread (`tid`), tearing down only that task unless it is the last live thread
    /// in the group.
    pub fn thread_exit(&mut self, tid: u32, code: i32) -> Result<ThreadExitOutcome, Errno> {
        let mut task = self.tasks.remove(&tid).ok_or(Errno::ESRCH)?;
        task.state = TaskState::Exited;
        task.exit_code = Some(code);
        let group = self.groups.get_mut(&task.tgid).ok_or(Errno::ESRCH)?;
        group.live_tids.remove(&tid);
        let was_last = group.live_tids.is_empty();
        let group_exit_code = group.group_exit_code.unwrap_or(code);
        let group_exit_signal = group.group_exit_signal;
        if was_last {
            // Bump generation immediately so any lagging async completions see a stale space.
            group.addr_space_gen = group.addr_space_gen.saturating_add(1);
        }
        Ok(ThreadExitOutcome {
            tgid: task.tgid,
            tid,
            addr_space_id: group.addr_space_id,
            addr_space_gen: group.addr_space_gen,
            clear_child_tid: task.clear_child_tid,
            was_last_thread: was_last,
            group_exit_code,
            group_exit_signal,
        })
    }

    /// Initiate process-wide `exit_group(code)`: blocks all new thread spawns, records the first
    /// exit status, and returns all live sibling TIDs that must be interrupted/terminated.
    pub fn exit_group(
        &mut self,
        tgid: u32,
        caller_tid: Option<u32>,
        code: i32,
        signal: Option<u8>,
    ) -> Result<ExitGroupOutcome, Errno> {
        let group = self.groups.get_mut(&tgid).ok_or(Errno::ESRCH)?;
        if !group.exiting_group {
            group.exiting_group = true;
            group.group_exit_code = Some(code);
            group.group_exit_signal = signal;
        }
        let siblings: Vec<u32> = group
            .live_tids
            .iter()
            .copied()
            .filter(|&t| Some(t) != caller_tid)
            .collect();
        for &t in &siblings {
            if let Some(task) = self.tasks.get_mut(&t) {
                task.state = TaskState::Exiting;
            }
        }
        Ok(ExitGroupOutcome {
            tgid,
            addr_space_id: group.addr_space_id,
            addr_space_gen: group.addr_space_gen,
            sibling_tids: siblings,
            code: group.group_exit_code.unwrap_or(code),
            signal: group.group_exit_signal,
        })
    }

    /// Send a thread-directed signal (`tgkill(tgid, tid, signal)`).
    pub fn tgkill(
        &mut self,
        tgid: u32,
        tid: u32,
        signal: u8,
        fatal_default: bool,
        seq: u64,
    ) -> Result<SignalRoute, Errno> {
        if signal == 0 || signal >= 32 {
            return Err(Errno::EINVAL);
        }
        let group = self.groups.get(&tgid).ok_or(Errno::ESRCH)?;
        if !group.live_tids.contains(&tid) {
            return Err(Errno::ESRCH);
        }
        if signal == SIGKILL || fatal_default {
            let tids: Vec<u32> = group.live_tids.iter().copied().collect();
            return Ok(SignalRoute::FatalGroup { tgid, tids, signal });
        }
        let task = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        if !task.pending_signals.iter().any(|s| s.signal == signal) {
            task.pending_signals.push(PendingSignal {
                signal,
                sequence: seq,
            });
        }
        Ok(SignalRoute::DeliveredToTid { tgid, tid, signal })
    }

    /// Route a process-directed signal to either the entire group (if fatal) or one unmasked live
    /// thread atomically (leaving it group-pending if every live thread currently masks it).
    pub fn route_process_signal(
        &mut self,
        tgid: u32,
        signal: u8,
        fatal_default: bool,
        seq: u64,
    ) -> Result<SignalRoute, Errno> {
        if signal == 0 || signal >= 32 {
            return Err(Errno::EINVAL);
        }
        let group = self.groups.get(&tgid).ok_or(Errno::ESRCH)?;
        if group.live_tids.is_empty() {
            return Err(Errno::ESRCH);
        }
        if signal == SIGKILL || fatal_default {
            let tids: Vec<u32> = group.live_tids.iter().copied().collect();
            return Ok(SignalRoute::FatalGroup { tgid, tids, signal });
        }
        let b = sig_bit(signal);
        let chosen_tid = group.live_tids.iter().copied().find(|tid| {
            self.tasks
                .get(tid)
                .is_some_and(|t| (t.signal_mask & b) == 0)
        });
        if let Some(tid) = chosen_tid {
            if let Some(task) = self.tasks.get_mut(&tid)
                && !task.pending_signals.iter().any(|s| s.signal == signal)
            {
                task.pending_signals.push(PendingSignal {
                    signal,
                    sequence: seq,
                });
            }
            Ok(SignalRoute::DeliveredToTid { tgid, tid, signal })
        } else {
            Ok(SignalRoute::QueuedOnGroup { tgid, signal })
        }
    }

    /// Update per-thread signal mask (unmaskable `SIGKILL`/`SIGSTOP` bits are stripped).
    pub fn set_signal_mask(&mut self, tid: u32, mask: u32) -> Result<(), Errno> {
        let task = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        task.signal_mask = mask & !UNMASKABLE_BITS;
        Ok(())
    }

    /// Enter/exit host critical section on a specific thread (anti-deadlock freeze guard).
    pub fn enter_host_critical(&mut self, tid: u32) -> Result<u32, Errno> {
        let task = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        task.host_critical_depth = task.host_critical_depth.saturating_add(1);
        Ok(task.host_critical_depth)
    }

    pub fn exit_host_critical(&mut self, tid: u32) -> Result<u32, Errno> {
        let task = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        task.host_critical_depth = task.host_critical_depth.saturating_sub(1);
        Ok(task.host_critical_depth)
    }

    /// Record thread-level freeze acknowledgement; fails with `EBUSY` if inside a host critical section.
    pub fn ack_freeze(&mut self, tid: u32, freeze_gen: u64, parked: bool) -> Result<u32, Errno> {
        let task = self.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        if parked && task.host_critical_depth > 0 {
            return Err(Errno::EBUSY);
        }
        task.frozen_parked = parked;
        if freeze_gen >= task.freeze_ack_gen {
            task.freeze_ack_gen = freeze_gen;
        }
        if parked {
            task.state = TaskState::Frozen;
        } else if task.state == TaskState::Frozen {
            task.state = TaskState::Running;
        }
        Ok(task.tgid)
    }

    /// True iff EVERY live thread in `tgid` has acknowledged `freeze_gen >= req_gen` and is parked.
    pub fn all_threads_frozen_acked(&self, tgid: u32, req_gen: u64) -> bool {
        let Some(group) = self.groups.get(&tgid) else {
            return true;
        };
        group.live_tids.iter().all(|tid| {
            self.tasks
                .get(tid)
                .is_some_and(|t| t.frozen_parked && t.freeze_ack_gen >= req_gen)
        })
    }

    /// Propagate a cgroup freeze/thaw transition across all live threads in `tgid`, preserving
    /// already-parked threads' quiescence across nested parent freezes.
    pub fn apply_group_freeze_state(
        &mut self,
        tgid: u32,
        eff_frozen: bool,
        freeze_gen: u64,
        force_unpark: bool,
    ) {
        let Some(tids) = self
            .groups
            .get(&tgid)
            .map(|g| g.live_tids.iter().copied().collect::<Vec<_>>())
        else {
            return;
        };
        for tid in tids {
            if let Some(t) = self.tasks.get_mut(&tid) {
                if !eff_frozen {
                    t.frozen_parked = false;
                    t.freeze_ack_gen = freeze_gen;
                    if t.state == TaskState::Frozen {
                        t.state = TaskState::Running;
                    }
                } else if force_unpark {
                    t.frozen_parked = false;
                } else if t.frozen_parked {
                    t.freeze_ack_gen = t.freeze_ack_gen.max(freeze_gen);
                } else if t.freeze_ack_gen < freeze_gen {
                    t.frozen_parked = false;
                }
            }
        }
    }

    pub fn thread_group(&self, tgid: u32) -> Option<&ThreadGroup> {
        self.groups.get(&tgid)
    }

    pub fn task(&self, tid: u32) -> Option<&TaskEntry> {
        self.tasks.get(&tid)
    }

    pub fn tid_to_tgid(&self, tid: u32) -> Option<u32> {
        self.tasks.get(&tid).map(|t| t.tgid)
    }

    pub fn tid_in_use(&self, id: u32) -> bool {
        self.tasks.contains_key(&id) || self.groups.contains_key(&id)
    }

    pub fn live_tids(&self, tgid: u32) -> Vec<u32> {
        self.groups
            .get(&tgid)
            .map(|g| g.live_tids.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn live_thread_count(&self, tgid: u32) -> usize {
        self.groups.get(&tgid).map_or(0, |g| g.live_tids.len())
    }

    /// Number of additional non-leader live threads belonging to `tgid` (`live_tids.len() - 1`).
    pub fn extra_thread_count(&self, tgid: u32) -> usize {
        self.live_thread_count(tgid).saturating_sub(1)
    }

    /// Total number of live tasks (main + worker threads) across all thread groups.
    pub fn total_live_tasks(&self) -> usize {
        self.tasks.len()
    }

    pub fn addr_space(&self, tgid: u32) -> Option<(u64, u64)> {
        self.groups
            .get(&tgid)
            .map(|g| (g.addr_space_id, g.addr_space_gen))
    }

    /// True iff `tgid` is still alive and holds exact `(addr_space_id, addr_space_gen)`.
    pub fn is_addr_space_live(&self, tgid: u32, addr_space_id: u64, addr_space_gen: u64) -> bool {
        self.groups.get(&tgid).is_some_and(|g| {
            !g.live_tids.is_empty()
                && g.addr_space_id == addr_space_id
                && g.addr_space_gen == addr_space_gen
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_table_lifecycle_signals_exec_and_exit_group() {
        let mut tt = TaskTable::new();
        let (as_id, as_gen) = tt.register_process(10);
        assert!(tt.is_addr_space_live(10, as_id, as_gen));
        assert_eq!(tt.live_tids(10), vec![10]);

        // Spawn two worker threads.
        let (t1, id1, gen1) = tt.spawn_thread(10, 11, Some(0x4000), 0x1000, 0x2000, 0).unwrap();
        assert_eq!((t1.tgid, t1.tid, id1, gen1), (10, 11, as_id, as_gen));
        let (_, _, _) = tt.spawn_thread(10, 12, None, 0x1100, 0x2100, 0).unwrap();
        assert_eq!(tt.live_tids(10), vec![10, 11, 12]);
        assert_eq!(tt.total_live_tasks(), 3);

        // Multi-threaded execve must fail with EAGAIN.
        assert_eq!(tt.on_exec(10), Err(Errno::EAGAIN));

        // Mask SIGUSR1 (10) on leader 10 -> process signal routes to unmasked worker 11!
        tt.set_signal_mask(10, sig_bit(10)).unwrap();
        let routed = tt.route_process_signal(10, 10, false, 1).unwrap();
        assert_eq!(
            routed,
            SignalRoute::DeliveredToTid {
                tgid: 10,
                tid: 11,
                signal: 10
            }
        );

        // Thread-directed tgkill targets exact tid 12.
        assert_eq!(
            tt.tgkill(10, 12, 12, false, 2).unwrap(),
            SignalRoute::DeliveredToTid {
                tgid: 10,
                tid: 12,
                signal: 12
            }
        );
        // Wrong tgid returns ESRCH.
        assert_eq!(tt.tgkill(99, 12, 12, false, 3), Err(Errno::ESRCH));

        // Freeze requires ALL live threads to ack.
        tt.ack_freeze(10, 5, true).unwrap();
        tt.ack_freeze(11, 5, true).unwrap();
        assert!(!tt.all_threads_frozen_acked(10, 5));
        tt.ack_freeze(12, 5, true).unwrap();
        assert!(tt.all_threads_frozen_acked(10, 5));

        // Worker 11 exits alone -> clear_child_tid returned, group stays live.
        let out11 = tt.thread_exit(11, 0).unwrap();
        assert_eq!(out11.clear_child_tid, Some(0x4000));
        assert!(!out11.was_last_thread);
        assert_eq!(tt.live_tids(10), vec![10, 12]);

        // exit_group from tid 10 blocks new spawns and lists sibling 12.
        let eg = tt.exit_group(10, Some(10), 42, None).unwrap();
        assert_eq!(eg.sibling_tids, vec![12]);
        assert_eq!(eg.code, 42);
        assert_eq!(tt.spawn_thread(10, 13, None, 0, 0, 0).unwrap_err(), Errno::ESRCH);

        // Last threads exit -> generation invalidated!
        assert!(!tt.thread_exit(12, 0).unwrap().was_last_thread);
        let last = tt.thread_exit(10, 0).unwrap();
        assert!(last.was_last_thread);
        assert_eq!(last.group_exit_code, 42);
        assert!(!tt.is_addr_space_live(10, as_id, as_gen));
    }
}
