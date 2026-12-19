//! Portable, zero-DOM, zero-`wasm-bindgen` instance-local process table (`LocalProcessTable`).
//!
//! Each OS instance (browser tab/client-kernel or `os-native` process) owns its own PID namespace,
//! process groups, sessions, controlling terminal metadata, signals, waitpid/reaping, subreapers,
//! local cgroup v2 policies, and local login-scope fences (`docs/architecture/contract.md` §2.1,
//! §2.3, §2.4, §7).
//!
//! Remote credentials (`RemoteCredRef`) are explicit, optional, and monotonically attenuated:
//! - Booting PID 1, `fork`, `exit`, `waitpid`, `kill`, `setsid`, `setpgid`, `prctl`, `cgroup_*`,
//!   and `/proc/*` rendering require **zero** outbound network RPCs.
//! - Dropping local privilege via `set_cred` clears any ambient `RemoteCredRef` unless an explicit
//!   lower-identity remote credential is passed, returning any token whose last live local holder
//!   just dropped it so the host revokes it immediately over `ServiceAuth v2`.
use crate::cgroup_accounting::{
    CgroupEffectBatch, CgroupId, CpuStat, FreezeTransition, IoDirection, IoPaceDecision,
    IoPolicyChange, IoStat, LocalIoPacer, MemoryEvents, OomKillEvent, PidsEvents,
};
use crate::local_cgroups::{
    CgroupSetEffect, CgroupTable, align_memory, ancestors, normalize_cgroup_path,
    runtime_enforces_memory,
};
use crate::registry::{in_subtree, may_manage_process};
use crate::scheduler::{CgroupSchedNode, CgroupScheduler, SliceDecision};
use crate::task_table::{ExitGroupOutcome, SignalRoute, TaskEntry, TaskTable, ThreadExitOutcome};
use crate::watch::{IN_DELETE_SELF, IN_MODIFY, LocalWatchTable};
use abi::auth_v2::RemoteScope;
use abi::contract::InstanceIdentity;
use abi::{
    CgroupLifetime, Errno, Error, PendingSignal, Placement, Proc, ProcState, SIGCHLD, SIGCONT,
    SIGHUP, SIGKILL, SIGSTOP, SIGTSTP, Target, exit_status, signal_status,
};
use os_core::permissions::Identity;
use os_net_policy::RemoteScopeExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const SIGTTIN: u8 = 21;
const SIGTTOU: u8 = 22;

/// Maximum concurrent processes (loading + running + stopped + zombies) in one instance.
pub const PROC_MAX: usize = abi::PROC_MAX;

/// Maximum dynamic PID before wrap-around (PID 1 is reserved for init).
pub const PID_MAX: u32 = 32_768;

/// Maximum combined argv bytes per exec.
pub const ARG_MAX: usize = 65_536;

/// Maximum combined environment bytes per exec.
pub const ENV_MAX: usize = 65_536;

/// `waitpid` option bits (Linux ABI).
pub const WNOHANG: u32 = 1;
pub const WUNTRACED: u32 = 2;
pub const WCONTINUED: u32 = 8;

/// `prctl` option numbers (Linux ABI).
pub const PR_SET_CHILD_SUBREAPER: u32 = 36;
pub const PR_GET_CHILD_SUBREAPER: u32 = 37;

/// Optional remote cloud-service credential bound to a local process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteCredRef {
    pub token: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub instance_id: String,
    pub lineage: String,
    pub cloud_access: bool,
    pub scope: RemoteScope,
}

/// Complete local + optional remote credential snapshot of a process.
#[derive(Clone, Debug)]
pub struct LocalCred {
    pub identity: Identity,
    pub umask: u16,
    pub remote: Option<RemoteCredRef>,
    pub cloud_access: bool,
    /// Optional monotonic remote-scope cap (e.g. from `UnitSpec.grant.cloud_scope`).
    pub allowed_remote_scope: Option<RemoteScope>,
}

impl LocalCred {
    pub fn local_only(identity: Identity, umask: u16) -> Self {
        Self {
            identity,
            umask: umask & 0o777,
            remote: None,
            cloud_access: false,
            allowed_remote_scope: None,
        }
    }

    pub fn with_remote(identity: Identity, umask: u16, remote: RemoteCredRef) -> Self {
        let cloud_access = remote.cloud_access;
        Self {
            identity,
            umask: umask & 0o777,
            remote: Some(remote),
            cloud_access,
            allowed_remote_scope: None,
        }
    }
}

/// Monotonic intersection of two `RemoteScope` capability grants.
pub fn intersect_remote_scope(a: &RemoteScope, b: &RemoteScope) -> RemoteScope {
    a.attenuate(b)
}

/// Exclusive wait owner assigned to a process at spawn/fork time so host reaping and PID 1
/// service supervision never race for the same child's exit status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOwner {
    /// Owned by the browser/host executor (`reap_init_child`), with a short host-wait grace window
    /// before PID 1 adopts abandoned zombies.
    Host,
    /// Owned by its non-PID-1 parent process via POSIX `waitpid`.
    Parent,
    /// Owned exclusively by PID 1 (forked directly via `fork(1)` as a supervised service, or an
    /// already-zombified orphan adopted by active PID 1); NEVER reaped by `reap_init_child`.
    InitService,
}

/// Unconsumed POSIX `waitpid` state change for a child process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WaitEvent {
    Exited { status: i32, signal: Option<u8> },
    Stopped { signal: u8 },
    Continued,
}

/// One process entry inside `LocalProcessTable`.
#[derive(Clone, Debug)]
pub struct LocalProc {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub state: ProcState,
    pub cred: LocalCred,
    pub path: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub cgroup: String,
    pub ctty: Option<u32>,
    pub tty_fds: Vec<u32>,
    pub owner_host: String,
    pub login_scope: Option<String>,
    pub subreaper: bool,
    pub execed: bool,
    pub loading: bool,
    pub memory_bytes: u64,
    pub runtime_tracked: bool,
    pub exit_status: Option<i32>,
    pub exit_signal: Option<u8>,
    pub wait_event: Option<WaitEvent>,
    pub pending_signals: Vec<PendingSignal>,
    pub started: u64,
    pub started_ticks: u64,
    pub ended: u64,
    // Internal lifetime order. Several processes can share one /proc start tick.
    pub(crate) birth: u64,
    births_at_exec: u64,
    pub bootstrap_eligible: bool,
    pub wait_owner: WaitOwner,
    last_stop_seq: u64,
    reported_stop_seq: u64,
    last_cont_seq: u64,
    /// Last cgroup freeze generation acknowledged by this process at a safe (non-critical) point.
    pub freeze_ack_gen: u64,
    /// True while this process is parked acknowledging its cgroup's effective freeze.
    pub frozen_parked: bool,
    /// Nesting depth inside host/kernel/VFS critical sections; MUST be 0 before parking on freeze.
    pub host_critical_depth: u32,
}

impl LocalProc {
    /// Monotonic process lifetime order allocated at `spawn`/`fork` time (distinguishes PID reuse).
    pub fn birth(&self) -> u64 {
        self.birth
    }
}

impl LocalProc {
    pub fn comm(&self) -> String {
        self.argv
            .first()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.path)
            .rsplit('/')
            .next()
            .unwrap_or("proc")
            .to_string()
    }

    pub fn to_abi_proc(&self) -> Proc {
        let wait_status = match (self.exit_signal, self.exit_status) {
            (Some(sig), _) => signal_status(sig),
            (None, Some(code)) => exit_status(code),
            (None, None) => 0,
        };
        Proc {
            pending_signals: self.pending_signals.clone(),
            pid: self.pid,
            ppid: self.ppid,
            pgid: self.pgid,
            sid: self.sid,
            state: self.state,
            status: wait_status,
            signal: self.exit_signal,
            uid: self.cred.identity.id,
            gid: self.cred.identity.group,
            cgroup: self.cgroup.clone(),
            path: self.path.clone(),
            argv: self.argv.clone(),
            started: self.started,
            ended: self.ended,
            seat: Some(self.owner_host.clone()),
            placement: Placement {
                cluster: "local".into(),
                executor: self.owner_host.clone(),
                cgroup: self.cgroup.clone(),
            },
        }
    }

    pub fn to_snapshot(&self) -> ProcSnapshot {
        ProcSnapshot {
            pid: self.pid,
            ppid: self.ppid,
            pgid: self.pgid,
            sid: self.sid,
            uid: self.cred.identity.id,
            gid: self.cred.identity.group,
            state: self.state,
            cgroup: self.cgroup.clone(),
            comm: self.comm(),
            path: self.path.clone(),
            argv: self.argv.clone(),
            started: self.started,
            started_ticks: self.started_ticks,
            tty: self.ctty,
            tty_fds: self.tty_fds.clone(),
            login_scope: self.login_scope.clone(),
        }
    }
}

/// Input specification for spawning a new process locally.
#[derive(Clone, Debug)]
pub struct SpawnSpec {
    pub path: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub cred: LocalCred,
    pub cgroup: Option<String>,
    pub owner_host: String,
    pub login_scope: Option<String>,
    pub runtime: Option<String>,
    pub ppid: Option<u32>,
    pub pgid: Option<u32>,
    pub sid: Option<u32>,
    pub initial_state: ProcState,
}

impl SpawnSpec {
    pub fn new(path: impl Into<String>, cred: LocalCred, owner_host: impl Into<String>) -> Self {
        let path = path.into();
        Self {
            argv: vec![path.clone()],
            path,
            env: Vec::new(),
            cwd: "/".into(),
            cred,
            cgroup: None,
            owner_host: owner_host.into(),
            login_scope: None,
            runtime: Some(crate::local_cgroups::RESOURCE_CONTRACT.into()),
            ppid: None,
            pgid: None,
            sid: None,
            initial_state: ProcState::Running,
        }
    }
}

/// Input specification for replacing a process image (`execve`).
#[derive(Clone, Debug)]
pub struct ReexecSpec {
    pub path: String,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub cwd: Option<String>,
    pub runtime: Option<String>,
    pub cloud_access: bool,
    pub new_remote: Option<RemoteCredRef>,
}

/// Record of a signal queued or applied to a local process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignalDelivery {
    pub pid: u32,
    pub owner_host: String,
    pub signal: u8,
    pub sequence: u64,
    pub killed: bool,
}

/// Result of `LocalProcessTable::exit`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExitOutcome {
    pub pid: u32,
    pub ppid: u32,
    pub reaped: bool,
    /// True iff this exiting process is owned by the host reaper (`WaitOwner::Host`) rather than
    /// by its parent process (e.g. PID 1 supervising a forked service child).
    pub host_reap: bool,
    pub signals: Vec<SignalDelivery>,
    /// Remote service tokens whose last live local holder just exited; host MUST revoke via `ServiceAuth v2`.
    pub revoked_tokens: Vec<String>,
    /// Any additional processes terminated immediately (e.g., `CgroupLifetime::Process` subtree).
    pub killed_pids: Vec<u32>,
}

/// Result of `LocalProcessTable::waitpid`.
#[derive(Clone, Debug, PartialEq)]
pub enum WaitOutcome {
    Reaped(Box<Proc>),
    Event { pid: u32, status: i32 },
    Pending,
}

/// Read-only snapshot consumed by local `/proc` rendering (`ProcBridge`).
/// Live snapshot of a single cgroup v2 directory for `cgroup2` (`CgroupFs`) rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupSnapshot {
    pub id: u64,
    pub generation: u64,
    pub path: String,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub controllers: String,
    pub subtree_control: String,
    pub pids_current: u64,
    pub pids_max: Option<u32>,
    pub pids_events: PidsEvents,
    pub memory_current: u64,
    pub memory_max: Option<u64>,
    pub memory_peak: u64,
    pub memory_events: MemoryEvents,
    pub io_max: Option<String>,
    pub io_stat: IoStat,
    pub cpu_max: Option<String>,
    pub cpu_weight: u32,
    pub cpu_stat: CpuStat,
    /// Local freeze state written to `cgroup.freeze` (`0` or `1`).
    pub requested_freeze: bool,
    /// Effective acknowledged freeze state reported in `cgroup.events frozen`.
    pub frozen: bool,
    pub devices_allow: Vec<String>,
    pub devices_deny: Vec<String>,
    pub direct_pids: Vec<u32>,
    pub subtree_populated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub gid: u32,
    pub state: ProcState,
    pub cgroup: String,
    pub comm: String,
    pub path: String,
    pub argv: Vec<String>,
    pub started: u64,
    pub started_ticks: u64,
    pub tty: Option<u32>,
    pub tty_fds: Vec<u32>,
    pub login_scope: Option<String>,
}

/// Metadata returned when a new worker thread is admitted via [`LocalProcessTable::spawn_thread`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnedThreadInfo {
    pub tgid: u32,
    pub tid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub cgroup: String,
    pub frozen: bool,
    pub freeze_gen: u64,
}

/// Combined outcome of [`LocalProcessTable::thread_exit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadExitDispatch {
    pub thread: ThreadExitOutcome,
    /// Populated iff this thread was the last live thread in the group (process exited to zombie).
    pub process_exit: Option<ExitOutcome>,
}

/// Portable, instance-owned process table.
#[derive(Clone, Debug)]
pub struct LocalProcessTable {
    identity: InstanceIdentity,
    booted_at: u64,
    max_seen_now: u64,
    next_pid: u32,
    last_birth: u64,
    next_signal_seq: u64,
    procs: BTreeMap<u32, LocalProc>,
    tasks: TaskTable,
    host_wait_grace_until_ms: BTreeMap<u32, u64>,
    cgroups: CgroupTable,
    scheduler: CgroupScheduler,
    io_pacer: LocalIoPacer,
    watches: LocalWatchTable,
    closed_scopes: BTreeSet<String>,
    /// PIDs whose cached remote bearer was cleared mid-refresh (`clear_remote_for_refresh`) while
    /// retaining `cloud_access = true` (or an affirmative `NetEgress`/`Overlay` table cap), mapped
    /// to the cleared token string so session invalidation (`R6-H15`) AND mid-refresh authoritative
    /// token revocation (`R7-H18`) revoke them even while bearerless.
    refresh_pending_pids: BTreeMap<u32, String>,
}

fn validate_exec_vectors(path: &str, argv: &[String], env: &[String]) -> Result<(), Error> {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(Errno::EINVAL.into());
    }
    let mut arg_bytes = 0usize;
    for a in argv {
        if a.contains('\0') {
            return Err(Errno::EINVAL.into());
        }
        arg_bytes = arg_bytes.saturating_add(a.len() + 1);
        if arg_bytes > ARG_MAX {
            return Err(Errno::E2BIG.into());
        }
    }
    let mut env_bytes = 0usize;
    for e in env {
        if e.contains('\0') {
            return Err(Errno::EINVAL.into());
        }
        env_bytes = env_bytes.saturating_add(e.len() + 1);
        if env_bytes > ENV_MAX {
            return Err(Errno::E2BIG.into());
        }
    }
    Ok(())
}

fn is_stop_signal(sig: u8) -> bool {
    matches!(sig, SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU)
}

impl LocalProcessTable {
    pub fn new(identity: InstanceIdentity, now: u64) -> Self {
        Self {
            identity,
            booted_at: now,
            max_seen_now: now,
            next_pid: 2,
            last_birth: 0,
            next_signal_seq: 0,
            procs: BTreeMap::new(),
            tasks: TaskTable::new(),
            host_wait_grace_until_ms: BTreeMap::new(),
            cgroups: CgroupTable::new(),
            scheduler: CgroupScheduler::new(),
            io_pacer: LocalIoPacer::new(),
            watches: LocalWatchTable::new(),
            closed_scopes: BTreeSet::new(),
            refresh_pending_pids: BTreeMap::new(),
        }
    }

    pub fn identity(&self) -> &InstanceIdentity {
        &self.identity
    }

    pub fn booted_at(&self) -> u64 {
        self.booted_at
    }

    pub fn uptime_secs(&self, now: u64) -> u64 {
        now.max(self.max_seen_now).saturating_sub(self.booted_at)
    }

    fn monotonic_start_ticks(&mut self, now: u64) -> u64 {
        if now > self.max_seen_now {
            self.max_seen_now = now;
        }
        self.max_seen_now
            .saturating_sub(self.booted_at)
            .saturating_mul(100)
    }

    pub fn cgroups(&self) -> &CgroupTable {
        &self.cgroups
    }

    pub fn scheduler(&self) -> &CgroupScheduler {
        &self.scheduler
    }

    pub fn scheduler_mut(&mut self) -> &mut CgroupScheduler {
        &mut self.scheduler
    }

    pub fn io_pacer(&self) -> &LocalIoPacer {
        &self.io_pacer
    }

    pub fn io_pacer_mut(&mut self) -> &mut LocalIoPacer {
        &mut self.io_pacer
    }

    pub fn watches(&self) -> &LocalWatchTable {
        &self.watches
    }

    pub fn watches_mut(&mut self) -> &mut LocalWatchTable {
        &mut self.watches
    }

    pub fn tasks(&self) -> &TaskTable {
        &self.tasks
    }

    pub fn tasks_mut(&mut self) -> &mut TaskTable {
        &mut self.tasks
    }

    /// Return all live TIDs belonging to thread group `tgid`.
    pub fn live_tids(&self, tgid: u32) -> Vec<u32> {
        let tids = self.tasks.live_tids(tgid);
        if !tids.is_empty() {
            tids
        } else if self
            .procs
            .get(&tgid)
            .is_some_and(|p| p.state != ProcState::Zombie)
        {
            vec![tgid]
        } else {
            Vec::new()
        }
    }

    pub fn live_thread_count(&self, tgid: u32) -> usize {
        self.live_tids(tgid).len()
    }

    pub fn tid_to_tgid(&self, tid: u32) -> Option<u32> {
        self.tasks
            .tid_to_tgid(tid)
            .or_else(|| self.procs.contains_key(&tid).then_some(tid))
    }

    pub fn addr_space(&self, tgid: u32) -> Option<(u64, u64)> {
        self.tasks.addr_space(tgid)
    }

    pub fn is_addr_space_live(&self, tgid: u32, addr_space_id: u64, addr_space_gen: u64) -> bool {
        self.tasks
            .is_addr_space_live(tgid, addr_space_id, addr_space_gen)
    }

    /// Return all live TIDs directly assigned to cgroup `path` (for `cgroup.threads`).
    pub fn direct_tids_in_cgroup(&self, path: &str) -> Result<Vec<u32>, Error> {
        let norm = normalize_cgroup_path(path)?;
        if self.cgroups.get(&norm).is_none() {
            return Err(Errno::ENOENT.into());
        }
        let mut tids = Vec::new();
        for p in self.procs.values() {
            if p.state != ProcState::Zombie && p.cgroup == norm {
                tids.extend(self.live_tids(p.pid));
            }
        }
        tids.sort_unstable();
        tids.dedup();
        Ok(tids)
    }

    /// Admit and register a new worker thread in thread group `tgid`.
    ///
    /// Enforces `pids.max` per task/thread across all cgroup ancestors while keeping linear memory
    /// charged ONCE per TGID (`memory.max` is never double-charged per thread).
    pub fn spawn_thread(
        &mut self,
        caller_host: &str,
        tgid: u32,
        clear_child_tid: Option<u32>,
        tls_base: u32,
        stack_ptr: u32,
        initial_signal_mask: u32,
    ) -> Result<SpawnedThreadInfo, Error> {
        let cg = {
            let p = self.verify_owner(caller_host, tgid)?;
            if p.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            p.cgroup.clone()
        };
        if self
            .tasks
            .thread_group(tgid)
            .is_some_and(|g| g.exiting_group)
        {
            return Err(Errno::ESRCH.into());
        }
        // Every live task/thread counts against hierarchical `pids.max`!
        let subtree_counts: BTreeMap<String, usize> = ancestors(&cg)
            .into_iter()
            .map(|a| {
                let c = self.subtree_proc_count(&a);
                (a, c)
            })
            .collect();
        if let Err((breached, err)) =
            self.cgroups
                .check_pids_admit_and_record(None, &cg, 1, |root| {
                    subtree_counts.get(root).copied().unwrap_or(0)
                })
        {
            if let Some(anc) = breached {
                self.watches
                    .notify_cgroup_event(&anc, Some("pids.events"), IN_MODIFY);
            }
            return Err(err);
        }
        let tid = self.alloc_pid()?;
        let (_entry, addr_space_id, addr_space_gen) = self
            .tasks
            .spawn_thread(
                tgid,
                tid,
                clear_child_tid,
                tls_base,
                stack_ptr,
                initial_signal_mask,
            )
            .map_err(Error::from)?;
        let (frozen, freeze_gen) = self
            .cgroups
            .get(&cg)
            .map(|g| (g.effective_freeze_requested(), g.freeze_gen))
            .unwrap_or((false, 0));
        Ok(SpawnedThreadInfo {
            tgid,
            tid,
            addr_space_id,
            addr_space_gen,
            cgroup: cg,
            frozen,
            freeze_gen,
        })
    }

    /// Tear down one thread `tid`. If `tid` was the last live thread in its TGID, transitions the
    /// process to Zombie (emitting one parent wait status and revoking last-holder remote tokens).
    pub fn thread_exit(
        &mut self,
        caller_host: &str,
        tid: u32,
        code: i32,
        now: u64,
    ) -> Result<ThreadExitDispatch, Error> {
        let tgid = self.tid_to_tgid(tid).ok_or(Errno::ESRCH)?;
        self.verify_owner(caller_host, tgid)?;
        let thread = self.tasks.thread_exit(tid, code).map_err(Error::from)?;
        self.scheduler.remove_task(tid);
        let process_exit = if thread.was_last_thread && tgid != 1 {
            Some(self.terminate_process(
                tgid,
                thread.group_exit_code,
                thread.group_exit_signal,
                now,
            )?)
        } else {
            None
        };
        Ok(ThreadExitDispatch {
            thread,
            process_exit,
        })
    }

    /// Initiate process-wide `exit_group(code)`: blocks future thread spawns in `tgid` and returns
    /// live sibling TIDs that must be interrupted/terminated.
    pub fn exit_group(
        &mut self,
        caller_host: &str,
        tgid: u32,
        caller_tid: Option<u32>,
        code: i32,
        signal: Option<u8>,
    ) -> Result<ExitGroupOutcome, Error> {
        self.verify_owner(caller_host, tgid)?;
        self.tasks
            .exit_group(tgid, caller_tid, code, signal)
            .map_err(Error::from)
    }

    /// Send a thread-directed signal (`tgkill(tgid, tid, signal)`), checking credentials via
    /// `may_manage_process`.
    pub fn tgkill(
        &mut self,
        caller_cred: &Identity,
        tgid: u32,
        tid: u32,
        signal: u8,
        fatal_default: bool,
    ) -> Result<SignalRoute, Error> {
        let p = self.procs.get(&tgid).ok_or(Errno::ESRCH)?;
        if p.state == ProcState::Zombie {
            return Err(Errno::ESRCH.into());
        }
        if !may_manage_process(caller_cred, p.cred.identity.id) {
            return Err(Errno::EPERM.into());
        }
        self.next_signal_seq = self.next_signal_seq.saturating_add(1);
        let seq = self.next_signal_seq;
        self.tasks
            .tgkill(tgid, tid, signal, fatal_default, seq)
            .map_err(Error::from)
    }

    pub fn task_entry(&self, tid: u32) -> Option<&TaskEntry> {
        self.tasks.task(tid)
    }

    /// Return `(effective_freeze_requested, freeze_gen)` for `pid`'s current cgroup.
    pub fn proc_freeze_target(&self, pid: u32) -> Option<(bool, u64)> {
        let p = self.procs.get(&pid)?;
        if p.state == ProcState::Zombie {
            return None;
        }
        let cg = self.cgroups.get(&p.cgroup)?;
        Some((cg.effective_freeze_requested(), cg.freeze_gen))
    }

    /// Enter a host/kernel/VFS critical section for `pid`, preventing freeze/throttle parking
    /// until the matching [`Self::exit_host_critical`] unwinds depth back to `0`.
    pub fn enter_host_critical(&mut self, pid: u32) -> Result<u32, Error> {
        let p = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        p.host_critical_depth = p.host_critical_depth.saturating_add(1);
        Ok(p.host_critical_depth)
    }

    /// Exit a host/kernel/VFS critical section for `pid`. Returns `(remaining_depth, should_freeze_park)`.
    pub fn exit_host_critical(&mut self, pid: u32) -> Result<(u32, bool), Error> {
        let (depth, cg_path) = {
            let p = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            p.host_critical_depth = p.host_critical_depth.saturating_sub(1);
            (p.host_critical_depth, p.cgroup.clone())
        };
        let should_park = depth == 0
            && self
                .cgroups
                .get(&cg_path)
                .is_some_and(|g| g.effective_freeze_requested());
        Ok((depth, should_park))
    }

    /// True iff `pid` is outside all host critical sections and may safely park on freeze/throttle.
    pub fn can_park_for_freeze(&self, pid: u32) -> bool {
        self.procs
            .get(&pid)
            .is_some_and(|p| p.state != ProcState::Zombie && p.host_critical_depth == 0)
    }

    /// True iff `path` is effectively frozen (freeze requested locally or by an ancestor AND every
    /// live non-zombie process in `path`'s subtree has acknowledged quiescence).
    pub fn is_cgroup_effectively_frozen(&self, path: &str) -> bool {
        let Ok(norm) = normalize_cgroup_path(path) else {
            return false;
        };
        let Some(cg) = self.cgroups.get(&norm) else {
            return false;
        };
        if !cg.effective_freeze_requested() {
            return false;
        }
        let req_gen = cg.freeze_gen;
        self.procs
            .values()
            .filter(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, &norm))
            .all(|p| {
                p.frozen_parked
                    && p.freeze_ack_gen >= req_gen
                    && self.tasks.all_threads_frozen_acked(p.pid, req_gen)
            })
    }

    /// Record a guest thread/worker acknowledging quiescence (or resuming) for `cgroup.freeze`.
    /// Fails with `EBUSY` if `parked == true` while `host_critical_depth > 0` (anti-deadlock guard).
    pub fn ack_freeze(
        &mut self,
        pid: u32,
        freeze_gen: u64,
        parked: bool,
    ) -> Result<CgroupEffectBatch, Error> {
        let tgid = self.tid_to_tgid(pid).ok_or(Errno::ESRCH)?;
        let cg_path = {
            let p = self.procs.get(&tgid).ok_or(Errno::ESRCH)?;
            if p.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            if parked && tgid == pid && p.host_critical_depth > 0 {
                return Err(Error::because(
                    Errno::EBUSY,
                    "cannot park on cgroup.freeze while inside host critical section",
                ));
            }
            p.cgroup.clone()
        };
        let ancs = ancestors(&cg_path);
        // Compute pre-transition frozen state BEFORE updating `tasks.ack_freeze` so the final
        // worker acknowledging freeze accurately emits `cgroup.events` (`IN_MODIFY`).
        let before: Vec<bool> = ancs
            .iter()
            .map(|a| self.is_cgroup_effectively_frozen(a))
            .collect();
        if self.tasks.task(pid).is_some()
            && self.tasks.ack_freeze(pid, freeze_gen, parked).is_err()
        {
            return Err(Error::because(
                Errno::EBUSY,
                "cannot park on cgroup.freeze while inside host critical section",
            ));
        }
        if tgid == pid
            && let Some(p) = self.procs.get_mut(&tgid)
        {
            p.frozen_parked = parked;
            if freeze_gen >= p.freeze_ack_gen {
                p.freeze_ack_gen = freeze_gen;
            }
        }
        if parked {
            let ids = self.cgroups.ancestors_ids(&cg_path);
            self.scheduler.set_task_active(&ids, pid, false);
        }
        let mut batch = CgroupEffectBatch::default();
        for (anc, was_frozen) in ancs.into_iter().zip(before) {
            let now_frozen = self.is_cgroup_effectively_frozen(&anc);
            if now_frozen != was_frozen {
                batch.push_watch(anc.clone(), Some("cgroup.events"), IN_MODIFY);
                self.watches
                    .notify_cgroup_event(&anc, Some("cgroup.events"), IN_MODIFY);
            }
        }
        Ok(batch)
    }

    /// Request a bounded CPU execution slice for `pid` from the hierarchical `CgroupScheduler`.
    pub fn request_cpu_slice(
        &mut self,
        pid: u32,
        now_usec: u64,
        quantum_usec: u64,
    ) -> Result<SliceDecision, Error> {
        let cg_path = {
            let p = self.procs.get(&pid).ok_or(Errno::ESRCH)?;
            if p.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            p.cgroup.clone()
        };
        let nodes: Vec<CgroupSchedNode> = self.cgroups.ancestors_sched_nodes(&cg_path);
        let decision = self
            .scheduler
            .request_slice(&nodes, pid, now_usec, quantum_usec);
        self.sync_ancestor_cpu_stats(&cg_path, now_usec);
        Ok(decision)
    }

    /// Account executed `(user_usec, system_usec)` for `pid` hierarchically into `cpu.stat` and
    /// reconcile any unused slice time against its ancestor `cpu.max` buckets.
    pub fn account_cpu_execution(
        &mut self,
        pid: u32,
        user_usec: u64,
        system_usec: u64,
        reserved_slice_usec: u64,
        now_usec: u64,
    ) -> Result<(), Error> {
        let cg_path = {
            let p = self.procs.get(&pid).ok_or(Errno::ESRCH)?;
            p.cgroup.clone()
        };
        let ids: Vec<CgroupId> = self.cgroups.ancestors_ids(&cg_path);
        self.scheduler.account_execution_for_pid(
            pid,
            &ids,
            user_usec,
            system_usec,
            reserved_slice_usec,
            now_usec,
        );
        self.sync_ancestor_cpu_stats(&cg_path, now_usec);
        Ok(())
    }

    /// Mark `pid` active or inactive (parked/sleeping/stopped) in the hierarchical CPU scheduler
    /// so sleeping siblings never starve active peers under `cpu.weight`.
    pub fn set_task_active(&mut self, pid: u32, active: bool) {
        let ids = self
            .procs
            .get(&pid)
            .map(|p| self.cgroups.ancestors_ids(&p.cgroup))
            .unwrap_or_default();
        self.scheduler.set_task_active(&ids, pid, active);
    }

    pub fn set_cgroup_cpu_stat(&mut self, path: &str, stat: CpuStat) {
        self.cgroups.set_cpu_stat(path, stat);
    }

    fn sync_ancestor_cpu_stats(&mut self, cg_path: &str, now_usec: u64) {
        for anc in ancestors(cg_path) {
            if let Some(id) = self.cgroups.get(&anc).map(|g| g.id) {
                let st = self.scheduler.cpu_stat(id, now_usec);
                self.cgroups.set_cpu_stat(&anc, st);
            }
        }
    }

    /// Reserve local VFS I/O budget against all ancestor `io.max` limits for the submitting `pid`.
    #[allow(clippy::too_many_arguments)]
    pub fn pace_local_io(
        &mut self,
        pid: u32,
        device: &str,
        dir: IoDirection,
        bytes: u64,
        ops: u64,
        now_ms: u64,
        nonblock: bool,
    ) -> Result<IoPaceDecision, Error> {
        let cg_path = {
            let p = self.procs.get(&pid).ok_or(Errno::ESRCH)?;
            p.cgroup.clone()
        };
        let limits = self.cgroups.ancestors_io_limits(&cg_path, device);
        self.io_pacer
            .reserve(&limits, device, dir, bytes, ops, now_ms, nonblock)
    }

    /// Charge completed local VFS I/O bytes & IOPS hierarchically to `pid`'s cgroup `io.stat`.
    pub fn record_local_io(
        &mut self,
        pid: u32,
        device: &str,
        dir: IoDirection,
        bytes: u64,
    ) -> Result<(), Error> {
        let cg_path = {
            let p = self.procs.get(&pid).ok_or(Errno::ESRCH)?;
            p.cgroup.clone()
        };
        self.cgroups
            .record_io_stat(&cg_path, device, dir == IoDirection::Write, bytes);
        Ok(())
    }

    fn prune_retired_and_notify(&mut self) {
        let proc_cgroups: Vec<String> = self.procs.values().map(|p| p.cgroup.clone()).collect();
        let pruned = self
            .cgroups
            .prune_retired(|root| proc_cgroups.iter().any(|cg| in_subtree(cg, root)));
        for path in pruned {
            self.watches
                .notify_cgroup_event(&path, None, IN_DELETE_SELF);
        }
        self.prune_cgroup_aux_state();
    }

    fn prune_cgroup_aux_state(&mut self) {
        let live = self.cgroups.live_ids();
        self.scheduler.prune_except(&live);
        self.io_pacer.prune_except(&live);
    }

    pub fn proc(&self, pid: u32) -> Option<&LocalProc> {
        self.procs.get(&pid)
    }

    /// Whether this exact candidate process was already alive when the owner acquired its argv.
    pub fn alive_at_exec(&self, candidate: u32, owner: u32) -> bool {
        self.proc(candidate)
            .zip(self.proc(owner))
            .is_some_and(|(p, owner)| {
                p.pid != owner.pid
                    && p.state != ProcState::Zombie
                    && p.birth <= owner.births_at_exec
            })
    }

    /// Close a local login scope so no new launches (`spawn`) can enter it (`EBUSY`), while
    /// existing processes in the scope (and their shutdown-handler forks) retain their scope.
    pub fn close_login_scope(&mut self, scope: &str) {
        self.closed_scopes.insert(scope.to_string());
    }

    pub fn reopen_login_scope(&mut self, scope: &str) {
        self.closed_scopes.remove(scope);
    }

    pub fn is_login_scope_closed(&self, scope: &str) -> bool {
        self.closed_scopes.contains(scope)
    }

    /// All non-zombie PIDs belonging to `scope`.
    pub fn login_scope_pids(&self, scope: &str) -> Vec<u32> {
        self.procs
            .values()
            .filter(|p| {
                p.pid != 1
                    && p.state != ProcState::Zombie
                    && p.login_scope.as_deref() == Some(scope)
            })
            .map(|p| p.pid)
            .collect()
    }

    /// All non-zombie PIDs (excluding PID 1) in this instance.
    pub fn live_user_pids(&self) -> Vec<u32> {
        self.procs
            .values()
            .filter(|p| p.pid != 1 && p.state != ProcState::Zombie)
            .map(|p| p.pid)
            .collect()
    }

    /// All active remote service tokens currently held by live local processes.
    pub fn active_remote_tokens(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for p in self.procs.values() {
            if p.state != ProcState::Zombie
                && let Some(rem) = &p.cred.remote
            {
                set.insert(rem.token.clone());
            }
        }
        set.into_iter().collect()
    }

    /// Clear a revoked remote token from any local process still referencing it — or awaiting
    /// refresh after clearing that exact token (`#134` R7-H18) — e.g. after server reported it
    /// revoked due to account lock/delete/password-change.
    pub fn drop_revoked_remote_token(&mut self, token: &str) {
        self.clear_remote_token_with_policy(token, None);
    }

    /// Clear a session remote token during voluntary Cloud sign-out / session replacement (`#155`):
    /// drops `p.cred.remote` on every holder and revokes `cloud_access` on every narrowed or
    /// refresh-pending holder, while preserving `p.cred.cloud_access = true` for unattenuated
    /// processes in `preserve_cloud_access_pids` (such as `/usr/bin/settings`) so they can sign
    /// back in without rebooting. Never escalates `false -> true`.
    pub fn clear_remote_token_for_sign_out(
        &mut self,
        token: &str,
        preserve_cloud_access_pids: &BTreeSet<u32>,
    ) {
        self.clear_remote_token_with_policy(token, Some(preserve_cloud_access_pids));
    }

    fn clear_remote_token_with_policy(
        &mut self,
        token: &str,
        preserve_cloud_access_pids: Option<&BTreeSet<u32>>,
    ) {
        let pending_pids: Vec<u32> = self
            .refresh_pending_pids
            .iter()
            .filter_map(|(&pid, pending_tok)| (pending_tok == token).then_some(pid))
            .collect();
        for pid in pending_pids {
            self.revoke_cloud_access_for_pid(pid);
        }
        for p in self.procs.values_mut() {
            if p.cred.remote.as_ref().is_some_and(|r| r.token == token) {
                p.cred.remote = None;
                let preserve = preserve_cloud_access_pids
                    .is_some_and(|allowed| allowed.contains(&p.pid))
                    && p.cred.cloud_access
                    && p.cred.allowed_remote_scope.is_none();
                if !preserve {
                    p.cred.cloud_access = false;
                    if let Some(cap) = &mut p.cred.allowed_remote_scope {
                        *cap = intersect_remote_scope(cap, &RemoteScope::default());
                    }
                }
            }
        }
    }

    /// Return the previously cached remote bearer token if `pid` is currently awaiting re-mint
    /// after [`Self::clear_remote_for_refresh`] (`#134` R7-H18).
    pub fn refresh_pending_token(&self, pid: u32) -> Option<&str> {
        self.refresh_pending_pids.get(&pid).map(String::as_str)
    }

    /// Whether `pid` is currently marked refresh-pending (`#134` R6-H15 / R7-H18 / R7-H19).
    pub fn is_refresh_pending(&self, pid: u32) -> bool {
        self.refresh_pending_pids.contains_key(&pid)
    }

    /// Disable `cloud_access`, clear any remote bearer and refresh-pending marker, and zero any
    /// existing `allowed_remote_scope` (preserving `ro_volume_ids`) for `pid` (`#134` R7-H18).
    pub fn revoke_cloud_access_for_pid(&mut self, pid: u32) {
        self.refresh_pending_pids.remove(&pid);
        if let Some(p) = self.procs.get_mut(&pid) {
            p.cred.remote = None;
            p.cred.cloud_access = false;
            if let Some(cap) = &mut p.cred.allowed_remote_scope {
                *cap = intersect_remote_scope(cap, &RemoteScope::default());
            }
        }
    }

    /// Clear `pid`'s cached remote token so a stale policy epoch or expired credential can be
    /// re-minted in place WITHOUT attenuating `proc.cred.cloud_access` or `allowed_remote_scope`.
    /// Records `(pid -> token)` in `refresh_pending_pids` so session invalidation (`R6-H15`) and
    /// authoritative mid-refresh token revocation (`R7-H18`) revoke it even before re-mint
    /// completes. Returns `true` if `token` was cleared from `pid`.
    pub fn clear_remote_for_refresh(&mut self, pid: u32, token: &str) -> bool {
        if let Some(p) = self.procs.get_mut(&pid)
            && p.cred.remote.as_ref().is_some_and(|r| r.token == token)
        {
            p.cred.remote = None;
            self.refresh_pending_pids.insert(pid, token.to_string());
            return true;
        }
        false
    }

    /// Disable `cloud_access`, clear any remote bearer, and zero any existing
    /// `allowed_remote_scope` (preserving `ro_volume_ids`) for every PID in `pids` AND every PID
    /// currently awaiting re-mint after [`Self::clear_remote_for_refresh`] (`#134` R6-H15).
    pub fn revoke_cloud_access_for_refresh_and_pids(&mut self, pids: impl IntoIterator<Item = u32>) {
        let mut target_pids: BTreeSet<u32> = std::mem::take(&mut self.refresh_pending_pids)
            .into_keys()
            .collect();
        target_pids.extend(pids);
        for pid in target_pids {
            if let Some(p) = self.procs.get_mut(&pid) {
                p.cred.remote = None;
                p.cred.cloud_access = false;
                if let Some(cap) = &mut p.cred.allowed_remote_scope {
                    *cap = intersect_remote_scope(cap, &RemoteScope::default());
                }
            }
        }
    }

    fn pid_in_use(&self, candidate: u32) -> bool {
        self.procs.contains_key(&candidate)
            || self.tasks.tid_in_use(candidate)
            || self
                .procs
                .values()
                .any(|p| p.pgid == candidate || p.sid == candidate)
    }

    fn alloc_pid(&mut self) -> Result<u32, Error> {
        let total_tasks: usize = self
            .procs
            .values()
            .map(|p| 1 + self.tasks.extra_thread_count(p.pid))
            .sum();
        if total_tasks >= PROC_MAX {
            return Err(Errno::EAGAIN.into());
        }
        let start = self.next_pid.clamp(2, PID_MAX);
        let mut candidate = start;
        loop {
            if !self.pid_in_use(candidate) {
                self.last_birth = self.last_birth.checked_add(1).ok_or(Errno::EAGAIN)?;
                self.next_pid = if candidate >= PID_MAX {
                    2
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate >= PID_MAX {
                2
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::EAGAIN.into());
            }
        }
    }

    fn subtree_proc_count(&self, root: &str) -> usize {
        self.procs
            .values()
            .filter(|p| in_subtree(&p.cgroup, root))
            .map(|p| 1 + self.tasks.extra_thread_count(p.pid))
            .sum()
    }

    fn subtree_memory_bytes(&self, root: &str) -> u64 {
        self.procs
            .values()
            .filter(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, root))
            .fold(0u64, |acc, p| acc.saturating_add(p.memory_bytes))
    }

    fn token_has_live_holder(&self, token: &str) -> bool {
        self.procs.values().any(|p| {
            p.state != ProcState::Zombie && p.cred.remote.as_ref().is_some_and(|r| r.token == token)
        })
    }

    fn queue_signal(&mut self, pid: u32, signal: u8) -> Option<SignalDelivery> {
        let proc = self.procs.get_mut(&pid)?;
        if proc.state == ProcState::Zombie {
            return None;
        }
        let owner_host = proc.owner_host.clone();
        if let Some(existing) = proc.pending_signals.iter().find(|s| s.signal == signal) {
            return Some(SignalDelivery {
                pid,
                owner_host,
                signal,
                sequence: existing.sequence,
                killed: false,
            });
        }
        self.next_signal_seq = self.next_signal_seq.saturating_add(1);
        let seq = self.next_signal_seq;
        proc.pending_signals.push(PendingSignal {
            sequence: seq,
            signal,
        });
        Some(SignalDelivery {
            pid,
            owner_host,
            signal,
            sequence: seq,
            killed: false,
        })
    }

    fn verify_owner(&self, caller_host: &str, pid: u32) -> Result<&LocalProc, Error> {
        let proc = self.procs.get(&pid).ok_or(Errno::ESRCH)?;
        if proc.owner_host != caller_host {
            return Err(Errno::ESRCH.into());
        }
        Ok(proc)
    }

    /// Start PID 1 (init) locally with zero remote RPCs.
    pub fn boot_init(&mut self, host: &str, now: u64) -> Result<&LocalProc, Error> {
        if host.is_empty() {
            return Err(Errno::EINVAL.into());
        }
        if let Some(existing) = self.procs.get_mut(&1) {
            existing.owner_host = host.to_string();
            existing.state = ProcState::Running;
            return Ok(self.procs.get(&1).unwrap());
        }
        let started_ticks = self.monotonic_start_ticks(now);
        let init = LocalProc {
            pid: 1,
            birth: 0,
            births_at_exec: self.last_birth,
            ppid: 0,
            pgid: 1,
            sid: 1,
            state: ProcState::Running,
            cred: LocalCred::local_only(Identity::root(), 0o022),
            path: "/usr/bin/init".into(),
            argv: vec!["init".into()],
            env: Vec::new(),
            cwd: "/".into(),
            cgroup: "/init".into(),
            ctty: None,
            tty_fds: Vec::new(),
            owner_host: host.to_string(),
            login_scope: None,
            subreaper: true,
            execed: true,
            loading: false,
            memory_bytes: 0,
            runtime_tracked: true,
            exit_status: None,
            exit_signal: None,
            wait_event: None,
            pending_signals: Vec::new(),
            started: now,
            started_ticks,
            ended: 0,
            bootstrap_eligible: false,
            wait_owner: WaitOwner::Host,
            last_stop_seq: 0,
            reported_stop_seq: 0,
            last_cont_seq: 0,
            freeze_ack_gen: 0,
            frozen_parked: false,
            host_critical_depth: 0,
        };
        self.procs.insert(1, init);
        self.tasks.register_process(1);
        Ok(self.procs.get(&1).unwrap())
    }

    /// Admit & spawn a new top-level process locally (zero network calls).
    pub fn spawn(&mut self, spec: SpawnSpec, now: u64) -> Result<LocalProc, Error> {
        if spec.owner_host.is_empty() {
            return Err(Errno::EINVAL.into());
        }
        validate_exec_vectors(&spec.path, &spec.argv, &spec.env)?;
        if let Some(scope) = &spec.login_scope
            && self.closed_scopes.contains(scope)
        {
            return Err(Error::because(
                Errno::EBUSY,
                "login session is shutting down",
            ));
        }
        let target_cg = match &spec.cgroup {
            Some(raw) => {
                self.cgroups
                    .authorize_attach(&spec.cred.identity, spec.cred.identity.id, raw)?
            }
            None => "/user".to_string(),
        };
        let runtime_tracked = runtime_enforces_memory(spec.runtime.as_deref());
        // Linux cgroup v2 no-internal-process rule for non-root/non-builtin cgroups.
        self.cgroups.check_no_internal_process_attach(&target_cg)?;
        // Count loading + running + stopped + zombies against `pids.max` BEFORE admitting guest code.
        let subtree_counts: BTreeMap<String, usize> = ancestors(&target_cg)
            .into_iter()
            .map(|a| {
                let c = self.subtree_proc_count(&a);
                (a, c)
            })
            .collect();
        if let Err((breached, err)) =
            self.cgroups
                .check_pids_admit_and_record(None, &target_cg, 1, |root| {
                    subtree_counts.get(root).copied().unwrap_or(0)
                })
        {
            if let Some(anc) = breached {
                self.watches
                    .notify_cgroup_event(&anc, Some("pids.events"), IN_MODIFY);
            }
            return Err(err);
        }
        let subtree_mems: BTreeMap<String, u64> = ancestors(&target_cg)
            .into_iter()
            .map(|a| {
                let m = self.subtree_memory_bytes(&a);
                (a, m)
            })
            .collect();
        if let Err((breached, err)) = self.cgroups.check_memory_admit_and_record(
            None,
            &target_cg,
            0,
            runtime_tracked,
            |root| subtree_mems.get(root).copied().unwrap_or(0),
        ) {
            if let Some(anc) = breached {
                self.watches
                    .notify_cgroup_event(&anc, Some("memory.events"), IN_MODIFY);
            }
            return Err(err);
        }
        let target_ancs = ancestors(&target_cg);
        let was_populated: Vec<bool> = target_ancs
            .iter()
            .map(|a| {
                self.procs
                    .values()
                    .any(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, a))
            })
            .collect();
        let pid = self.alloc_pid()?;
        let started_ticks = self.monotonic_start_ticks(now);
        let ppid = spec.ppid.unwrap_or(1);
        let pgid = spec.pgid.unwrap_or(pid);
        let sid = spec.sid.unwrap_or(pid);
        let proc = LocalProc {
            pid,
            birth: self.last_birth,
            births_at_exec: self.last_birth,
            ppid,
            pgid,
            sid,
            state: spec.initial_state,
            cred: spec.cred,
            path: spec.path,
            argv: spec.argv,
            env: spec.env,
            cwd: if spec.cwd.is_empty() {
                "/".into()
            } else {
                spec.cwd
            },
            cgroup: target_cg.clone(),
            ctty: None,
            tty_fds: Vec::new(),
            owner_host: spec.owner_host,
            login_scope: spec.login_scope,
            subreaper: false,
            execed: true,
            loading: false,
            memory_bytes: 0,
            runtime_tracked,
            exit_status: None,
            exit_signal: None,
            wait_event: None,
            pending_signals: Vec::new(),
            started: now,
            started_ticks,
            ended: 0,
            bootstrap_eligible: ppid == 1 && spec.pgid.is_none() && spec.sid.is_none(),
            wait_owner: if ppid == 1 {
                WaitOwner::Host
            } else {
                WaitOwner::Parent
            },
            last_stop_seq: 0,
            reported_stop_seq: 0,
            last_cont_seq: 0,
            freeze_ack_gen: 0,
            frozen_parked: false,
            host_critical_depth: 0,
        };
        self.procs.insert(pid, proc.clone());
        self.tasks.register_process(pid);
        for (anc, prev_pop) in target_ancs.iter().zip(was_populated) {
            if !prev_pop {
                self.watches
                    .notify_cgroup_event(anc, Some("cgroup.events"), IN_MODIFY);
            }
        }
        // R7-H19 (#134): Propagate parent's refresh-pending marker on ordinary parented `spawn`
        // (matching `fork`) whenever the child inherits bearerless remote eligibility.
        if let Some(parent_pid) = spec.ppid
            && proc.cred.remote.is_none()
            && (proc.cred.cloud_access
                || proc
                    .cred
                    .allowed_remote_scope
                    .as_ref()
                    .is_some_and(|cap| cap.has_net() || cap.has_overlay()))
            && let Some(tok) = self.refresh_pending_pids.get(&parent_pid).cloned()
        {
            self.refresh_pending_pids.insert(pid, tok);
        }
        Ok(proc)
    }

    /// Transition a loading process to running.
    pub fn mark_running(&mut self, caller_host: &str, pid: u32) -> Result<(), Error> {
        let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        if proc.owner_host != caller_host {
            return Err(Errno::ESRCH.into());
        }
        proc.loading = false;
        if proc.state == ProcState::Sleeping {
            proc.state = ProcState::Running;
        }
        Ok(())
    }

    /// Replace image of `pid` (must be owned by `caller_host`; preserves `pid`/`ppid`/`pgid`/`sid`/
    /// `cgroup`/`login_scope`, sets `execed = true`, attenuates `cloud_access` monotonically).
    /// Returns the updated `LocalProc` plus any replaced/dropped remote tokens that now have zero
    /// live local holders so the host can revoke them immediately via `ServiceAuth v2`.
    pub fn reexec(
        &mut self,
        caller_host: &str,
        pid: u32,
        spec: ReexecSpec,
        _now: u64,
    ) -> Result<(LocalProc, Vec<String>), Error> {
        validate_exec_vectors(&spec.path, &spec.argv, &spec.env)?;
        let (cg, prev_mem, runtime_tracked) = {
            let proc = self.verify_owner(caller_host, pid)?;
            if proc.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            if self.tasks.live_thread_count(pid) > 1 {
                return Err(Error::because(
                    Errno::EAGAIN,
                    "execve() in a multi-threaded process is unsupported in MVP",
                ));
            }
            let rt = spec
                .runtime
                .as_deref()
                .map_or(proc.runtime_tracked, |r| runtime_enforces_memory(Some(r)));
            (proc.cgroup.clone(), proc.memory_bytes, rt)
        };
        if !runtime_tracked && self.cgroups.has_memory_limit(&cg) {
            return Err(Error::because(
                Errno::EOPNOTSUPP,
                "memory.max requires resources-v1 runtime enforcement",
            ));
        }
        let _ = prev_mem;
        let (updated, dropped_token) = {
            let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            let old_token = proc.cred.remote.as_ref().map(|r| r.token.clone());
            if let (Some(cap), Some(remote)) = (&proc.cred.allowed_remote_scope, &spec.new_remote)
                && !cap.contains(&remote.scope)
            {
                return Err(Errno::EPERM.into());
            }
            proc.path = spec.path;
            proc.argv = spec.argv;
            proc.births_at_exec = self.last_birth;
            proc.env = spec.env;
            if let Some(cwd) = spec.cwd
                && !cwd.is_empty()
            {
                proc.cwd = cwd;
            }
            // Monotonic cloud_access attenuation: reexec can NEVER escalate `false -> true`, and
            // attenuating to `false` without an explicit replacement clears any ambient remote cred.
            let next_cloud = proc.cred.cloud_access && spec.cloud_access;
            proc.cred.cloud_access = next_cloud;
            // R7-H19 (#134): Retain `refresh_pending_pids` across a bearerless reexec while an
            // affirmative `NetEgress` or `Overlay` grant survives.
            let has_affirmative_transport = proc
                .cred
                .allowed_remote_scope
                .as_ref()
                .is_some_and(|cap| cap.has_net() || cap.has_overlay());
            let clear_refresh =
                spec.new_remote.is_some() || (!next_cloud && !has_affirmative_transport);
            if let Some(mut new_remote) = spec.new_remote {
                new_remote.cloud_access &= next_cloud;
                proc.cred.remote = Some(new_remote);
            } else if !next_cloud {
                proc.cred.remote = None;
            } else if let Some(rem) = &mut proc.cred.remote {
                rem.cloud_access &= next_cloud;
            }
            if clear_refresh {
                self.refresh_pending_pids.remove(&pid);
            }
            proc.execed = true;
            let _ = self.tasks.on_exec(pid);
            proc.loading = false;
            proc.runtime_tracked = runtime_tracked;
            proc.memory_bytes = 0;
            if proc.state == ProcState::Sleeping {
                proc.state = ProcState::Running;
            }
            let dropped = old_token.filter(|old| {
                proc.cred.remote.as_ref().map(|r| r.token.as_str()) != Some(old.as_str())
            });
            (proc.clone(), dropped)
        };
        let mut revoked = Vec::new();
        if let Some(tok) = dropped_token
            && !self.token_has_live_holder(&tok)
        {
            revoked.push(tok);
        }
        Ok((updated, revoked))
    }

    /// Local fork (ZERO network calls): checks `PROC_MAX`, hierarchical `pids.max`, `memory.max`;
    /// clones `cred` (inheriting `remote` ref), `pgid`, `sid`, `ctty`, `cgroup`, `login_scope`;
    /// sets `execed = false`; clears child's `pending_signals`.
    pub fn fork(
        &mut self,
        caller_host: &str,
        parent_pid: u32,
        empty_memory: bool,
        now: u64,
    ) -> Result<LocalProc, Error> {
        let parent = self.verify_owner(caller_host, parent_pid)?.clone();
        if parent.state == ProcState::Zombie {
            return Err(Errno::ESRCH.into());
        }
        if self.tasks.live_thread_count(parent_pid) > 1 {
            return Err(Error::because(
                Errno::EAGAIN,
                "fork() in a multi-threaded process is unsupported; use posix_spawn",
            ));
        }
        let child_mem = if empty_memory { 0 } else { parent.memory_bytes };
        let subtree_counts: BTreeMap<String, usize> = ancestors(&parent.cgroup)
            .into_iter()
            .map(|a| {
                let c = self.subtree_proc_count(&a);
                (a, c)
            })
            .collect();
        if let Err((breached, err)) =
            self.cgroups
                .check_pids_admit_and_record(None, &parent.cgroup, 1, |root| {
                    subtree_counts.get(root).copied().unwrap_or(0)
                })
        {
            if let Some(anc) = breached {
                self.watches
                    .notify_cgroup_event(&anc, Some("pids.events"), IN_MODIFY);
            }
            return Err(err);
        }
        let subtree_mems: BTreeMap<String, u64> = ancestors(&parent.cgroup)
            .into_iter()
            .map(|a| {
                let m = self.subtree_memory_bytes(&a);
                (a, m)
            })
            .collect();
        if let Err((breached, err)) = self.cgroups.check_memory_admit_and_record(
            None,
            &parent.cgroup,
            child_mem,
            parent.runtime_tracked,
            |root| subtree_mems.get(root).copied().unwrap_or(0),
        ) {
            if let Some(anc) = breached {
                self.watches
                    .notify_cgroup_event(&anc, Some("memory.events"), IN_MODIFY);
            }
            return Err(err);
        }
        let child_pid = self.alloc_pid()?;
        let started_ticks = self.monotonic_start_ticks(now);
        let child_cg = parent.cgroup.clone();
        let child = LocalProc {
            pid: child_pid,
            birth: self.last_birth,
            births_at_exec: parent.births_at_exec,
            ppid: parent.pid,
            pgid: parent.pgid,
            sid: parent.sid,
            state: ProcState::Running,
            cred: parent.cred,
            path: parent.path,
            argv: parent.argv,
            env: parent.env,
            cwd: parent.cwd,
            cgroup: parent.cgroup,
            ctty: parent.ctty,
            tty_fds: parent.tty_fds,
            owner_host: parent.owner_host,
            // Retain original login scope so shutdown cleanup handlers may still fork!
            login_scope: parent.login_scope,
            subreaper: false,
            execed: false,
            loading: empty_memory,
            memory_bytes: child_mem,
            runtime_tracked: parent.runtime_tracked,
            exit_status: None,
            exit_signal: None,
            wait_event: None,
            pending_signals: Vec::new(),
            started: now,
            started_ticks,
            ended: 0,
            bootstrap_eligible: false,
            wait_owner: if parent_pid == 1 {
                WaitOwner::InitService
            } else {
                WaitOwner::Parent
            },
            last_stop_seq: 0,
            reported_stop_seq: 0,
            last_cont_seq: 0,
            freeze_ack_gen: 0,
            frozen_parked: false,
            host_critical_depth: 0,
        };
        self.procs.insert(child_pid, child.clone());
        self.tasks.register_process(child_pid);
        let mem_by_anc: BTreeMap<String, u64> = ancestors(&child_cg)
            .into_iter()
            .map(|a| {
                let m = self.subtree_memory_bytes(&a);
                (a, m)
            })
            .collect();
        self.cgroups
            .update_memory_peak(&child_cg, |a| mem_by_anc.get(a).copied().unwrap_or(0));
        if let Some(tok) = self.refresh_pending_pids.get(&parent_pid).cloned() {
            self.refresh_pending_pids.insert(child_pid, tok);
        }
        Ok(child)
    }

    /// Process exit -> zombie, subreaper/init orphan reparenting, orphaned stopped-group SIGHUP+SIGCONT,
    /// process-lifetime cgroup retirement, and remote-credential last-holder revocation check.
    pub fn exit(
        &mut self,
        caller_host: &str,
        pid: u32,
        status: i32,
        signal: Option<u8>,
        now: u64,
    ) -> Result<ExitOutcome, Error> {
        self.verify_owner(caller_host, pid)?;
        if pid == 1 {
            return Err(Errno::EPERM.into());
        }
        self.terminate_process(pid, status, signal, now)
    }

    /// Internal termination helper used by both `exit` and `SIGKILL` (including process-lifetime
    /// cgroup teardown).
    fn terminate_process(
        &mut self,
        pid: u32,
        status: i32,
        signal: Option<u8>,
        now: u64,
    ) -> Result<ExitOutcome, Error> {
        let mut outcome = ExitOutcome {
            pid,
            ..ExitOutcome::default()
        };
        let mut queue = vec![(pid, status, signal)];
        let mut dropped_tokens: BTreeSet<String> = BTreeSet::new();

        while let Some((cur_pid, cur_status, cur_sig)) = queue.pop() {
            let Some(cur) = self.procs.get_mut(&cur_pid) else {
                continue;
            };
            if cur.state == ProcState::Zombie {
                if cur_pid == pid {
                    outcome.ppid = cur.ppid;
                    outcome.host_reap = cur.wait_owner == WaitOwner::Host;
                }
                continue;
            }
            let cur_ppid = cur.ppid;
            let cur_pgid = cur.pgid;
            let cur_sid = cur.sid;
            if cur_pid == pid {
                outcome.ppid = cur_ppid;
                outcome.host_reap = cur.wait_owner == WaitOwner::Host;
            } else {
                outcome.killed_pids.push(cur_pid);
            }
            if let Some(rem) = &cur.cred.remote {
                dropped_tokens.insert(rem.token.clone());
            }

            // Collect candidate process groups and snapshot orphan status BEFORE mutating
            // state or reparenting children (POSIX §2.2.2.52).
            let mut candidate_pgroups = BTreeSet::new();
            candidate_pgroups.insert((cur_sid, cur_pgid));
            let child_pids: Vec<u32> = self
                .procs
                .values()
                .filter(|p| p.ppid == cur_pid)
                .map(|p| {
                    if p.state != ProcState::Zombie {
                        candidate_pgroups.insert((p.sid, p.pgid));
                    }
                    p.pid
                })
                .collect();
            let was_orphaned = self.snapshot_pgroup_orphan_state(&candidate_pgroups);

            let cur_cg = self
                .procs
                .get(&cur_pid)
                .map(|p| p.cgroup.clone())
                .unwrap_or_else(|| "/".to_string());
            let cur_ancs = ancestors(&cur_cg);
            let prev_pop: Vec<bool> = cur_ancs
                .iter()
                .map(|a| {
                    self.procs
                        .values()
                        .any(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, a))
                })
                .collect();
            let prev_frozen: Vec<bool> = cur_ancs
                .iter()
                .map(|a| self.is_cgroup_effectively_frozen(a))
                .collect();

            if let Some(cur) = self.procs.get_mut(&cur_pid) {
                cur.state = ProcState::Zombie;
                cur.loading = false;
                cur.memory_bytes = 0;
                cur.frozen_parked = false;
                cur.host_critical_depth = 0;
                cur.pending_signals.clear();
                cur.exit_status = Some(cur_status);
                cur.exit_signal = cur_sig;
                cur.ended = now;
                cur.wait_event = Some(WaitEvent::Exited {
                    status: cur_status,
                    signal: cur_sig,
                });
            }
            self.scheduler.remove_task(cur_pid);
            for tid in self.tasks.live_tids(cur_pid) {
                self.scheduler.remove_task(tid);
            }
            self.tasks.remove_process(cur_pid);
            self.watches.remove_process(cur_pid);
            for ((anc, was_pop), was_froz) in cur_ancs.iter().zip(prev_pop).zip(prev_frozen) {
                let now_pop = self
                    .procs
                    .values()
                    .any(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, anc));
                let now_froz = self.is_cgroup_effectively_frozen(anc);
                if now_pop != was_pop || now_froz != was_froz {
                    self.watches
                        .notify_cgroup_event(anc, Some("cgroup.events"), IN_MODIFY);
                }
            }

            // 1. Reparent any children of `cur_pid` to the nearest living subreaper ancestor, else PID 1.
            let new_parent = self.nearest_reaper(cur_ppid);
            let init_is_active = self
                .procs
                .get(&1)
                .is_some_and(|p| p.owner_host != "boot" && p.state != ProcState::Zombie);
            let mut reparented_zombie = false;
            for cpid in child_pids {
                if let Some(child) = self.procs.get_mut(&cpid) {
                    child.ppid = new_parent;
                    if new_parent == 1 {
                        // Already-zombified orphans have no pending host `wait()` and belong
                        // immediately to active PID 1 (`InitService`); running orphans adopted by
                        // PID 1 become `Host`-reapable (with grace fallback to PID 1 on exit) so
                        // both immediate host `wait()` and PID 1 orphan reaping work cleanly.
                        child.wait_owner = if child.state == ProcState::Zombie && init_is_active {
                            WaitOwner::InitService
                        } else {
                            WaitOwner::Host
                        };
                    }
                    if child.state == ProcState::Zombie {
                        reparented_zombie = true;
                    }
                }
            }
            // Notify new parent if it inherited an already-zombified child.
            if reparented_zombie
                && new_parent != 0
                && let Some(sig) = self.queue_signal(new_parent, SIGCHLD)
            {
                outcome.signals.push(sig);
            }
            // Notify `cur_pid`'s own parent with `SIGCHLD`.
            if cur_ppid != 0
                && let Some(sig) = self.queue_signal(cur_ppid, SIGCHLD)
            {
                outcome.signals.push(sig);
            }

            // 2. Check for newly orphaned stopped process groups (POSIX §2.2.2.52).
            outcome.signals.extend(
                self.notify_newly_orphaned_stopped_groups(&candidate_pgroups, &was_orphaned),
            );

            // 3. Retire any `CgroupLifetime::Process` cgroups owned by `cur_pid` & SIGKILL their subtrees.
            let retired_roots = self.cgroups.retire_owned_by(cur_pid);
            if !retired_roots.is_empty() {
                let victims: Vec<(u32, String)> = self
                    .procs
                    .values()
                    .filter(|p| {
                        p.pid != 1
                            && p.pid != cur_pid
                            && p.state != ProcState::Zombie
                            && retired_roots.iter().any(|r| in_subtree(&p.cgroup, r))
                    })
                    .map(|p| (p.pid, p.owner_host.clone()))
                    .collect();
                for (vpid, vhost) in victims {
                    self.next_signal_seq = self.next_signal_seq.saturating_add(1);
                    outcome.signals.push(SignalDelivery {
                        pid: vpid,
                        owner_host: vhost,
                        signal: SIGKILL,
                        sequence: self.next_signal_seq,
                        killed: true,
                    });
                    queue.push((vpid, 0, Some(SIGKILL)));
                }
            }
        }

        // 4. Prune any retired cgroups that are now empty and notify delete watchers.
        self.prune_retired_and_notify();

        // 5. Compute remote tokens that now have ZERO live local holders.
        for tok in dropped_tokens {
            if !self.token_has_live_holder(&tok) {
                outcome.revoked_tokens.push(tok);
            }
        }

        let _ = now;
        Ok(outcome)
    }

    fn nearest_reaper(&self, mut pid: u32) -> u32 {
        let mut hops = 0usize;
        while pid != 0 && hops < PROC_MAX {
            hops += 1;
            let Some(p) = self.procs.get(&pid) else {
                break;
            };
            if p.state != ProcState::Zombie && (p.subreaper || p.pid == 1) {
                return p.pid;
            }
            pid = p.ppid;
        }
        if self.procs.contains_key(&1) { 1 } else { 0 }
    }

    fn is_pgroup_orphaned(&self, sid: u32, pgid: u32) -> bool {
        let mut has_member = false;
        for p in self.procs.values() {
            if p.sid != sid || p.pgid != pgid || p.state == ProcState::Zombie {
                continue;
            }
            has_member = true;
            // A process group is NOT orphaned if any live member has a live parent in a different
            // process group within the same session.
            if let Some(parent) = self.procs.get(&p.ppid)
                && parent.state != ProcState::Zombie
                && parent.sid == sid
                && parent.pgid != pgid
            {
                return false;
            }
        }
        has_member
    }

    fn pgroup_has_stopped(&self, sid: u32, pgid: u32) -> bool {
        self.procs
            .values()
            .any(|p| p.sid == sid && p.pgid == pgid && p.state == ProcState::Stopped)
    }

    fn snapshot_pgroup_orphan_state(
        &self,
        groups: &BTreeSet<(u32, u32)>,
    ) -> BTreeMap<(u32, u32), bool> {
        groups
            .iter()
            .map(|&(sid, pgid)| ((sid, pgid), self.is_pgroup_orphaned(sid, pgid)))
            .collect()
    }

    fn notify_newly_orphaned_stopped_groups(
        &mut self,
        candidates: &BTreeSet<(u32, u32)>,
        was_orphaned: &BTreeMap<(u32, u32), bool>,
    ) -> Vec<SignalDelivery> {
        let mut deliveries = Vec::new();
        for &(sid, pgid) in candidates {
            if was_orphaned.get(&(sid, pgid)).copied().unwrap_or(false) {
                continue;
            }
            if !self.is_pgroup_orphaned(sid, pgid) || !self.pgroup_has_stopped(sid, pgid) {
                continue;
            }
            let members: Vec<u32> = self
                .procs
                .values()
                .filter(|p| p.sid == sid && p.pgid == pgid && p.state != ProcState::Zombie)
                .map(|p| p.pid)
                .collect();
            for mpid in members {
                if let Some(p) = self.procs.get_mut(&mpid) {
                    if p.state == ProcState::Stopped {
                        p.state = ProcState::Running;
                        p.wait_event = Some(WaitEvent::Continued);
                    }
                    p.pending_signals.retain(|s| !is_stop_signal(s.signal));
                }
                if let Some(s) = self.queue_signal(mpid, SIGHUP) {
                    deliveries.push(s);
                }
                if let Some(s) = self.queue_signal(mpid, SIGCONT) {
                    if let Some(p) = self.procs.get_mut(&mpid) {
                        p.last_cont_seq = s.sequence;
                    }
                    deliveries.push(s);
                }
            }
        }
        deliveries
    }

    /// POSIX `waitpid(selector, options)` (`WNOHANG=1`, `WUNTRACED=2`, `WCONTINUED=8`).
    /// Frees the child's PID & cgroup `pids.current` slot on reap.
    pub fn waitpid(
        &mut self,
        caller_host: &str,
        caller_pid: u32,
        selector: i32,
        options: u32,
    ) -> Result<WaitOutcome, Error> {
        self.waitpid_excluding(caller_host, caller_pid, selector, options, |_| false)
    }

    /// Record a host-wait grace deadline (milliseconds) for a newly exited `WaitOwner::Host`
    /// zombie so PID 1 wildcard `waitpid(-1)` does not steal it mid-flight before `reap_init_child`,
    /// while still reaping it automatically after the grace window if the host abandons it.
    pub fn set_host_wait_grace(&mut self, pid: u32, until_ms: u64) {
        self.host_wait_grace_until_ms.insert(pid, until_ms);
    }

    /// POSIX `waitpid(selector, options)` with millisecond grace awareness for PID 1 wildcard
    /// reaping of abandoned `WaitOwner::Host` zombies.
    pub fn waitpid_at_ms(
        &mut self,
        caller_host: &str,
        caller_pid: u32,
        selector: i32,
        options: u32,
        now_ms: u64,
    ) -> Result<WaitOutcome, Error> {
        self.waitpid_inner(
            caller_host,
            caller_pid,
            selector,
            options,
            Some(now_ms),
            |_| false,
        )
    }

    /// POSIX `waitpid(selector, options)` with an optional filter that defers reaping selected
    /// zombie PIDs (used so wildcard PID 1 reaping does not steal a host-waited child mid-flight
    /// between `exit(pid)` and `reap_init_child(pid)`).
    pub fn waitpid_excluding(
        &mut self,
        caller_host: &str,
        caller_pid: u32,
        selector: i32,
        options: u32,
        skip_zombie: impl FnMut(u32) -> bool,
    ) -> Result<WaitOutcome, Error> {
        self.waitpid_inner(
            caller_host,
            caller_pid,
            selector,
            options,
            None,
            skip_zombie,
        )
    }

    fn waitpid_inner(
        &mut self,
        caller_host: &str,
        caller_pid: u32,
        selector: i32,
        options: u32,
        reap_expired_host_at_ms: Option<u64>,
        mut skip_zombie: impl FnMut(u32) -> bool,
    ) -> Result<WaitOutcome, Error> {
        if options & !(WNOHANG | WUNTRACED | WCONTINUED) != 0 {
            return Err(Errno::EINVAL.into());
        }
        let caller_pgid = self.verify_owner(caller_host, caller_pid)?.pgid;
        let matching: Vec<u32> = self
            .procs
            .values()
            .filter(|p| {
                let host_excluded = caller_pid == 1
                    && selector == -1
                    && p.wait_owner == WaitOwner::Host
                    && !reap_expired_host_at_ms.is_some_and(|now_ms| {
                        p.state == ProcState::Zombie
                            && self
                                .host_wait_grace_until_ms
                                .get(&p.pid)
                                .is_none_or(|&until| now_ms >= until)
                    });
                p.ppid == caller_pid
                    && !host_excluded
                    && match selector {
                        s if s > 0 => p.pid == s as u32,
                        0 => p.pgid == caller_pgid,
                        -1 => true,
                        s => p.pgid == s.unsigned_abs(),
                    }
            })
            .map(|p| p.pid)
            .collect();
        if matching.is_empty() {
            return Err(Errno::ECHILD.into());
        }
        for cpid in &matching {
            if skip_zombie(*cpid) {
                continue;
            }
            if let Some(child) = self.procs.get(cpid)
                && child.state == ProcState::Zombie
            {
                let reaped = self.procs.remove(cpid).unwrap();
                self.host_wait_grace_until_ms.remove(cpid);
                self.refresh_pending_pids.remove(cpid);
                self.prune_retired_and_notify();
                return Ok(WaitOutcome::Reaped(Box::new(reaped.to_abi_proc())));
            }
        }
        for cpid in &matching {
            if let Some(child) = self.procs.get_mut(cpid) {
                if (options & WUNTRACED) != 0
                    && let Some(WaitEvent::Stopped { signal }) = child.wait_event
                {
                    child.wait_event = None;
                    return Ok(WaitOutcome::Event {
                        pid: *cpid,
                        status: ((signal as i32) << 8) | 0x7f,
                    });
                }
                if (options & WCONTINUED) != 0
                    && matches!(child.wait_event, Some(WaitEvent::Continued))
                {
                    child.wait_event = None;
                    return Ok(WaitOutcome::Event {
                        pid: *cpid,
                        status: 0xffff,
                    });
                }
            }
        }
        Ok(WaitOutcome::Pending)
    }

    /// Host reap for direct PID 1 children (`EPERM` if non-owner, `ECHILD` if `ppid != 1` or
    /// owned by its parent process rather than the host executor).
    pub fn reap_init_child(
        &mut self,
        caller_host: &str,
        caller_cred: &Identity,
        pid: u32,
    ) -> Result<Proc, Error> {
        let target = self.procs.get(&pid).ok_or(Errno::ECHILD)?;
        if target.ppid != 1 || target.wait_owner != WaitOwner::Host {
            return Err(Errno::ECHILD.into());
        }
        if target.owner_host != caller_host
            || !may_manage_process(caller_cred, target.cred.identity.id)
        {
            return Err(Errno::EPERM.into());
        }
        if target.state != ProcState::Zombie {
            return Err(Errno::EAGAIN.into());
        }
        let reaped = self.procs.remove(&pid).unwrap();
        self.host_wait_grace_until_ms.remove(&pid);
        self.refresh_pending_pids.remove(&pid);
        self.prune_retired_and_notify();
        Ok(reaped.to_abi_proc())
    }

    /// Signal delivery (`signal` in `0..=31`, `EINVAL` > 31; `EPERM` unless `may_manage_process`
    /// or `SIGCONT` in same session; `SIGKILL` ends immediately; `SIGSTOP`/`SIGTSTP`/`SIGCONT`
    /// update `state` and `wait_event`; standard signals coalesce with monotonic `sequence`).
    ///
    /// Also returns any remote tokens revoked as a result of `SIGKILL` via `kill_with_revocations`.
    pub fn kill(
        &mut self,
        caller_cred: &Identity,
        caller_pid: Option<u32>,
        target: Target<'_>,
        signal: u8,
        now: u64,
    ) -> Result<Vec<SignalDelivery>, Error> {
        let (deliveries, _) =
            self.kill_with_revocations(caller_cred, caller_pid, target, signal, now)?;
        Ok(deliveries)
    }

    /// Same as `kill`, additionally returning any remote tokens whose last live local holder
    /// was immediately terminated by `SIGKILL`.
    pub fn kill_with_revocations(
        &mut self,
        caller_cred: &Identity,
        caller_pid: Option<u32>,
        target: Target<'_>,
        signal: u8,
        now: u64,
    ) -> Result<(Vec<SignalDelivery>, Vec<String>), Error> {
        if signal > 31 {
            return Err(Errno::EINVAL.into());
        }
        let caller_sid = caller_pid.and_then(|p| self.procs.get(&p).map(|pr| pr.sid));
        let candidates: Vec<u32> = match target {
            Target::Job(_) => return Err(Errno::EINVAL.into()),
            Target::Pid(0) => {
                let cpid = caller_pid.ok_or(Errno::ESRCH)?;
                let pgid = self.procs.get(&cpid).ok_or(Errno::ESRCH)?.pgid;
                self.procs
                    .values()
                    .filter(|p| p.pgid == pgid && p.state != ProcState::Zombie)
                    .map(|p| p.pid)
                    .collect()
            }
            Target::Pid(pid) => {
                if !self.procs.contains_key(&pid) {
                    return Err(Errno::ESRCH.into());
                }
                vec![pid]
            }
            Target::Group(pgid) => {
                let list: Vec<u32> = self
                    .procs
                    .values()
                    .filter(|p| p.pgid == pgid && p.state != ProcState::Zombie)
                    .map(|p| p.pid)
                    .collect();
                if list.is_empty() {
                    return Err(Errno::ESRCH.into());
                }
                list
            }
            Target::All => {
                let list: Vec<u32> = self
                    .procs
                    .values()
                    .filter(|p| {
                        p.pid != 1 && Some(p.pid) != caller_pid && p.state != ProcState::Zombie
                    })
                    .map(|p| p.pid)
                    .collect();
                if list.is_empty() {
                    return Err(Errno::ESRCH.into());
                }
                list
            }
        };

        let mut permitted = Vec::new();
        for pid in &candidates {
            let Some(p) = self.procs.get(pid) else {
                continue;
            };
            if p.pid == 1 && (signal == SIGKILL || signal == SIGSTOP) {
                if matches!(target, Target::Pid(1)) {
                    return Err(Errno::EPERM.into());
                }
                continue;
            }
            let allowed = may_manage_process(caller_cred, p.cred.identity.id)
                || (signal == SIGCONT && caller_sid == Some(p.sid));
            if allowed {
                permitted.push(*pid);
            }
        }
        if permitted.is_empty() {
            return Err(Errno::EPERM.into());
        }
        if signal == 0 {
            return Ok((Vec::new(), Vec::new()));
        }

        let mut deliveries = Vec::new();
        let mut revoked_tokens = Vec::new();
        for pid in permitted {
            let Some(p) = self.procs.get(&pid) else {
                continue;
            };
            if p.state == ProcState::Zombie {
                continue;
            }
            if signal == SIGKILL {
                let host = p.owner_host.clone();
                self.next_signal_seq = self.next_signal_seq.saturating_add(1);
                deliveries.push(SignalDelivery {
                    pid,
                    owner_host: host,
                    signal: SIGKILL,
                    sequence: self.next_signal_seq,
                    killed: true,
                });
                let out = self.terminate_process(pid, 0, Some(SIGKILL), now)?;
                deliveries.extend(out.signals);
                revoked_tokens.extend(out.revoked_tokens);
                continue;
            }
            if signal == SIGSTOP {
                let ppid = p.ppid;
                let was_stopped = p.state == ProcState::Stopped;
                if let Some(p_mut) = self.procs.get_mut(&pid) {
                    p_mut.pending_signals.retain(|s| s.signal != SIGCONT);
                    if !was_stopped {
                        p_mut.state = ProcState::Stopped;
                        p_mut.wait_event = Some(WaitEvent::Stopped { signal: SIGSTOP });
                    }
                }
                if let Some(d) = self.queue_signal(pid, SIGSTOP) {
                    if let Some(p_mut) = self.procs.get_mut(&pid) {
                        p_mut.last_stop_seq = d.sequence;
                        p_mut.reported_stop_seq = d.sequence;
                    }
                    deliveries.push(d);
                }
                if !was_stopped
                    && ppid != 0
                    && let Some(d) = self.queue_signal(ppid, SIGCHLD)
                {
                    deliveries.push(d);
                }
                continue;
            }
            if signal == SIGCONT {
                let ppid = p.ppid;
                let was_stopped = p.state == ProcState::Stopped;
                if let Some(p_mut) = self.procs.get_mut(&pid) {
                    p_mut.pending_signals.retain(|s| !is_stop_signal(s.signal));
                    if was_stopped {
                        p_mut.state = ProcState::Running;
                        p_mut.wait_event = Some(WaitEvent::Continued);
                    }
                }
                if let Some(d) = self.queue_signal(pid, SIGCONT) {
                    if let Some(p_mut) = self.procs.get_mut(&pid) {
                        p_mut.last_cont_seq = d.sequence;
                    }
                    deliveries.push(d);
                }
                if was_stopped
                    && ppid != 0
                    && let Some(d) = self.queue_signal(ppid, SIGCHLD)
                {
                    deliveries.push(d);
                }
                continue;
            }
            if is_stop_signal(signal)
                && let Some(p_mut) = self.procs.get_mut(&pid)
            {
                p_mut.pending_signals.retain(|s| s.signal != SIGCONT);
            }
            if let Some(d) = self.queue_signal(pid, signal) {
                if is_stop_signal(signal)
                    && let Some(p_mut) = self.procs.get_mut(&pid)
                {
                    p_mut.last_stop_seq = d.sequence;
                }
                deliveries.push(d);
            }
        }
        Ok((deliveries, revoked_tokens))
    }

    /// Acknowledge delivered signals (`owner_host` verified; stale sequences never clear newer ones).
    pub fn ack_signals(
        &mut self,
        caller_host: &str,
        pid: u32,
        sequences: &[u64],
    ) -> Result<Vec<PendingSignal>, Error> {
        let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        if proc.owner_host != caller_host {
            return Err(Errno::ESRCH.into());
        }
        if !sequences.is_empty() {
            proc.pending_signals
                .retain(|s| !sequences.contains(&s.sequence));
        }
        Ok(proc.pending_signals.clone())
    }

    pub fn report_stopped(&mut self, caller_host: &str, pid: u32, signal: u8) -> Result<(), Error> {
        if !is_stop_signal(signal) {
            return Err(Errno::EINVAL.into());
        }
        let ppid = {
            let proc = self.procs.get(&pid).ok_or(Errno::ESRCH)?;
            if proc.owner_host != caller_host {
                return Err(Errno::ESRCH.into());
            }
            if proc.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            // Ignore duplicate stop reports for an already-stopped process or already-reported
            // signal, and never let a delayed stop report undo a newer `SIGCONT`.
            if proc.state == ProcState::Stopped
                || proc.last_cont_seq > proc.last_stop_seq
                || (proc.last_stop_seq > 0 && proc.reported_stop_seq >= proc.last_stop_seq)
            {
                return Ok(());
            }
            let stop_seq = if proc.last_stop_seq > 0 {
                proc.last_stop_seq
            } else {
                self.next_signal_seq = self.next_signal_seq.saturating_add(1);
                self.next_signal_seq
            };
            let proc = self.procs.get_mut(&pid).unwrap();
            proc.last_stop_seq = stop_seq;
            proc.reported_stop_seq = stop_seq;
            proc.state = ProcState::Stopped;
            proc.wait_event = Some(WaitEvent::Stopped { signal });
            proc.ppid
        };
        if ppid != 0 {
            let _ = self.queue_signal(ppid, SIGCHLD);
        }
        Ok(())
    }

    pub fn getpgid(
        &self,
        caller_host: &str,
        caller_pid: u32,
        target_pid: i32,
    ) -> Result<u32, Error> {
        let caller = self.verify_owner(caller_host, caller_pid)?;
        if target_pid < 0 {
            return Err(Errno::EINVAL.into());
        }
        if target_pid == 0 {
            return Ok(caller.pgid);
        }
        let target = self.procs.get(&(target_pid as u32)).ok_or(Errno::ESRCH)?;
        if caller.cred.identity.id != 0 && target.sid != caller.sid {
            return Err(Errno::EPERM.into());
        }
        Ok(target.pgid)
    }

    pub fn getsid(
        &self,
        caller_host: &str,
        caller_pid: u32,
        target_pid: i32,
    ) -> Result<u32, Error> {
        let caller = self.verify_owner(caller_host, caller_pid)?;
        if target_pid < 0 {
            return Err(Errno::EINVAL.into());
        }
        if target_pid == 0 {
            return Ok(caller.sid);
        }
        let target = self.procs.get(&(target_pid as u32)).ok_or(Errno::ESRCH)?;
        if caller.cred.identity.id != 0 && target.sid != caller.sid {
            return Err(Errno::EPERM.into());
        }
        Ok(target.sid)
    }

    pub fn setpgid(
        &mut self,
        caller_host: &str,
        caller_pid: u32,
        pid: i32,
        pgid: i32,
    ) -> Result<(), Error> {
        if pid < 0 || pgid < 0 {
            return Err(Errno::EINVAL.into());
        }
        let caller = self.verify_owner(caller_host, caller_pid)?.clone();
        let target_pid = if pid == 0 { caller_pid } else { pid as u32 };
        let new_pgid = if pgid == 0 { target_pid } else { pgid as u32 };
        let target = self.procs.get(&target_pid).ok_or(Errno::ESRCH)?.clone();
        if target.state == ProcState::Zombie {
            return Err(Errno::ESRCH.into());
        }
        if target_pid != caller_pid {
            if target.ppid != caller_pid {
                return Err(Errno::ESRCH.into());
            }
            if target.sid != caller.sid {
                return Err(Errno::EPERM.into());
            }
            if target.execed {
                return Err(Errno::EACCES.into());
            }
        }
        // A session leader cannot change its process group.
        if target.pid == target.sid {
            return Err(Errno::EPERM.into());
        }
        // Target pgid must either be `target_pid` itself or an existing group in the same session.
        if new_pgid != target_pid {
            let group_exists = self
                .procs
                .values()
                .any(|p| p.state != ProcState::Zombie && p.pgid == new_pgid && p.sid == caller.sid);
            if !group_exists {
                return Err(Errno::EPERM.into());
            }
        }
        let mut candidate_pgroups = BTreeSet::new();
        candidate_pgroups.insert((target.sid, target.pgid));
        candidate_pgroups.insert((target.sid, new_pgid));
        for child in self.procs.values() {
            if child.ppid == target_pid && child.state != ProcState::Zombie {
                candidate_pgroups.insert((child.sid, child.pgid));
            }
        }
        let was_orphaned = self.snapshot_pgroup_orphan_state(&candidate_pgroups);
        {
            let proc = self.procs.get_mut(&target_pid).unwrap();
            proc.pgid = new_pgid;
            proc.bootstrap_eligible = false;
        }
        let _ = self.notify_newly_orphaned_stopped_groups(&candidate_pgroups, &was_orphaned);
        Ok(())
    }

    pub fn setsid(&mut self, caller_host: &str, caller_pid: u32) -> Result<u32, Error> {
        let caller = self.verify_owner(caller_host, caller_pid)?.clone();
        if caller.state == ProcState::Zombie {
            return Err(Errno::ESRCH.into());
        }
        // Fail with EPERM if any process already has pgid == caller_pid.
        let is_group_leader = self
            .procs
            .values()
            .any(|p| p.state != ProcState::Zombie && p.pgid == caller_pid);
        if is_group_leader {
            return Err(Errno::EPERM.into());
        }
        let mut candidate_pgroups = BTreeSet::new();
        candidate_pgroups.insert((caller.sid, caller.pgid));
        for child in self.procs.values() {
            if child.ppid == caller_pid && child.state != ProcState::Zombie {
                candidate_pgroups.insert((child.sid, child.pgid));
            }
        }
        let was_orphaned = self.snapshot_pgroup_orphan_state(&candidate_pgroups);
        {
            let proc = self.procs.get_mut(&caller_pid).unwrap();
            proc.sid = caller_pid;
            proc.pgid = caller_pid;
            proc.ctty = None;
            proc.bootstrap_eligible = false;
        }
        let _ = self.notify_newly_orphaned_stopped_groups(&candidate_pgroups, &was_orphaned);
        Ok(caller_pid)
    }

    /// Bootstrap a fresh pipeline's shared session & process group (`leader = pids[0]`).
    pub fn bootstrap_session(&mut self, caller_host: &str, pids: &[u32]) -> Result<u32, Error> {
        if pids.is_empty() {
            return Err(Errno::EINVAL.into());
        }
        let leader = pids[0];
        let mut seen = BTreeSet::new();
        let mut expected_uid = None;
        for &pid in pids {
            if !seen.insert(pid) {
                return Err(Errno::EINVAL.into());
            }
            let p = self.verify_owner(caller_host, pid)?;
            if !p.bootstrap_eligible || p.ppid != 1 || p.state == ProcState::Zombie {
                return Err(Errno::EPERM.into());
            }
            match expected_uid {
                None => expected_uid = Some(p.cred.identity.id),
                Some(uid) if uid != p.cred.identity.id => return Err(Errno::EPERM.into()),
                _ => {}
            }
        }
        for &pid in pids {
            if let Some(p) = self.procs.get_mut(&pid) {
                p.sid = leader;
                p.pgid = leader;
                p.bootstrap_eligible = false;
            }
        }
        Ok(leader)
    }

    pub fn set_tty(
        &mut self,
        caller_host: &str,
        pid: u32,
        tty: u32,
        fds: Vec<u32>,
    ) -> Result<(), Error> {
        let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        if proc.owner_host != caller_host {
            return Err(Errno::ESRCH.into());
        }
        if proc.state == ProcState::Zombie {
            return Err(Errno::ESRCH.into());
        }
        proc.ctty = Some(tty);
        proc.tty_fds = fds;
        Ok(())
    }

    pub fn prctl(
        &mut self,
        caller_host: &str,
        pid: u32,
        option: u32,
        value: u32,
    ) -> Result<u32, Error> {
        let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        if proc.owner_host != caller_host {
            return Err(Errno::ESRCH.into());
        }
        match option {
            PR_SET_CHILD_SUBREAPER => {
                proc.subreaper = value != 0;
                Ok(u32::from(proc.subreaper))
            }
            PR_GET_CHILD_SUBREAPER => Ok(u32::from(proc.subreaper)),
            _ => Err(Errno::EINVAL.into()),
        }
    }

    /// Detach PID 1's active host (e.g. `machine_init_leave`), resetting PID 1 to placeholder
    /// `"boot"` owner so newly orphaned processes fall back to host reaping rather than leaking.
    pub fn detach_init_host(&mut self) {
        if let Some(init) = self.procs.get_mut(&1) {
            init.owner_host = "boot".into();
        }
    }

    /// Monotonically cap a process's permitted remote scope (e.g., from `UnitSpec.grant.cloud_scope`).
    /// Never widens an existing cap; attenuates `cloud_access` and revokes any ambient remote cred
    /// that exceeds the new cap.
    pub fn set_remote_scope_cap(
        &mut self,
        caller_host: &str,
        pid: u32,
        scope: RemoteScope,
    ) -> Result<Vec<String>, Error> {
        let dropped_token = {
            let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            if proc.owner_host != caller_host || proc.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            // R7-H14 / R7-H15 (#134): Reject malformed inactive `volume_ids` and enforce
            // `RemoteScope::preserves_volume_pin_for_control` on every monotonic cap narrowing.
            if !scope.volumes && !scope.volume_ids.is_empty() {
                return Err(Errno::EINVAL.into());
            }
            let effective = match &proc.cred.allowed_remote_scope {
                Some(existing) => {
                    if !existing.contains(&scope) {
                        return Err(Errno::EPERM.into());
                    }
                    let narrowed = intersect_remote_scope(existing, &scope);
                    if !existing.contains(&narrowed)
                        || !existing.preserves_volume_pin_for_control(&scope, &narrowed)
                    {
                        return Err(Errno::EPERM.into());
                    }
                    narrowed
                }
                None => scope,
            };
            let old_token = proc.cred.remote.as_ref().map(|r| r.token.clone());
            proc.cred.cloud_access &= effective.cloud_fs;
            let clear_remote = proc.cred.remote.as_ref().is_some_and(|rem| {
                let narrowed = intersect_remote_scope(&effective, &rem.scope);
                (rem.cloud_access && !effective.cloud_fs)
                    || !effective.contains(&rem.scope)
                    || !effective.preserves_volume_pin_for_control(&rem.scope, &narrowed)
                    || (!effective.volume_ids.is_empty()
                        && !(rem.scope.volumes && !rem.scope.volume_ids.is_empty())
                        && (rem.scope.cloud_fs
                            || rem.scope.registry_pull
                            || rem.scope.registry_push
                            || rem.scope.containers
                            || rem.scope.relay
                            || !rem.scope.devices.is_empty()
                            || rem.scope.has_cluster()))
            });
            if clear_remote || effective.is_empty() {
                proc.cred.remote = None;
            }
            if effective.is_empty() {
                self.refresh_pending_pids.remove(&pid);
            }
            proc.cred.allowed_remote_scope = Some(effective);
            old_token.filter(|old| {
                proc.cred.remote.as_ref().map(|r| r.token.as_str()) != Some(old.as_str())
            })
        };
        let mut revoked = Vec::new();
        if let Some(tok) = dropped_token
            && !self.token_has_live_holder(&tok)
        {
            revoked.push(tok);
        }
        Ok(revoked)
    }

    /// Local credential update (Contract §2.4): non-root callers cannot alter local UID/GID/groups;
    /// privilege drop clears ambient `remote` unless `explicit_remote` is passed with
    /// `rem.cloud_access <= prev_cloud_access`. Returns any remote token whose last live local
    /// holder just dropped it so the host revokes it immediately via `ServiceAuth v2`.
    pub fn set_cred(
        &mut self,
        caller_host: &str,
        pid: u32,
        identity: Identity,
        explicit_remote: Option<RemoteCredRef>,
    ) -> Result<Vec<String>, Error> {
        self.set_cred_inner(caller_host, pid, identity, explicit_remote, false)
    }

    /// Kernel-authenticated credential transition used exclusively AFTER `LocalAccountStore`
    /// verifies `/etc/shadow` or `/etc/sudoers` (`Call::Login`, `Call::Sudo`). Still strictly
    /// enforces monotonic `cloud_access` and clears/revokes dropped remote credentials.
    pub fn set_authenticated_cred(
        &mut self,
        caller_host: &str,
        pid: u32,
        identity: Identity,
        explicit_remote: Option<RemoteCredRef>,
    ) -> Result<Vec<String>, Error> {
        self.set_cred_inner(caller_host, pid, identity, explicit_remote, true)
    }

    /// Bind a newly minted remote service credential onto `pid` WITHOUT mutating local identity
    /// or poisoning `proc.cred.cloud_access` when the Cloud session has `cloud_fs: false` (e.g.
    /// `CloudControl` / `Volumes` portal tokens carry `rem.cloud_access == false` while the
    /// process itself retains its cloud portal capability `proc.cred.cloud_access == true`).
    ///
    /// Monotonicity is preserved strictly: a process with `cloud_access == false` can never gain
    /// `cloud_access == true` or bind a remote credential with `rem.cloud_access == true`, and
    /// `rem.scope` must fit within `allowed_remote_scope`.
    pub fn bind_minted_remote(
        &mut self,
        caller_host: &str,
        pid: u32,
        rem: RemoteCredRef,
    ) -> Result<Vec<String>, Error> {
        let dropped_token = {
            let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            if proc.owner_host != caller_host || proc.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            let prev_cloud_access = proc.cred.cloud_access;
            if (rem.cloud_access && !prev_cloud_access)
                || proc
                    .cred
                    .allowed_remote_scope
                    .as_ref()
                    .is_some_and(|cap| !cap.contains(&rem.scope))
            {
                return Err(Errno::EPERM.into());
            }
            let old_token = proc.cred.remote.as_ref().map(|r| r.token.clone());
            proc.cred.remote = Some(rem);
            self.refresh_pending_pids.remove(&pid);
            old_token.filter(|old| {
                proc.cred.remote.as_ref().map(|r| r.token.as_str()) != Some(old.as_str())
            })
        };
        let mut revoked = Vec::new();
        if let Some(tok) = dropped_token
            && !self.token_has_live_holder(&tok)
        {
            revoked.push(tok);
        }
        Ok(revoked)
    }

    fn set_cred_inner(
        &mut self,
        caller_host: &str,
        pid: u32,
        identity: Identity,
        explicit_remote: Option<RemoteCredRef>,
        authenticated: bool,
    ) -> Result<Vec<String>, Error> {
        let dropped_token = {
            let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            if proc.owner_host != caller_host {
                return Err(Errno::ESRCH.into());
            }
            if proc.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            let prev_uid = proc.cred.identity.id;
            let prev_gid = proc.cred.identity.group;
            let prev_groups = proc.cred.identity.groups.clone();
            let prev_cloud_access = proc.cred.cloud_access;
            let old_token = proc.cred.remote.as_ref().map(|r| r.token.clone());
            let identity_changed = identity.id != prev_uid
                || identity.group != prev_gid
                || identity.groups != prev_groups;

            // Non-root processes can NEVER change local UID, GID, or supplementary groups
            // without kernel authentication (`Call::Login` / `Call::Sudo`).
            if !authenticated && identity_changed && prev_uid != 0 {
                return Err(Errno::EPERM.into());
            }
            // Monotonic cloud_access: explicit_remote can never re-enable cloud_access on a
            // process that already has `cloud_access == false`.
            if let Some(ref rem) = explicit_remote
                && ((rem.cloud_access && !prev_cloud_access)
                    || proc
                        .cred
                        .allowed_remote_scope
                        .as_ref()
                        .is_some_and(|cap| !cap.contains(&rem.scope)))
            {
                return Err(Errno::EPERM.into());
            }

            proc.cred.identity = identity;
            match explicit_remote {
                Some(rem) => {
                    proc.cred.cloud_access = prev_cloud_access && rem.cloud_access;
                    proc.cred.remote = Some(rem);
                    self.refresh_pending_pids.remove(&pid);
                }
                None if identity_changed => {
                    // Contract §2.4: privilege drop MUST clear ambient remote credential and strip
                    // any existing remote scope cap (while leaving `None` intact so `grant.user` ->
                    // `set_remote_scope_cap` and `os-native` `login`/`sudo` are not poisoned).
                    proc.cred.remote = None;
                    proc.cred.cloud_access = false;
                    self.refresh_pending_pids.remove(&pid);
                    if let Some(cap) = &mut proc.cred.allowed_remote_scope {
                        *cap = intersect_remote_scope(cap, &RemoteScope::default());
                    }
                }
                None => {}
            }
            old_token.filter(|old| {
                proc.cred.remote.as_ref().map(|r| r.token.as_str()) != Some(old.as_str())
            })
        };

        let mut revoked = Vec::new();
        if let Some(tok) = dropped_token
            && !self.token_has_live_holder(&tok)
        {
            revoked.push(tok);
        }
        Ok(revoked)
    }

    /// Hydrate an uninitialized local guest (`uid == GUEST`, 65534) to a server-assigned
    /// per-session guest identity (`is_guest_id(identity.id)`) while binding its remote credential.
    /// Rejects any non-guest source or target identity with `EPERM`.
    pub fn hydrate_guest_identity(
        &mut self,
        caller_host: &str,
        pid: u32,
        identity: Identity,
        explicit_remote: Option<RemoteCredRef>,
    ) -> Result<Vec<String>, Error> {
        let dropped_token = {
            let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
            if proc.owner_host != caller_host {
                return Err(Errno::ESRCH.into());
            }
            if proc.state == ProcState::Zombie {
                return Err(Errno::ESRCH.into());
            }
            let prev_uid = proc.cred.identity.id;
            let prev_cloud_access = proc.cred.cloud_access;
            if prev_uid != os_core::permissions::GUEST
                || !os_core::permissions::is_guest_id(identity.id)
            {
                return Err(Errno::EPERM.into());
            }
            if let Some(ref rem) = explicit_remote
                && ((rem.cloud_access && !prev_cloud_access)
                    || proc
                        .cred
                        .allowed_remote_scope
                        .as_ref()
                        .is_some_and(|cap| !cap.contains(&rem.scope)))
            {
                return Err(Errno::EPERM.into());
            }
            let old_token = proc.cred.remote.as_ref().map(|r| r.token.clone());
            proc.cred.identity = identity;
            if let Some(rem) = explicit_remote {
                proc.cred.cloud_access = prev_cloud_access && rem.cloud_access;
                proc.cred.remote = Some(rem);
                self.refresh_pending_pids.remove(&pid);
            }
            old_token.filter(|old| {
                proc.cred.remote.as_ref().map(|r| r.token.as_str()) != Some(old.as_str())
            })
        };

        let mut revoked = Vec::new();
        if let Some(tok) = dropped_token
            && !self.token_has_live_holder(&tok)
        {
            revoked.push(tok);
        }
        Ok(revoked)
    }

    /// Immediately clear `cloud_access` and any remote credential from a live process (e.g. when
    /// ending a login scope), returning any token whose last live holder just dropped it.
    pub fn clear_remote_access(&mut self, pid: u32) -> Vec<String> {
        let old_token = {
            let Some(proc) = self.procs.get_mut(&pid) else {
                return Vec::new();
            };
            proc.cred.cloud_access = false;
            self.refresh_pending_pids.remove(&pid);
            if let Some(cap) = &mut proc.cred.allowed_remote_scope {
                *cap = intersect_remote_scope(cap, &RemoteScope::default());
            }
            proc.cred.remote.take().map(|r| r.token)
        };
        let mut revoked = Vec::new();
        if let Some(tok) = old_token
            && !self.token_has_live_holder(&tok)
        {
            revoked.push(tok);
        }
        revoked
    }

    /// Grant or revoke PID 1 (`init`) initial `cloud_access` when Stage 1 mounts a `cloudfs` `/`
    /// sysroot. Strictly scoped to PID 1 (`INIT`); when disabling, also drops any remote token.
    pub fn set_init_cloud_access(&mut self, cloud_access: bool) {
        if let Some(proc) = self.procs.get_mut(&1) {
            proc.cred.cloud_access = cloud_access;
            if !cloud_access {
                proc.cred.remote = None;
            }
        }
    }

    /// Kernel-only helper used exclusively when PID 1 drops credentials via `grant.user` to the
    /// active Cloud session owner on a `cloudfs` `/` root (leaves `remote = None` so the child
    /// lazily mints its own non-elevated `ServiceAuth v2` token on first CloudFS access).
    pub fn enable_cloud_root_service_access(
        &mut self,
        caller_host: &str,
        pid: u32,
    ) -> Result<(), Error> {
        let proc = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        if proc.owner_host != caller_host || proc.state == ProcState::Zombie {
            return Err(Errno::ESRCH.into());
        }
        if proc.cred.identity.id == os_core::permissions::GUEST {
            return Err(Errno::EPERM.into());
        }
        proc.cred.remote = None;
        proc.cred.cloud_access = true;
        Ok(())
    }

    /// Local `memory.max` linear-memory reservation (`resources-v1`, 64 KiB aligned).
    pub fn reserve_memory(&mut self, caller_host: &str, pid: u32, bytes: u64) -> Result<(), Error> {
        let _ = self.reserve_memory_effects(caller_host, pid, bytes, false, 0)?;
        Ok(())
    }

    /// Local `memory.max` linear-memory reservation returning a unified [`CgroupEffectBatch`].
    ///
    /// - Updates `memory.peak` hierarchically across all ancestors on success.
    /// - On breach: increments `memory.events max` and notifies `memory.events` watches.
    /// - When `trigger_oom` is `true` and a hard limit is breached, triggers hierarchical OOM-kill
    ///   enforcement via [`Self::enforce_memory_oom`], populating `CgroupEffectBatch` with
    ///   `oom_kills`, `signals` (`SIGKILL`), `revoked_tokens`, and `watch_events`.
    /// Reserve linear memory for `pid`, separating admission success/failure from all resulting
    /// host-visible [`CgroupEffectBatch`] actions (watch notifications, OOM `SIGKILL`s, token
    /// revocations) so callers NEVER confuse an OOM rejection with an admitted reservation and
    /// NEVER drop watch/kill effects on error!
    pub fn reserve_memory_with_effects(
        &mut self,
        caller_host: &str,
        pid: u32,
        bytes: u64,
        trigger_oom: bool,
        now: u64,
    ) -> (Result<(), Error>, CgroupEffectBatch) {
        let aligned = match align_memory(bytes) {
            Ok(v) => v,
            Err(e) => return (Err(e), CgroupEffectBatch::default()),
        };
        let (cg, current_mem, runtime_tracked) = {
            let proc = match self.verify_owner(caller_host, pid) {
                Ok(p) => p,
                Err(e) => return (Err(e), CgroupEffectBatch::default()),
            };
            if proc.state == ProcState::Zombie {
                return (Err(Errno::ESRCH.into()), CgroupEffectBatch::default());
            }
            (proc.cgroup.clone(), proc.memory_bytes, proc.runtime_tracked)
        };
        let mut batch = CgroupEffectBatch::default();
        if aligned > current_mem {
            let delta = aligned - current_mem;
            let mem_by_anc: BTreeMap<String, u64> = ancestors(&cg)
                .into_iter()
                .map(|a| {
                    let m = self.subtree_memory_bytes(&a);
                    (a, m)
                })
                .collect();
            if let Err((breached, err)) = self.cgroups.check_memory_admit_and_record(
                None,
                &cg,
                delta,
                runtime_tracked,
                |root| mem_by_anc.get(root).copied().unwrap_or(0),
            ) {
                if let Some(anc) = breached {
                    for ev_anc in ancestors(&anc) {
                        batch.push_watch(ev_anc.clone(), Some("memory.events"), IN_MODIFY);
                        self.watches
                            .notify_cgroup_event(&ev_anc, Some("memory.events"), IN_MODIFY);
                    }
                    if trigger_oom {
                        let oom_batch = self.enforce_memory_oom_target(&anc, Some(pid), now);
                        batch.merge(oom_batch);
                        // If the requesting process was killed or the growth STILL exceeds limits,
                        // return the admission error (`EAGAIN`) while preserving all OOM effects in `batch`.
                        let still_live = self
                            .procs
                            .get(&pid)
                            .is_some_and(|p| p.state != ProcState::Zombie);
                        if !still_live {
                            return (Err(err), batch);
                        }
                        let post_mem: BTreeMap<String, u64> = ancestors(&cg)
                            .into_iter()
                            .map(|a| {
                                let m = self.subtree_memory_bytes(&a);
                                (a, m)
                            })
                            .collect();
                        if self
                            .cgroups
                            .check_memory_admit(None, &cg, delta, runtime_tracked, |root| {
                                post_mem.get(root).copied().unwrap_or(0)
                            })
                            .is_err()
                        {
                            return (Err(err), batch);
                        }
                    } else {
                        return (Err(err), batch);
                    }
                } else {
                    return (Err(err), batch);
                }
            }
        }
        self.procs.get_mut(&pid).unwrap().memory_bytes = aligned;
        let mem_by_anc: BTreeMap<String, u64> = ancestors(&cg)
            .into_iter()
            .map(|a| {
                let m = self.subtree_memory_bytes(&a);
                (a, m)
            })
            .collect();
        self.cgroups
            .update_memory_peak(&cg, |root| mem_by_anc.get(root).copied().unwrap_or(0));
        (Ok(()), batch)
    }

    pub fn reserve_memory_effects(
        &mut self,
        caller_host: &str,
        pid: u32,
        bytes: u64,
        trigger_oom: bool,
        now: u64,
    ) -> Result<CgroupEffectBatch, Error> {
        let (res, batch) =
            self.reserve_memory_with_effects(caller_host, pid, bytes, trigger_oom, now);
        res.map(|()| batch)
    }

    /// Enforce `memory.max` on `path` (and its subtree), killing the largest live non-PID-1
    /// consumer(s) until subtree usage fits within `memory.max` and returning all resulting
    /// `SIGKILL` deliveries, OOM events, remote token revocations, and watch events.
    pub fn enforce_memory_oom(&mut self, path: &str, now: u64) -> CgroupEffectBatch {
        self.enforce_memory_oom_target(path, None, now)
    }

    fn enforce_memory_oom_target(
        &mut self,
        path: &str,
        fallback_victim: Option<u32>,
        now: u64,
    ) -> CgroupEffectBatch {
        let mut batch = CgroupEffectBatch::default();
        let Ok(norm) = normalize_cgroup_path(path) else {
            return batch;
        };
        let Some(limit) = self.cgroups.get(&norm).and_then(|g| g.memory_max) else {
            return batch;
        };

        let mut killed_any = false;
        let mut guard = 0usize;
        while guard < PROC_MAX {
            guard += 1;
            let usage = self.subtree_memory_bytes(&norm);
            let need_kill = usage > limit || (!killed_any && fallback_victim.is_some());
            if !need_kill {
                break;
            }
            // Select largest live non-PID-1 memory consumer in subtree (tie-break: highest PID).
            let victim = self
                .procs
                .values()
                .filter(|p| {
                    p.pid != 1 && p.state != ProcState::Zombie && in_subtree(&p.cgroup, &norm)
                })
                .max_by_key(|p| (p.memory_bytes, p.pid))
                .map(|p| (p.pid, p.owner_host.clone()))
                .or_else(|| {
                    fallback_victim.and_then(|vpid| {
                        self.procs
                            .get(&vpid)
                            .filter(|p| p.pid != 1 && p.state != ProcState::Zombie)
                            .map(|p| (p.pid, p.owner_host.clone()))
                    })
                });
            let Some((vpid, vhost)) = victim else {
                if !killed_any {
                    self.cgroups.record_memory_oom_event(&norm, false);
                    batch.push_watch(norm.clone(), Some("memory.events"), IN_MODIFY);
                    self.watches
                        .notify_cgroup_event(&norm, Some("memory.events"), IN_MODIFY);
                }
                break;
            };
            killed_any = true;
            self.cgroups.record_memory_oom_event(&norm, true);
            batch.oom_kills.push(OomKillEvent {
                cgroup_path: norm.clone(),
                victim_pid: vpid,
                limit_bytes: limit,
                usage_bytes: usage,
            });
            self.next_signal_seq = self.next_signal_seq.saturating_add(1);
            batch.signals.push(SignalDelivery {
                pid: vpid,
                owner_host: vhost,
                signal: SIGKILL,
                sequence: self.next_signal_seq,
                killed: true,
            });
            if let Ok(out) = self.terminate_process(vpid, 0, Some(SIGKILL), now) {
                batch.signals.extend(out.signals);
                for tok in out.revoked_tokens {
                    if !batch.revoked_tokens.contains(&tok) {
                        batch.revoked_tokens.push(tok);
                    }
                }
            }
            batch.push_watch(norm.clone(), Some("memory.events"), IN_MODIFY);
            self.watches
                .notify_cgroup_event(&norm, Some("memory.events"), IN_MODIFY);
            batch.push_watch(norm.clone(), Some("cgroup.events"), IN_MODIFY);
            self.watches
                .notify_cgroup_event(&norm, Some("cgroup.events"), IN_MODIFY);
            if fallback_victim.is_some() && self.subtree_memory_bytes(&norm) <= limit {
                break;
            }
        }
        batch
    }

    // Local cgroup v2 policy (`pids.max`, `memory.max`, `io.max`, `cpu.max`, `cpu.weight`,
    // `cgroup.freeze`, `devices.*`, `cgroup.kill`).
    pub fn cgroup_create(
        &mut self,
        cred: &Identity,
        owner_pid: Option<u32>,
        path: &str,
        controllers: Option<&str>,
        lifetime: Option<CgroupLifetime>,
    ) -> Result<(), Error> {
        self.cgroups
            .create(cred, owner_pid, path, controllers, lifetime)?;
        if let Ok(norm) = normalize_cgroup_path(path) {
            let nodes = self.cgroups.ancestors_sched_nodes(&norm);
            if let Some(leaf) = nodes.into_iter().last() {
                self.scheduler.sync_cgroup(leaf, 0);
            }
        }
        Ok(())
    }

    pub fn cgroup_remove(&mut self, cred: &Identity, path: &str) -> Result<(), Error> {
        let _ = self.cgroup_remove_effects(cred, path)?;
        Ok(())
    }

    pub fn cgroup_remove_effects(
        &mut self,
        cred: &Identity,
        path: &str,
    ) -> Result<CgroupEffectBatch, Error> {
        let norm = normalize_cgroup_path(path)?;
        let old_id = self.cgroups.get(&norm).map(|g| g.id);
        let proc_cgroups: Vec<String> = self.procs.values().map(|p| p.cgroup.clone()).collect();
        self.cgroups.remove(cred, &norm, |root| {
            proc_cgroups.iter().any(|cg| in_subtree(cg, root))
        })?;
        if let Some(id) = old_id {
            self.scheduler.remove_cgroup(id);
            self.io_pacer.remove_cgroup(id);
        }
        let mut batch = CgroupEffectBatch::default();
        batch.push_watch(norm.clone(), None, IN_DELETE_SELF);
        self.watches
            .notify_cgroup_event(&norm, None, IN_DELETE_SELF);
        Ok(batch)
    }

    pub fn cgroup_set(
        &mut self,
        cred: &Identity,
        path: &str,
        key: &str,
        value: &str,
        now: u64,
    ) -> Result<Vec<SignalDelivery>, Error> {
        let batch = self.cgroup_set_effects(cred, path, key, value, now)?;
        Ok(batch.signals)
    }

    /// Same as `cgroup_set`, also returning revoked remote tokens if `cgroup.kill` or OOM
    /// terminated the last holder of a remote credential.
    pub fn cgroup_set_with_revocations(
        &mut self,
        cred: &Identity,
        path: &str,
        key: &str,
        value: &str,
        now: u64,
    ) -> Result<(Vec<SignalDelivery>, Vec<String>), Error> {
        let batch = self.cgroup_set_effects(cred, path, key, value, now)?;
        Ok((batch.signals, batch.revoked_tokens))
    }

    /// Unified cgroup control mutation returning a complete [`CgroupEffectBatch`] (signals,
    /// remote token revocations, freeze/thaw transitions, scheduler invalidations, I/O policy
    /// changes, OOM kills, and inotify watch events).
    pub fn cgroup_set_effects(
        &mut self,
        cred: &Identity,
        path: &str,
        key: &str,
        value: &str,
        now: u64,
    ) -> Result<CgroupEffectBatch, Error> {
        let untracked_cgroups: Vec<String> = self
            .procs
            .values()
            .filter(|p| p.state != ProcState::Zombie && !p.runtime_tracked)
            .map(|p| p.cgroup.clone())
            .collect();
        let direct_live_cgroups: BTreeSet<String> = self
            .procs
            .values()
            .filter(|p| p.state != ProcState::Zombie)
            .map(|p| p.cgroup.clone())
            .collect();
        let norm_preview = normalize_cgroup_path(path).ok();
        let prev_effective_frozen: BTreeMap<String, bool> = norm_preview
            .as_deref()
            .map(|root| {
                self.cgroups
                    .all_paths()
                    .into_iter()
                    .filter(|p| in_subtree(p, root))
                    .map(|p| {
                        let f = self.is_cgroup_effectively_frozen(&p);
                        (p, f)
                    })
                    .collect()
            })
            .unwrap_or_default();

        let effect = self.cgroups.set_checked_full(
            cred,
            path,
            key,
            value,
            |root| untracked_cgroups.iter().any(|cg| in_subtree(cg, root)),
            |cg| direct_live_cgroups.contains(cg),
        )?;

        let mut batch = CgroupEffectBatch::default();
        match effect {
            CgroupSetEffect::None => {}
            CgroupSetEffect::KillSubtree(root) => {
                let victims: Vec<u32> = self
                    .procs
                    .values()
                    .filter(|p| {
                        p.pid != 1 && p.state != ProcState::Zombie && in_subtree(&p.cgroup, &root)
                    })
                    .map(|p| p.pid)
                    .collect();
                for vpid in victims {
                    if let Some(p) = self.procs.get(&vpid) {
                        if p.state == ProcState::Zombie {
                            continue;
                        }
                        let host = p.owner_host.clone();
                        self.next_signal_seq = self.next_signal_seq.saturating_add(1);
                        batch.signals.push(SignalDelivery {
                            pid: vpid,
                            owner_host: host,
                            signal: SIGKILL,
                            sequence: self.next_signal_seq,
                            killed: true,
                        });
                        let out = self.terminate_process(vpid, 0, Some(SIGKILL), now)?;
                        batch.signals.extend(out.signals);
                        for tok in out.revoked_tokens {
                            if !batch.revoked_tokens.contains(&tok) {
                                batch.revoked_tokens.push(tok);
                            }
                        }
                    }
                }
                batch.push_watch(root.clone(), Some("cgroup.events"), IN_MODIFY);
                self.watches
                    .notify_cgroup_event(&root, Some("cgroup.events"), IN_MODIFY);
            }
            CgroupSetEffect::IoPolicyChanged {
                path,
                rbps,
                wbps,
                riops,
                wiops,
            } => {
                batch.io_policy_changes.push(IoPolicyChange {
                    path,
                    rbps,
                    wbps,
                    riops,
                    wiops,
                });
            }
            CgroupSetEffect::CpuPolicyChanged { path } => {
                let now_usec = now.saturating_mul(1_000_000);
                let nodes = self.cgroups.ancestors_sched_nodes(&path);
                if let Some(leaf) = nodes.into_iter().last() {
                    self.scheduler.sync_cgroup(leaf, now_usec);
                }
                batch.mark_scheduler_dirty(path);
            }
            CgroupSetEffect::MemoryLimitChanged { path, limit } => {
                if let Some(lim) = limit
                    && self.subtree_memory_bytes(&path) > lim
                {
                    let oom = self.enforce_memory_oom(&path, now);
                    batch.merge(oom);
                }
            }
            CgroupSetEffect::FreezeChanged {
                path: _,
                requested: _,
                affected,
            } => {
                for (sub_path, eff_frozen, freeze_gen) in &affected {
                    let members: Vec<(u32, String)> = self
                        .procs
                        .values()
                        .filter(|p| p.state != ProcState::Zombie && p.cgroup == *sub_path)
                        .map(|p| (p.pid, p.owner_host.clone()))
                        .collect();
                    for (mpid, mhost) in members {
                        if let Some(p) = self.procs.get_mut(&mpid) {
                            if !*eff_frozen {
                                p.frozen_parked = false;
                                p.freeze_ack_gen = *freeze_gen;
                            } else if p.frozen_parked {
                                // Already safely parked from an existing child/ancestor freeze:
                                // advance ack generation immediately so nested parent freezes
                                // complete without requiring a redundant wake/re-park cycle!
                                p.freeze_ack_gen = p.freeze_ack_gen.max(*freeze_gen);
                            } else if p.freeze_ack_gen < *freeze_gen {
                                p.frozen_parked = false;
                            }
                        }
                        self.tasks
                            .apply_group_freeze_state(mpid, *eff_frozen, *freeze_gen, false);
                        batch.freeze_transitions.push(FreezeTransition {
                            pid: mpid,
                            owner_host: mhost,
                            cgroup: sub_path.clone(),
                            frozen: *eff_frozen,
                            freeze_gen: *freeze_gen,
                        });
                    }
                }
                for (sub_path, _, _) in &affected {
                    let was_frozen = prev_effective_frozen
                        .get(sub_path)
                        .copied()
                        .unwrap_or(false);
                    let now_frozen = self.is_cgroup_effectively_frozen(sub_path);
                    if now_frozen != was_frozen {
                        batch.push_watch(sub_path.clone(), Some("cgroup.events"), IN_MODIFY);
                        self.watches.notify_cgroup_event(
                            sub_path,
                            Some("cgroup.events"),
                            IN_MODIFY,
                        );
                    }
                }
                batch.scheduler_dirty = true;
            }
        }
        Ok(batch)
    }

    pub fn cgroup_chown(
        &mut self,
        cred: &Identity,
        path: &str,
        new_owner: Option<u32>,
        new_gid: Option<u32>,
    ) -> Result<(), Error> {
        self.cgroups.chown(cred, path, new_owner, new_gid)
    }

    pub fn cgroup_attach(&mut self, cred: &Identity, pid: u32, path: &str) -> Result<(), Error> {
        let _ = self.cgroup_attach_effects(cred, pid, path)?;
        Ok(())
    }

    /// Attach/migrate `pid` to `path`, enforcing hierarchical `pids.max`, `memory.max`,
    /// no-internal-process rules, and returning a unified [`CgroupEffectBatch`] (freeze/thaw
    /// transitions, scheduler updates, I/O policy changes, and `cgroup.events` watch events).
    pub fn cgroup_attach_effects(
        &mut self,
        cred: &Identity,
        pid: u32,
        path: &str,
    ) -> Result<CgroupEffectBatch, Error> {
        if pid == 1 {
            return Err(Errno::EPERM.into());
        }
        let target_proc = self.procs.get(&pid).ok_or(Errno::ESRCH)?.clone();
        if target_proc.state == ProcState::Zombie {
            return Err(Errno::ESRCH.into());
        }
        let dest = self.cgroups.authorize_migration(
            cred,
            target_proc.cred.identity.id,
            &target_proc.cgroup,
            path,
        )?;
        if dest == target_proc.cgroup {
            return Ok(CgroupEffectBatch::default());
        }
        // Linux cgroup v2 no-internal-process rule.
        self.cgroups.check_no_internal_process_attach(&dest)?;

        // Atomic hierarchical `pids.max` and `memory.max` admission on migration (counting all live
        // threads in the migrating TGID, matching `subtree_proc_count`).
        let task_delta = self.tasks.live_thread_count(pid).max(1);
        let dest_ancs = ancestors(&dest);
        let src_ancs = ancestors(&target_proc.cgroup);
        let counts: BTreeMap<String, usize> = dest_ancs
            .iter()
            .map(|a| (a.clone(), self.subtree_proc_count(a)))
            .collect();
        if let Err((breached, err)) = self.cgroups.check_pids_admit_and_record(
            Some(&target_proc.cgroup),
            &dest,
            task_delta,
            |root| counts.get(root).copied().unwrap_or(0),
        ) {
            if let Some(anc) = breached {
                self.watches
                    .notify_cgroup_event(&anc, Some("pids.events"), IN_MODIFY);
            }
            return Err(err);
        }
        let mems: BTreeMap<String, u64> = dest_ancs
            .iter()
            .map(|a| (a.clone(), self.subtree_memory_bytes(a)))
            .collect();
        if let Err((breached, err)) = self.cgroups.check_memory_admit_and_record(
            Some(&target_proc.cgroup),
            &dest,
            target_proc.memory_bytes,
            target_proc.runtime_tracked,
            |root| mems.get(root).copied().unwrap_or(0),
        ) {
            if let Some(anc) = breached {
                self.watches
                    .notify_cgroup_event(&anc, Some("memory.events"), IN_MODIFY);
            }
            return Err(err);
        }

        let mut watch_paths: BTreeSet<String> = BTreeSet::new();
        for a in src_ancs.iter().chain(&dest_ancs) {
            watch_paths.insert(a.clone());
        }
        let before_pop: BTreeMap<String, bool> = watch_paths
            .iter()
            .map(|a| {
                let pop = self
                    .procs
                    .values()
                    .any(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, a));
                (a.clone(), pop)
            })
            .collect();
        let before_frozen: BTreeMap<String, bool> = watch_paths
            .iter()
            .map(|a| (a.clone(), self.is_cgroup_effectively_frozen(a)))
            .collect();

        let src_frozen = self
            .cgroups
            .get(&target_proc.cgroup)
            .is_some_and(|g| g.effective_freeze_requested());
        let (dest_frozen, dest_freeze_gen) = self
            .cgroups
            .get(&dest)
            .map(|g| (g.effective_freeze_requested(), g.freeze_gen))
            .unwrap_or((false, 0));

        let old_ids = self.cgroups.ancestors_ids(&target_proc.cgroup);
        let new_ids = self.cgroups.ancestors_ids(&dest);
        {
            let p = self.procs.get_mut(&pid).unwrap();
            p.cgroup = dest.clone();
            if !dest_frozen {
                p.frozen_parked = false;
                p.freeze_ack_gen = dest_freeze_gen;
            } else {
                p.frozen_parked = false;
            }
        }
        self.tasks
            .apply_group_freeze_state(pid, dest_frozen, dest_freeze_gen, true);
        self.scheduler.migrate_task(pid, &old_ids, &new_ids);
        for tid in self.tasks.live_tids(pid) {
            if tid != pid {
                self.scheduler.migrate_task(tid, &old_ids, &new_ids);
            }
        }

        let dest_mems_after: BTreeMap<String, u64> = dest_ancs
            .iter()
            .map(|a| (a.clone(), self.subtree_memory_bytes(a)))
            .collect();
        self.cgroups
            .update_memory_peak(&dest, |root| dest_mems_after.get(root).copied().unwrap_or(0));

        self.prune_retired_and_notify();

        let mut batch = CgroupEffectBatch::default();
        if src_frozen != dest_frozen || dest_frozen {
            batch.freeze_transitions.push(FreezeTransition {
                pid,
                owner_host: target_proc.owner_host,
                cgroup: dest.clone(),
                frozen: dest_frozen,
                freeze_gen: dest_freeze_gen,
            });
        }
        batch.mark_scheduler_dirty(dest.clone());
        let eff_io = self.cgroups.effective_io_limit(&dest);
        batch.io_policy_changes.push(IoPolicyChange {
            path: dest,
            rbps: eff_io.read,
            wbps: eff_io.write,
            riops: eff_io.riops,
            wiops: eff_io.wiops,
        });
        for anc in watch_paths {
            let now_pop = self
                .procs
                .values()
                .any(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, &anc));
            let now_frozen = self.is_cgroup_effectively_frozen(&anc);
            if before_pop.get(&anc).copied().unwrap_or(false) != now_pop
                || before_frozen.get(&anc).copied().unwrap_or(false) != now_frozen
            {
                batch.push_watch(anc.clone(), Some("cgroup.events"), IN_MODIFY);
                self.watches
                    .notify_cgroup_event(&anc, Some("cgroup.events"), IN_MODIFY);
            }
        }
        Ok(batch)
    }

    pub fn cgroup_stat(&self, path: &str) -> Result<Value, Error> {
        let norm = normalize_cgroup_path(path)?;
        let direct: Vec<u32> = self
            .procs
            .values()
            .filter(|p| p.cgroup == norm)
            .map(|p| p.pid)
            .collect();
        let mut subtree: Vec<u32> = Vec::new();
        for p in self.procs.values().filter(|p| in_subtree(&p.cgroup, &norm)) {
            let tids = self.tasks.live_tids(p.pid);
            if tids.is_empty() {
                subtree.push(p.pid);
            } else {
                subtree.extend(tids);
            }
        }
        let mem = self.subtree_memory_bytes(&norm);
        let untracked = self
            .procs
            .values()
            .filter(|p| {
                p.state != ProcState::Zombie && !p.runtime_tracked && in_subtree(&p.cgroup, &norm)
            })
            .count();
        let cg = self.cgroups.get(&norm).ok_or(Errno::ENOENT)?;
        let effective_frozen = self.is_cgroup_effectively_frozen(&norm);
        let populated = self
            .procs
            .values()
            .any(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, &norm));
        self.cgroups.stat_with_accounting(
            &norm,
            direct,
            subtree,
            mem,
            untracked,
            cg.cpu_stat,
            effective_frozen,
            populated,
        )
    }

    pub fn cgroup_list(&self, path: &str) -> Vec<String> {
        self.cgroups.list(path)
    }

    /// Structured live snapshot of one cgroup directory for `cgroup2` (`CgroupFs`) VFS rendering.
    pub fn cgroup_snapshot(&self, path: &str) -> Result<CgroupSnapshot, Error> {
        let norm = normalize_cgroup_path(path)?;
        let cg = self.cgroups.get(&norm).ok_or(Errno::ENOENT)?;
        let direct_pids: Vec<u32> = self
            .procs
            .values()
            .filter(|p| p.state != ProcState::Zombie && p.cgroup == norm)
            .map(|p| p.pid)
            .collect();
        // Match Linux cgroup v2 and `cgroup_stat`: `pids.current` counts all non-reaped tasks
        // (including zombies until reaped, consistent with `pids.max` admission), while
        // `cgroup.events populated` reflects live non-zombie tasks in the subtree.
        let pids_current = self.subtree_proc_count(&norm) as u64;
        let subtree_populated = self
            .procs
            .values()
            .any(|p| p.state != ProcState::Zombie && in_subtree(&p.cgroup, &norm));
        let memory_current = self.subtree_memory_bytes(&norm);
        let effective_frozen = self.is_cgroup_effectively_frozen(&norm);
        Ok(CgroupSnapshot {
            id: cg.id.0,
            generation: cg.generation,
            path: cg.path.clone(),
            owner_uid: cg.owner,
            owner_gid: cg.owner_gid,
            controllers: cg.controllers.clone(),
            subtree_control: cg.subtree_control.clone(),
            pids_current,
            pids_max: cg.pids_max,
            pids_events: cg.pids_events,
            memory_current,
            memory_max: cg.memory_max,
            memory_peak: cg.memory_peak.max(memory_current),
            memory_events: cg.memory_events,
            io_max: cg.io_max.clone(),
            io_stat: cg.io_stat.clone(),
            cpu_max: cg.cpu_max.clone(),
            cpu_weight: cg.cpu_weight,
            cpu_stat: cg.cpu_stat,
            requested_freeze: cg.requested_freeze,
            frozen: effective_frozen,
            devices_allow: cg.devices_allow.clone(),
            devices_deny: cg.devices_deny.clone(),
            direct_pids,
            subtree_populated,
        })
    }

    /// Direct child cgroup leaf names under `path` for `cgroup2` (`CgroupFs`) `readdir`.
    pub fn cgroup_children(&self, path: &str) -> Result<Vec<String>, Error> {
        let norm = normalize_cgroup_path(path)?;
        if self.cgroups.get(&norm).is_none() {
            return Err(Errno::ENOENT.into());
        }
        let prefix = if norm == "/" {
            "/".to_string()
        } else {
            format!("{norm}/")
        };
        let mut out = Vec::new();
        for full in self.cgroups.list(&norm) {
            if let Some(rest) = full.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(rest.to_string());
            }
        }
        Ok(out)
    }

    /// `hidepid=invisible`: root sees all; non-root sees own uid + PID 1.
    pub fn poll(&self, cred: &Identity, pids: &[u32]) -> Vec<Proc> {
        let visible = |p: &LocalProc| cred.id == 0 || p.cred.identity.id == cred.id || p.pid == 1;
        if pids.is_empty() {
            self.procs
                .values()
                .filter(|p| visible(p))
                .map(LocalProc::to_abi_proc)
                .collect()
        } else {
            pids.iter()
                .filter_map(|pid| self.procs.get(pid))
                .filter(|p| visible(p))
                .map(LocalProc::to_abi_proc)
                .collect()
        }
    }

    pub fn proc_snapshot(&self, pid: u32) -> Option<ProcSnapshot> {
        self.procs.get(&pid).map(LocalProc::to_snapshot)
    }

    pub fn all_pids(&self) -> Vec<u32> {
        self.procs.keys().copied().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::{SIGINT, SIGTERM};

    fn id(uid: u32) -> Identity {
        Identity {
            id: uid,
            group: uid,
            groups: BTreeSet::from([uid]),
        }
    }

    fn remote(token: &str, uid: u32, cloud_access: bool) -> RemoteCredRef {
        RemoteCredRef {
            token: token.into(),
            uid,
            gid: uid,
            groups: vec![uid],
            instance_id: "inst-1".into(),
            lineage: format!("lin-{token}"),
            cloud_access,
            scope: if cloud_access {
                RemoteScope::cloud_only()
            } else {
                RemoteScope::default()
            },
        }
    }

    fn table_with_init() -> LocalProcessTable {
        let mut t = LocalProcessTable::new(
            InstanceIdentity {
                instance: "inst-1".into(),
                host: "browser".into(),
            },
            100,
        );
        t.boot_init("host-a", 100).unwrap();
        t
    }

    #[test]
    fn boot_fork_exit_waitpid_and_subreaper_work_locally() {
        let mut t = table_with_init();
        let parent = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(id(1000), 0o022),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        assert_eq!(parent.pid, 2);
        assert_eq!(parent.ppid, 1);

        // Set parent as subreaper.
        assert_eq!(
            t.prctl("host-a", parent.pid, PR_SET_CHILD_SUBREAPER, 1)
                .unwrap(),
            1
        );
        let child = t.fork("host-a", parent.pid, false, 102).unwrap();
        let grandchild = t.fork("host-a", child.pid, false, 103).unwrap();
        assert_eq!(grandchild.ppid, child.pid);

        // Child exits -> grandchild reparented to subreaper `parent`.
        t.exit("host-a", child.pid, 0, None, 104).unwrap();
        assert_eq!(t.proc(grandchild.pid).unwrap().ppid, parent.pid);

        // Reap child.
        match t
            .waitpid("host-a", parent.pid, child.pid as i32, 0)
            .unwrap()
        {
            WaitOutcome::Reaped(p) => assert_eq!(p.pid, child.pid),
            other => panic!("expected Reaped, got {other:?}"),
        }
        assert!(t.proc(child.pid).is_none());

        // Grandchild exits -> subreaper receives SIGCHLD and reaps it.
        let out = t.exit("host-a", grandchild.pid, 7, None, 105).unwrap();
        assert!(
            out.signals
                .iter()
                .any(|s| s.pid == parent.pid && s.signal == SIGCHLD)
        );
        match t.waitpid("host-a", parent.pid, -1, WNOHANG).unwrap() {
            WaitOutcome::Reaped(p) => {
                assert_eq!(p.pid, grandchild.pid);
                assert_eq!(p.status, exit_status(7));
            }
            other => panic!("expected Reaped, got {other:?}"),
        }
    }

    #[test]
    fn signals_coalesce_monotonic_sequence_and_enforce_permissions_and_sigkill_revokes() {
        let mut t = table_with_init();
        let ann = id(1000);
        let bob = id(1001);
        let p = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sleep",
                    LocalCred::with_remote(ann.clone(), 0o022, remote("tok-ann", 1000, true)),
                    "host-a",
                ),
                101,
            )
            .unwrap();

        // Invalid signal > 31 -> EINVAL.
        assert_eq!(
            t.kill(&ann, None, Target::Pid(p.pid), 32, 102)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        // Cross-uid kill -> EPERM.
        assert_eq!(
            t.kill(&bob, None, Target::Pid(p.pid), SIGTERM, 102)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        // Wrong owner host cannot ack signals -> ESRCH.
        assert_eq!(
            t.ack_signals("host-b", p.pid, &[]).unwrap_err().errno,
            Errno::ESRCH
        );

        // Coalescing & monotonic sequence acks.
        let d1 = t.kill(&ann, None, Target::Pid(p.pid), SIGINT, 102).unwrap();
        let d2 = t.kill(&ann, None, Target::Pid(p.pid), SIGINT, 103).unwrap();
        assert_eq!(d1[0].sequence, d2[0].sequence);
        let rem = t.ack_signals("host-a", p.pid, &[d1[0].sequence]).unwrap();
        assert!(rem.is_empty());
        let d3 = t.kill(&ann, None, Target::Pid(p.pid), SIGINT, 104).unwrap();
        assert!(d3[0].sequence > d1[0].sequence);
        // Stale sequence ack must NOT clear newer delivery!
        let still = t.ack_signals("host-a", p.pid, &[d1[0].sequence]).unwrap();
        assert_eq!(still.len(), 1);
        assert_eq!(still[0].sequence, d3[0].sequence);

        // Fork shares remote token; SIGKILLing one does NOT revoke until last holder dies.
        let child = t.fork("host-a", p.pid, false, 105).unwrap();
        let (_, rev1) = t
            .kill_with_revocations(&ann, None, Target::Pid(child.pid), SIGKILL, 106)
            .unwrap();
        assert!(rev1.is_empty());
        let (_, rev2) = t
            .kill_with_revocations(&ann, None, Target::Pid(p.pid), SIGKILL, 107)
            .unwrap();
        assert_eq!(rev2, vec!["tok-ann".to_string()]);
    }

    #[test]
    fn privilege_drop_clears_ambient_remote_cred_and_revokes_last_holder() {
        let mut t = table_with_init();
        let p = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::with_remote(Identity::root(), 0o022, remote("tok-root", 0, true)),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        // Drop from uid 0 -> uid 1000 without explicit remote cred clears cloud_access & revokes.
        let revoked = t.set_cred("host-a", p.pid, id(1000), None).unwrap();
        assert_eq!(revoked, vec!["tok-root".to_string()]);
        let after = t.proc(p.pid).unwrap();
        assert_eq!(after.cred.identity.id, 1000);
        assert!(after.cred.remote.is_none());
        assert!(!after.cred.cloud_access);

        // Once cloud_access is false, set_cred MUST refuse to re-enable cloud_access=true or
        // escalate local UID back to 0 / another UID.
        assert_eq!(
            t.set_cred(
                "host-a",
                p.pid,
                id(1000),
                Some(remote("tok-ann", 1000, true)),
            )
            .unwrap_err()
            .errno,
            Errno::EPERM
        );
        assert_eq!(
            t.set_cred("host-a", p.pid, Identity::root(), None)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert_eq!(
            t.set_cred("host-a", p.pid, id(1001), None)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );

        // Dropping from uid 0 -> uid 1000 WITH an explicit lower-identity remote cred in one
        // atomic transition revokes the old root token and binds the lower token cleanly.
        let p2 = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::with_remote(Identity::root(), 0o022, remote("tok-root-2", 0, true)),
                    "host-a",
                ),
                102,
            )
            .unwrap();
        let revoked2 = t
            .set_cred(
                "host-a",
                p2.pid,
                id(1000),
                Some(remote("tok-ann", 1000, true)),
            )
            .unwrap();
        assert_eq!(revoked2, vec!["tok-root-2".to_string()]);
        assert_eq!(
            t.proc(p2.pid).unwrap().cred.remote.as_ref().unwrap().token,
            "tok-ann"
        );
    }

    #[test]
    fn monotonic_cloud_access_attenuation_on_reexec_and_fork() {
        let mut t = table_with_init();
        let p = t
            .spawn(
                SpawnSpec::new(
                    "/mnt/local/tool",
                    LocalCred::with_remote(id(1000), 0o022, remote("tok-no-cloud", 1000, false)),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        assert!(!p.cred.cloud_access);
        // Reexec requesting cloud_access = true MUST remain false and drop old token!
        let (replaced, revoked) = t
            .reexec(
                "host-a",
                p.pid,
                ReexecSpec {
                    path: "/usr/bin/cat".into(),
                    argv: vec!["cat".into()],
                    env: vec![],
                    cwd: None,
                    runtime: None,
                    cloud_access: true,
                    new_remote: None,
                },
                102,
            )
            .unwrap();
        assert!(!replaced.cred.cloud_access);
        assert_eq!(revoked, vec!["tok-no-cloud".to_string()]);
        let child = t.fork("host-a", p.pid, false, 103).unwrap();
        assert!(!child.cred.cloud_access);
    }

    #[test]
    fn pids_max_counts_zombies_and_loading_until_reaped_and_memory_max_enforces() {
        let mut t = table_with_init();
        let ann = id(1000);
        t.cgroup_create(&ann, None, "/user/limited", None, None)
            .unwrap();
        t.cgroup_set(&ann, "/user/limited", "pids.max", "1", 101)
            .unwrap();
        t.cgroup_set(&ann, "/user/limited", "memory.max", "131072", 101)
            .unwrap();

        let mut spec = SpawnSpec::new(
            "/usr/bin/sh",
            LocalCred::local_only(ann.clone(), 0o022),
            "host-a",
        );
        spec.cgroup = Some("/user/limited".into());
        let p1 = t.spawn(spec.clone(), 102).unwrap();

        // Second spawn or fork fails with EAGAIN.
        assert_eq!(t.spawn(spec.clone(), 103).unwrap_err().errno, Errno::EAGAIN);
        assert_eq!(
            t.fork("host-a", p1.pid, true, 103).unwrap_err().errno,
            Errno::EAGAIN
        );

        // Memory reservation up to 128 KiB succeeds, beyond fails EAGAIN.
        t.reserve_memory("host-a", p1.pid, 65_536).unwrap();
        t.reserve_memory("host-a", p1.pid, 131_072).unwrap();
        assert_eq!(
            t.reserve_memory("host-a", p1.pid, 131_073)
                .unwrap_err()
                .errno,
            Errno::EAGAIN
        );

        // Zombie still occupies slot until reaped!
        t.exit("host-a", p1.pid, 0, None, 104).unwrap();
        assert_eq!(t.spawn(spec.clone(), 105).unwrap_err().errno, Errno::EAGAIN);

        // Reaping frees slot immediately.
        t.reap_init_child("host-a", &ann, p1.pid).unwrap();
        let p2 = t.spawn(spec, 106).unwrap();
        assert_ne!(p2.pid, 0);
    }

    #[test]
    fn hidepid_invisible_and_login_scope_shutdown_fencing() {
        let mut t = table_with_init();
        let ann = id(1000);
        let bob = id(1001);
        let mut s_ann = SpawnSpec::new(
            "/usr/bin/sh",
            LocalCred::local_only(ann.clone(), 0o022),
            "host-a",
        );
        s_ann.login_scope = Some("scope-ann".into());
        let p_ann = t.spawn(s_ann.clone(), 101).unwrap();
        let p_bob = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(bob.clone(), 0o022),
                    "host-a",
                ),
                102,
            )
            .unwrap();

        // Ann sees PID 1 + own PID, never Bob's PID.
        let ann_view: Vec<u32> = t.poll(&ann, &[]).into_iter().map(|p| p.pid).collect();
        assert_eq!(ann_view, vec![1, p_ann.pid]);
        // Root sees all.
        let root_view: Vec<u32> = t
            .poll(&Identity::root(), &[])
            .into_iter()
            .map(|p| p.pid)
            .collect();
        assert_eq!(root_view, vec![1, p_ann.pid, p_bob.pid]);

        // Closing login scope blocks new spawns (`EBUSY`), while existing process's cleanup fork
        // succeeds and retains original scope.
        t.close_login_scope("scope-ann");
        assert_eq!(t.spawn(s_ann, 103).unwrap_err().errno, Errno::EBUSY);
        let cleanup = t.fork("host-a", p_ann.pid, false, 104).unwrap();
        assert_eq!(cleanup.login_scope.as_deref(), Some("scope-ann"));
    }

    #[test]
    fn process_lifetime_cgroup_kills_subtree_and_orphaned_stopped_group_receives_hup_cont() {
        let mut t = table_with_init();
        let ann = id(1000);
        let sup = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/supervise",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        t.cgroup_create(
            &ann,
            Some(sup.pid),
            "/user/sup-unit",
            None,
            Some(CgroupLifetime::Process),
        )
        .unwrap();
        let worker = t.fork("host-a", sup.pid, false, 102).unwrap();
        t.cgroup_attach(&Identity::root(), worker.pid, "/user/sup-unit")
            .unwrap();

        // Supervisor exits -> worker in process-lifetime cgroup is SIGKILLed automatically.
        let out = t.exit("host-a", sup.pid, 0, None, 103).unwrap();
        assert!(out.killed_pids.contains(&worker.pid));
        assert_eq!(t.proc(worker.pid).unwrap().state, ProcState::Zombie);

        // Orphaned stopped process group receives SIGHUP + SIGCONT when parent exits.
        let leader = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                110,
            )
            .unwrap();
        let sub = t.fork("host-a", leader.pid, false, 111).unwrap();
        t.setpgid("host-a", leader.pid, sub.pid as i32, sub.pid as i32)
            .unwrap();
        t.kill(&ann, Some(leader.pid), Target::Pid(sub.pid), SIGSTOP, 112)
            .unwrap();
        assert_eq!(t.proc(sub.pid).unwrap().state, ProcState::Stopped);
        let exit_leader = t.exit("host-a", leader.pid, 0, None, 113).unwrap();
        assert!(
            exit_leader
                .signals
                .iter()
                .any(|s| s.pid == sub.pid && s.signal == SIGHUP)
        );
        assert!(
            exit_leader
                .signals
                .iter()
                .any(|s| s.pid == sub.pid && s.signal == SIGCONT)
        );
        assert_eq!(t.proc(sub.pid).unwrap().state, ProcState::Running);
    }

    #[test]
    fn reexec_cloud_false_clears_remote_cred_and_blocks_escalation() {
        let mut t = table_with_init();
        let ann = id(1000);
        let cred = LocalCred::with_remote(ann.clone(), 0o022, remote("tok-parent", 1000, true));
        let p = t
            .spawn(SpawnSpec::new("/usr/bin/sh", cred, "host-a"), 100)
            .unwrap();
        assert_eq!(t.active_remote_tokens(), vec!["tok-parent".to_string()]);

        // Fork a child so parent still holds `tok-parent`; then child reexecs with cloud_access=false.
        let child = t.fork("host-a", p.pid, false, 101).unwrap();
        assert!(child.cred.remote.is_some());
        let (attenuated, rev_child) = t
            .reexec(
                "host-a",
                child.pid,
                ReexecSpec {
                    path: "/mnt/local/tool.wasm".into(),
                    argv: vec!["tool".into()],
                    env: Vec::new(),
                    cwd: None,
                    runtime: Some("resources-v1".into()),
                    cloud_access: false,
                    new_remote: None,
                },
                102,
            )
            .unwrap();
        assert!(!attenuated.cred.cloud_access);
        assert!(
            attenuated.cred.remote.is_none(),
            "cloud_access=false reexec must clear inherited remote cred"
        );
        // Parent still holds tok-parent, so child's reexec MUST NOT revoke it yet!
        assert!(rev_child.is_empty());
        // Subsequent reexec requesting cloud_access=true cannot escalate back.
        let (again, _) = t
            .reexec(
                "host-a",
                child.pid,
                ReexecSpec {
                    path: "/usr/bin/true".into(),
                    argv: vec!["true".into()],
                    env: Vec::new(),
                    cwd: None,
                    runtime: Some("resources-v1".into()),
                    cloud_access: true,
                    new_remote: None,
                },
                103,
            )
            .unwrap();
        assert!(!again.cred.cloud_access);
        assert!(again.cred.remote.is_none());

        // Now parent also reexecs with cloud_access=false -> no live holders remain, token revoked.
        let (parent_att, rev_parent) = t
            .reexec(
                "host-a",
                p.pid,
                ReexecSpec {
                    path: "/mnt/local/tool.wasm".into(),
                    argv: vec!["tool".into()],
                    env: Vec::new(),
                    cwd: None,
                    runtime: Some("resources-v1".into()),
                    cloud_access: false,
                    new_remote: None,
                },
                104,
            )
            .unwrap();
        assert!(parent_att.cred.remote.is_none());
        assert_eq!(rev_parent, vec!["tok-parent".to_string()]);
        assert!(t.active_remote_tokens().is_empty());
    }

    #[test]
    fn stop_signals_discard_pending_sigcont_and_sigcont_discards_pending_stops() {
        let mut t = table_with_init();
        let ann = id(1000);
        let p = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sleep",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                100,
            )
            .unwrap();

        for stop_sig in [SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU] {
            t.kill(&ann, None, Target::Pid(p.pid), SIGCONT, 101)
                .unwrap();
            assert!(
                t.proc(p.pid)
                    .unwrap()
                    .pending_signals
                    .iter()
                    .any(|s| s.signal == SIGCONT)
            );
            t.kill(&ann, None, Target::Pid(p.pid), stop_sig, 102)
                .unwrap();
            let pending = &t.proc(p.pid).unwrap().pending_signals;
            assert!(
                !pending.iter().any(|s| s.signal == SIGCONT),
                "stop signal {stop_sig} must clear pending SIGCONT"
            );
            assert!(pending.iter().any(|s| s.signal == stop_sig));
            // SIGCONT clears all pending stop signals.
            t.kill(&ann, None, Target::Pid(p.pid), SIGCONT, 103)
                .unwrap();
            let after = &t.proc(p.pid).unwrap().pending_signals;
            assert!(!after.iter().any(|s| is_stop_signal(s.signal)));
            assert!(after.iter().any(|s| s.signal == SIGCONT));
        }
    }

    #[test]
    fn reap_init_child_enforces_both_host_and_uid_permissions() {
        let mut t = table_with_init();
        let ann = id(1000);
        let bob = id(1001);
        let root_proc = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(Identity::root(), 0o022),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        t.exit("host-a", root_proc.pid, 0, None, 102).unwrap();

        // F3-02: Same host-a, non-root Ann MUST NOT reap root's PID 1 child!
        assert_eq!(
            t.reap_init_child("host-a", &ann, root_proc.pid)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        // Different host, even as root, MUST NOT reap host-a's PID 1 child!
        assert_eq!(
            t.reap_init_child("host-b", &Identity::root(), root_proc.pid)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        // Same host AND matching/root cred succeeds.
        assert_eq!(
            t.reap_init_child("host-a", &Identity::root(), root_proc.pid)
                .unwrap()
                .pid,
            root_proc.pid
        );

        let ann_proc = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                103,
            )
            .unwrap();
        t.exit("host-a", ann_proc.pid, 0, None, 104).unwrap();
        assert_eq!(
            t.reap_init_child("host-a", &bob, ann_proc.pid)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert_eq!(
            t.reap_init_child("host-a", &ann, ann_proc.pid).unwrap().pid,
            ann_proc.pid
        );
    }

    #[test]
    fn delayed_report_stopped_cannot_undo_sigcont_or_duplicate_wuntraced() {
        let mut t = table_with_init();
        let ann = id(1000);
        let parent = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        let child = t.fork("host-a", parent.pid, false, 102).unwrap();

        // SIGSTOP immediately stops and produces one WUNTRACED event.
        t.kill(&ann, Some(parent.pid), Target::Pid(child.pid), SIGSTOP, 103)
            .unwrap();
        assert!(matches!(
            t.waitpid("host-a", parent.pid, child.pid as i32, WUNTRACED | WNOHANG)
                .unwrap(),
            WaitOutcome::Event { pid, status } if pid == child.pid && (status & 0x7f) == 0x7f
        ));
        // A duplicate/late report_stopped for the already-handled SIGSTOP MUST NOT re-emit WUNTRACED.
        t.report_stopped("host-a", child.pid, SIGSTOP).unwrap();
        assert_eq!(
            t.waitpid("host-a", parent.pid, child.pid as i32, WUNTRACED | WNOHANG)
                .unwrap(),
            WaitOutcome::Pending
        );

        // SIGCONT resumes the child; a late report_stopped(SIGSTOP) MUST NOT undo SIGCONT!
        t.kill(&ann, Some(parent.pid), Target::Pid(child.pid), SIGCONT, 104)
            .unwrap();
        assert_eq!(t.proc(child.pid).unwrap().state, ProcState::Running);
        t.report_stopped("host-a", child.pid, SIGSTOP).unwrap();
        assert_eq!(t.proc(child.pid).unwrap().state, ProcState::Running);

        // SIGTSTP queued -> SIGCONT arrives before report_stopped -> late report_stopped ignored!
        t.kill(&ann, Some(parent.pid), Target::Pid(child.pid), SIGTSTP, 105)
            .unwrap();
        t.kill(&ann, Some(parent.pid), Target::Pid(child.pid), SIGCONT, 106)
            .unwrap();
        t.report_stopped("host-a", child.pid, SIGTSTP).unwrap();
        assert_eq!(t.proc(child.pid).unwrap().state, ProcState::Running);

        // Fresh SIGTSTP without SIGCONT -> first report_stopped transitions & emits WUNTRACED,
        // second report_stopped is a no-op.
        t.kill(&ann, Some(parent.pid), Target::Pid(child.pid), SIGTSTP, 107)
            .unwrap();
        t.report_stopped("host-a", child.pid, SIGTSTP).unwrap();
        assert_eq!(t.proc(child.pid).unwrap().state, ProcState::Stopped);
        assert!(matches!(
            t.waitpid("host-a", parent.pid, child.pid as i32, WUNTRACED | WNOHANG)
                .unwrap(),
            WaitOutcome::Event { pid, .. } if pid == child.pid
        ));
        t.report_stopped("host-a", child.pid, SIGTSTP).unwrap();
        assert_eq!(
            t.waitpid("host-a", parent.pid, child.pid as i32, WUNTRACED | WNOHANG)
                .unwrap(),
            WaitOutcome::Pending
        );
    }

    #[test]
    fn memory_max_rejects_existing_untracked_member_and_root_kill_rejected() {
        let mut t = table_with_init();
        let ann = id(1000);
        t.cgroup_create(&ann, None, "/user/untracked", None, None)
            .unwrap();
        let mut spec = SpawnSpec::new(
            "/usr/bin/legacy",
            LocalCred::local_only(ann.clone(), 0o022),
            "host-a",
        );
        spec.runtime = None; // untracked runtime
        spec.cgroup = Some("/user/untracked".into());
        let p = t.spawn(spec, 101).unwrap();
        assert!(!p.runtime_tracked);

        // F3-05: setting finite memory.max with an existing untracked member fails EOPNOTSUPP.
        assert_eq!(
            t.cgroup_set(&ann, "/user/untracked", "memory.max", "131072", 102)
                .unwrap_err()
                .errno,
            Errno::EOPNOTSUPP
        );
        // Root cgroup.kill fails EINVAL even for root.
        assert_eq!(
            t.cgroup_set(&Identity::root(), "/", "cgroup.kill", "1", 103)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
    }

    #[test]
    fn orphan_stopped_group_signaled_on_setpgid_setsid_and_group_member_exit() {
        let mut t = table_with_init();
        let ann = id(1000);

        // Case 1: setpgid moving parent (whose own parent is in another session) into child's
        // stopped pgroup orphans that group -> SIGHUP+SIGCONT.
        let sh = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        let p1 = t.fork("host-a", sh.pid, false, 102).unwrap();
        let p2 = t.fork("host-a", p1.pid, false, 103).unwrap();
        t.setpgid("host-a", p2.pid, 0, 0).unwrap();
        // Session leader `sh` exits so `p1` is reparented to PID 1 (session 1 != sh's session),
        // while `p1` stays in `sh`'s session and pgroup (so `p2` is NOT orphaned yet).
        t.exit("host-a", sh.pid, 0, None, 104).unwrap();
        t.kill(&ann, Some(p1.pid), Target::Pid(p2.pid), SIGSTOP, 105)
            .unwrap();
        assert_eq!(t.proc(p2.pid).unwrap().state, ProcState::Stopped);
        // Move p1 (p2's parent) into p2's process group -> p2's group now has no member with
        // a parent in the same session and a different pgroup -> orphaned!
        t.setpgid("host-a", p1.pid, 0, p2.pid as i32).unwrap();
        let p2_after = t.proc(p2.pid).unwrap();
        assert_eq!(p2_after.state, ProcState::Running);
        assert!(p2_after.pending_signals.iter().any(|s| s.signal == SIGHUP));
        assert!(p2_after.pending_signals.iter().any(|s| s.signal == SIGCONT));

        // Case 2: setsid moving parent to a new session orphans its stopped child's pgroup!
        let s_lead = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                110,
            )
            .unwrap();
        let mid = t.fork("host-a", s_lead.pid, false, 111).unwrap();
        let worker = t.fork("host-a", mid.pid, false, 112).unwrap();
        t.setpgid("host-a", worker.pid, 0, 0).unwrap();
        t.kill(&ann, Some(mid.pid), Target::Pid(worker.pid), SIGSTOP, 113)
            .unwrap();
        assert_eq!(t.proc(worker.pid).unwrap().state, ProcState::Stopped);
        // mid creates a new session -> worker's parent is now in a different session -> orphaned!
        t.setsid("host-a", mid.pid).unwrap();
        let w_after = t.proc(worker.pid).unwrap();
        assert_eq!(w_after.state, ProcState::Running);
        assert!(w_after.pending_signals.iter().any(|s| s.signal == SIGHUP));
        assert!(w_after.pending_signals.iter().any(|s| s.signal == SIGCONT));

        // Case 3: member of a stopped pgroup whose parent was in same session exits -> remaining
        // stopped member of THAT SAME pgroup becomes orphaned!
        let shell2 = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                120,
            )
            .unwrap();
        let job_lead = t.fork("host-a", shell2.pid, false, 121).unwrap();
        t.setpgid("host-a", job_lead.pid, 0, 0).unwrap();
        let job_child = t.fork("host-a", job_lead.pid, false, 122).unwrap();
        t.kill(
            &ann,
            Some(shell2.pid),
            Target::Pid(job_child.pid),
            SIGSTOP,
            123,
        )
        .unwrap();
        // job_lead exits -> job_child is reparented to PID 1 (different session) and job_lead was
        // the only member with a parent in shell2's session!
        let out = t.exit("host-a", job_lead.pid, 0, None, 124).unwrap();
        assert!(
            out.signals
                .iter()
                .any(|s| s.pid == job_child.pid && s.signal == SIGHUP)
        );
        assert!(
            out.signals
                .iter()
                .any(|s| s.pid == job_child.pid && s.signal == SIGCONT)
        );
        assert_eq!(t.proc(job_child.pid).unwrap().state, ProcState::Running);
    }

    #[test]
    fn bootstrap_session_single_use_and_alloc_pid_skips_live_pgid_sid_and_boot_ticks() {
        let mut t = table_with_init();
        let ann = id(1000);
        let a = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/sh",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                105,
            )
            .unwrap();
        let b = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/cat",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-a",
                ),
                103, // wall-clock skew backwards: monotonic ticks MUST NOT go backwards!
            )
            .unwrap();
        // Boot was at 100 -> a at 105 = 500 ticks; b at 103 clamps monotonically to >= 500 ticks.
        assert_eq!(a.started_ticks, 500);
        assert_eq!(b.started_ticks, 500);
        assert_eq!(t.proc_snapshot(a.pid).unwrap().started_ticks, 500);
        assert!(t.alive_at_exec(a.pid, b.pid));
        assert!(!t.alive_at_exec(b.pid, a.pid));

        // F3-09: bootstrap_session succeeds once, second call fails EPERM and leaves sid/pgid intact.
        assert_eq!(
            t.bootstrap_session("host-a", &[a.pid, b.pid]).unwrap(),
            a.pid
        );
        assert_eq!(
            t.bootstrap_session("host-a", &[b.pid, a.pid])
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert_eq!(t.proc(a.pid).unwrap().sid, a.pid);
        assert_eq!(t.proc(b.pid).unwrap().sid, a.pid);

        // F3-09: Reap leader `a` while `b` still holds `sid == pgid == a.pid`. Wrap `next_pid` to
        // `a.pid` and verify `alloc_pid` skips `a.pid`!
        let old_leader_pid = a.pid;
        t.exit("host-a", old_leader_pid, 0, None, 106).unwrap();
        t.reap_init_child("host-a", &ann, old_leader_pid).unwrap();
        assert!(t.proc(old_leader_pid).is_none());
        t.next_pid = old_leader_pid;
        let c = t
            .spawn(
                SpawnSpec::new("/usr/bin/true", LocalCred::local_only(ann, 0o022), "host-a"),
                107,
            )
            .unwrap();
        assert_ne!(
            c.pid, old_leader_pid,
            "alloc_pid must not reuse a PID still referenced by a live pgid/sid"
        );
    }

    #[test]
    fn codex_18_single_wait_owner_prevents_host_and_pid1_reap_races() {
        let mut t = table_with_init();
        t.boot_init("host-init", 100).unwrap();
        let ann = id(1000);

        // 1. PID 1 forks a supervised service (then drops its uid to 1000): WaitOwner::InitService!
        let svc = t.fork("host-init", 1, false, 101).unwrap();
        assert_eq!(svc.wait_owner, WaitOwner::InitService);
        t.set_cred("host-init", svc.pid, ann.clone(), None).unwrap();

        // 2. Host spawns an interactive command: WaitOwner::Host!
        let host_cmd = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/echo",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-init",
                ),
                102,
            )
            .unwrap();
        assert_eq!(host_cmd.wait_owner, WaitOwner::Host);

        // Both exit.
        let svc_out = t.exit("host-init", svc.pid, 42, None, 103).unwrap();
        assert!(
            !svc_out.host_reap,
            "PID 1 forked service must NOT be host-reaped"
        );
        let cmd_out = t.exit("host-init", host_cmd.pid, 0, None, 104).unwrap();
        assert!(
            cmd_out.host_reap,
            "host-spawned command MUST be host-reaped"
        );

        // Host executor attempting `reap_init_child` on PID 1's service MUST fail ECHILD!
        assert_eq!(
            t.reap_init_child("host-init", &ann, svc.pid)
                .unwrap_err()
                .errno,
            Errno::ECHILD
        );

        // PID 1 wildcard `waitpid(-1)` reaps its service (`svc.pid`) and NEVER steals `host_cmd.pid`!
        let WaitOutcome::Reaped(reaped_svc) = t.waitpid("host-init", 1, -1, WNOHANG).unwrap()
        else {
            panic!("PID 1 must reap its own supervised service");
        };
        assert_eq!(reaped_svc.pid, svc.pid);
        assert_eq!((reaped_svc.status >> 8) & 0xff, 42);
        // Second wildcard waitpid(-1) sees ECHILD (host_cmd is Host-owned, not stolen by PID 1!).
        assert_eq!(
            t.waitpid("host-init", 1, -1, WNOHANG).unwrap_err().errno,
            Errno::ECHILD
        );

        // Host reaps `host_cmd` cleanly!
        let reaped_cmd = t.reap_init_child("host-init", &ann, host_cmd.pid).unwrap();
        assert_eq!(reaped_cmd.pid, host_cmd.pid);

        // 3. Abandoned host child: protected during grace window, then reaped by PID 1 after grace!
        let orphan_cmd = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/true",
                    LocalCred::local_only(ann.clone(), 0o022),
                    "host-init",
                ),
                105,
            )
            .unwrap();
        let o_out = t.exit("host-init", orphan_cmd.pid, 0, None, 106).unwrap();
        assert!(o_out.host_reap);
        t.set_host_wait_grace(orphan_cmd.pid, 1350);
        assert_eq!(
            t.waitpid_at_ms("host-init", 1, -1, WNOHANG, 1200)
                .unwrap_err()
                .errno,
            Errno::ECHILD
        );
        let WaitOutcome::Reaped(reaped_orphan) =
            t.waitpid_at_ms("host-init", 1, -1, WNOHANG, 1350).unwrap()
        else {
            panic!("PID 1 must reap abandoned host zombie once grace expires");
        };
        assert_eq!(reaped_orphan.pid, orphan_cmd.pid);
    }

    #[test]
    fn remote_credential_installation_obeys_all_scope_pins() {
        let cap = RemoteScope {
            cloud_fs: true,
            cluster_read: true,
            cluster_prefixes: vec!["nodes/*".into()],
            cluster_node_id: Some("n1".into()),
            org_id: Some("org:a".into()),
            namespace_id: Some("ns:a".into()),
            sysroot_id: Some("sr:a".into()),
            sysroot_ro: true,
            policy_epoch: Some(9),
            ..Default::default()
        };
        for bad in [
            RemoteScope {
                cluster_write: true,
                ..cap.clone()
            },
            RemoteScope {
                cluster_lease: true,
                ..cap.clone()
            },
            RemoteScope {
                cluster_watch: true,
                ..cap.clone()
            },
            RemoteScope {
                cluster_compact: true,
                ..cap.clone()
            },
            RemoteScope {
                cluster_prefixes: vec![],
                ..cap.clone()
            },
            RemoteScope {
                cluster_node_id: None,
                ..cap.clone()
            },
            RemoteScope {
                org_id: Some("org:b".into()),
                ..cap.clone()
            },
            RemoteScope {
                namespace_id: None,
                ..cap.clone()
            },
            RemoteScope {
                sysroot_id: None,
                ..cap.clone()
            },
            RemoteScope {
                sysroot_ro: false,
                ..cap.clone()
            },
            RemoteScope {
                policy_epoch: Some(10),
                ..cap.clone()
            },
            RemoteScope {
                policy_epoch: None,
                ..cap.clone()
            },
        ] {
            let mut t = table_with_init();
            let mut rem = remote("broad", 1000, true);
            rem.scope = bad.clone();
            let cred = LocalCred::with_remote(id(1000), 0o022, rem.clone());
            let p = t
                .spawn(SpawnSpec::new("/bin/app", cred, "host-a"), 100)
                .unwrap();
            assert_eq!(
                t.set_remote_scope_cap("host-a", p.pid, cap.clone())
                    .unwrap(),
                ["broad"]
            );
            assert_eq!(
                t.set_remote_scope_cap("host-a", p.pid, bad)
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            assert_eq!(
                t.set_cred("host-a", p.pid, id(1000), Some(rem.clone()))
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
            assert_eq!(
                t.reexec(
                    "host-a",
                    p.pid,
                    ReexecSpec {
                        path: "/bin/other".into(),
                        argv: vec![],
                        env: vec![],
                        cwd: None,
                        runtime: None,
                        cloud_access: true,
                        new_remote: Some(rem),
                    },
                    101
                )
                .unwrap_err()
                .errno,
                Errno::EPERM
            );
            let proc = t.proc(p.pid).unwrap();
            assert_eq!(proc.path, "/bin/app");
            assert!(proc.cred.remote.is_none());
        }
    }

    #[test]
    fn migrations_require_write_authority_on_source_destination_and_common_ancestor() {
        let mut t = table_with_init();
        let owner = id(1000);
        let root = Identity::root();
        let p = t
            .spawn(
                SpawnSpec::new(
                    "/bin/app",
                    LocalCred::local_only(owner.clone(), 0o022),
                    "host-a",
                ),
                100,
            )
            .unwrap();
        for path in ["/user/a", "/user/b", "/user/a/one", "/user/a/two"] {
            t.cgroup_create(&owner, Some(p.pid), path, None, None)
                .unwrap();
        }
        t.cgroup_create(&root, None, "/user/restricted", None, None)
            .unwrap();
        t.cgroup_attach(&root, p.pid, "/user/restricted").unwrap();
        for dest in ["/user", "/user/a"] {
            assert_eq!(
                t.cgroup_attach(&owner, p.pid, dest).unwrap_err().errno,
                Errno::EACCES
            );
        }
        t.cgroup_attach(&root, p.pid, "/user/a/one").unwrap();
        assert_eq!(
            t.cgroup_attach(&owner, p.pid, "/user/b").unwrap_err().errno,
            Errno::EACCES
        );
        t.cgroup_attach(&owner, p.pid, "/user/a/two").unwrap();
    }

    #[test]
    fn restricting_a_volume_revokes_the_previously_issued_bearer() {
        for scope in [
            RemoteScope {
                volumes_ro: true,
                ..RemoteScope::full()
            },
            RemoteScope {
                volume_ids: vec!["authorized".into()],
                ..RemoteScope::full()
            },
        ] {
            let mut table = table_with_init();
            table.boot_init("host", 100).unwrap();
            let mut issued = remote("broad", 1000, true);
            issued.scope = RemoteScope::full();
            let cred = LocalCred::with_remote(id(1000), 0o022, issued);
            let child = table
                .spawn(SpawnSpec::new("/bin/mount", cred, "host"), 101)
                .unwrap();
            assert_eq!(
                table
                    .set_remote_scope_cap("host", child.pid, scope)
                    .unwrap(),
                ["broad"]
            );
            assert!(table.proc(child.pid).unwrap().cred.remote.is_none());
        }
    }

    #[test]
    fn codex_19_remote_scope_cap_attenuates_monotonically_and_revokes_excess_cred() {
        let mut t = table_with_init();
        t.boot_init("host-a", 100).unwrap();
        let ann = id(1000);
        let p = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/svc",
                    LocalCred::with_remote(ann, 0o022, remote("tok-full", 1000, true)),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        // Restrict to empty cloud scope -> clears cloud_access & revokes token!
        let revoked = t
            .set_remote_scope_cap("host-a", p.pid, RemoteScope::default())
            .unwrap();
        assert_eq!(revoked, vec!["tok-full".to_string()]);
        let after = t.proc(p.pid).unwrap();
        assert!(!after.cred.cloud_access);
        assert!(after.cred.remote.is_none());
        assert!(after.cred.allowed_remote_scope.as_ref().unwrap().is_empty());

        // Attempting to widen back to full stays capped at empty!
        assert_eq!(
            t.set_remote_scope_cap("host-a", p.pid, RemoteScope::full())
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert!(
            t.proc(p.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn net_only_scope_survives_normal_reexec_strips_on_drop_and_preserves_none_cap() {
        let net_scope = abi::net_ctl::NetScope {
            rules: vec![abi::net_ctl::EgressRule {
                host: abi::net_ctl::HostMatch::Exact("93.184.216.34".into()),
                ports: vec![abi::net_ctl::PortRange::single(443)],
                tls: abi::net_ctl::TlsPolicy::Any,
            }],
            quota: abi::net_ctl::NetQuota::default(),
        };
        let net_only = RemoteScope {
            net: Some(net_scope.clone()),
            ..RemoteScope::default()
        };

        // 1. `grant.user` (set_cred while cap is `None`) followed by `set_remote_scope_cap(net_only)`
        //    must NOT be poisoned; normal `reexec(..., cloud_access: false)` preserves `net_only` cap.
        let mut t = table_with_init();
        t.boot_init("host-a", 100).unwrap();
        let p = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/svc",
                    LocalCred::local_only(id(0), 0o022),
                    "host-a",
                ),
                101,
            )
            .unwrap();
        // Simulate `grant.user` dropping root -> uid 1000 BEFORE `set_remote_scope_cap`.
        t.set_cred("host-a", p.pid, id(1000), None).unwrap();
        assert!(t.proc(p.pid).unwrap().cred.allowed_remote_scope.is_none());
        t.set_remote_scope_cap("host-a", p.pid, net_only.clone())
            .unwrap();
        assert_eq!(
            t.proc(p.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .and_then(|s| s.net.as_ref()),
            Some(&net_scope)
        );

        // Normal `reexec` (with `cloud_access: false`, as `net_only` has `cloud_fs: false`) preserves cap!
        t.reexec(
            "host-a",
            p.pid,
            ReexecSpec {
                path: "/usr/bin/svc2".into(),
                argv: vec!["svc2".into()],
                env: vec![],
                cwd: None,
                runtime: None,
                cloud_access: false,
                new_remote: None,
            },
            102,
        )
        .unwrap();
        assert_eq!(
            t.proc(p.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .and_then(|s| s.net.as_ref()),
            Some(&net_scope)
        );

        // Explicit `--no-cloud` attenuation (`set_remote_scope_cap(..., RemoteScope::default())`) strips net!
        t.set_remote_scope_cap("host-a", p.pid, RemoteScope::default())
            .unwrap();
        assert!(
            !t.proc(p.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .unwrap()
                .has_net()
        );

        // 2. Privilege drop (`set_cred` changing UID) on a process with an existing `net_only` cap strips it!
        let p2 = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/root-net",
                    LocalCred::local_only(id(0), 0o022),
                    "host-a",
                ),
                103,
            )
            .unwrap();
        t.set_remote_scope_cap("host-a", p2.pid, net_only).unwrap();
        assert!(
            t.proc(p2.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .unwrap()
                .has_net()
        );
        t.set_cred("host-a", p2.pid, id(1000), None).unwrap();
        assert!(
            !t.proc(p2.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .unwrap()
                .has_net()
        );

        // 3. `os-native` process (`allowed_remote_scope: None`) survives `reexec(..., cloud_access: false)`
        //    and `set_authenticated_cred` with `allowed_remote_scope` still `None`.
        let p3 = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/app",
                    LocalCred::local_only(id(1000), 0o022),
                    "host-a",
                ),
                104,
            )
            .unwrap();
        t.reexec(
            "host-a",
            p3.pid,
            ReexecSpec {
                path: "/usr/bin/netctl".into(),
                argv: vec!["netctl".into()],
                env: vec![],
                cwd: None,
                runtime: None,
                cloud_access: false,
                new_remote: None,
            },
            105,
        )
        .unwrap();
        assert!(t.proc(p3.pid).unwrap().cred.allowed_remote_scope.is_none());
        t.set_authenticated_cred("host-a", p3.pid, id(0), None)
            .unwrap();
        assert!(t.proc(p3.pid).unwrap().cred.allowed_remote_scope.is_none());

        // 4. `overlay`-only scope cap (`cloud_fs: false, overlay: Some(...)`) survives `reexec`
        //    and is stripped on privilege drop or explicit `--no-cloud` cap (Phase 10b #87).
        let ov_scope = abi::overlay::OverlayScope::default_network();
        let ov_only = RemoteScope {
            overlay: Some(ov_scope.clone()),
            ..RemoteScope::default()
        };
        let p4 = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/tunctl",
                    LocalCred::local_only(id(0), 0o022),
                    "host-a",
                ),
                106,
            )
            .unwrap();
        t.set_remote_scope_cap("host-a", p4.pid, ov_only.clone())
            .unwrap();
        t.reexec(
            "host-a",
            p4.pid,
            ReexecSpec {
                path: "/usr/bin/tunctl".into(),
                argv: vec!["tunctl".into()],
                env: vec![],
                cwd: None,
                runtime: None,
                cloud_access: false,
                new_remote: None,
            },
            107,
        )
        .unwrap();
        assert_eq!(
            t.proc(p4.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .and_then(|s| s.overlay.as_ref()),
            Some(&ov_scope)
        );
        t.set_cred("host-a", p4.pid, id(1000), None).unwrap();
        assert!(
            !t.proc(p4.pid)
                .unwrap()
                .cred
                .allowed_remote_scope
                .as_ref()
                .unwrap()
                .has_overlay()
        );
    }

    #[test]
    fn bind_minted_remote_and_refresh_preserve_cloud_access_monotonically() {
        let mut t = table_with_init();
        t.boot_init("host-a", 1).unwrap();
        let mut settings_cred = LocalCred::local_only(id(1000), 0o022);
        settings_cred.cloud_access = true;
        let p = t
            .spawn(
                SpawnSpec::new("/usr/bin/settings", settings_cred, "host-a"),
                10,
            )
            .unwrap();
        assert!(t.proc(p.pid).unwrap().cred.cloud_access);

        // Minting a CloudControl token with `cloud_fs: false` (`rem.cloud_access == false`)
        // must NOT poison `proc.cred.cloud_access` to `false`.
        let ctrl_tok = RemoteCredRef {
            token: "tok-ctrl-1".into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "inst-1".into(),
            lineage: "lin-1".into(),
            cloud_access: false,
            scope: RemoteScope::default(),
        };
        assert!(t.bind_minted_remote("host-a", p.pid, ctrl_tok).unwrap().is_empty());
        let p_ref = t.proc(p.pid).unwrap();
        assert!(p_ref.cred.cloud_access);
        assert!(!p_ref.cred.remote.as_ref().unwrap().cloud_access);

        // Refresh clears the stale token in place without flipping `cloud_access` to `false`.
        assert!(!t.clear_remote_for_refresh(p.pid, "wrong-tok"));
        assert!(t.clear_remote_for_refresh(p.pid, "tok-ctrl-1"));
        assert!(t.proc(p.pid).unwrap().cred.cloud_access);
        assert!(t.proc(p.pid).unwrap().cred.remote.is_none());

        // Replacing a live token returns the displaced token for server revocation.
        let tok2 = RemoteCredRef {
            token: "tok-ctrl-2".into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "inst-1".into(),
            lineage: "lin-1".into(),
            cloud_access: false,
            scope: RemoteScope::default(),
        };
        let tok3 = RemoteCredRef {
            token: "tok-ctrl-3".into(),
            ..tok2.clone()
        };
        assert!(t.bind_minted_remote("host-a", p.pid, tok2).unwrap().is_empty());
        assert_eq!(
            t.bind_minted_remote("host-a", p.pid, tok3).unwrap(),
            vec!["tok-ctrl-2".to_string()]
        );

        // Attenuated process (`cloud_access: false`) can NEVER escalate via `bind_minted_remote`.
        let atten = t
            .spawn(
                SpawnSpec::new(
                    "/usr/bin/worker",
                    LocalCred::local_only(id(1000), 0o022),
                    "host-a",
                ),
                11,
            )
            .unwrap();
        let fs_tok = RemoteCredRef {
            token: "tok-fs".into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "inst-1".into(),
            lineage: "lin-1".into(),
            cloud_access: true,
            scope: RemoteScope::full(),
        };
        assert_eq!(
            t.bind_minted_remote("host-a", atten.pid, fs_tok)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        assert!(!t.proc(atten.pid).unwrap().cred.cloud_access);
    }

    #[test]
    fn r6_h15_session_invalidation_revokes_bearerless_refresh_and_ceiling_pids() {
        let mut t = table_with_init();
        t.boot_init("host-a", 1).unwrap();

        let mk_cloud_proc = |t: &mut LocalProcessTable, name: &str| {
            let mut cred = LocalCred::local_only(id(1000), 0o022);
            cred.cloud_access = true;
            t.spawn(SpawnSpec::new(name, cred, "host-a"), 10).unwrap().pid
        };
        let refreshing_pid = mk_cloud_proc(&mut t, "/usr/bin/refreshing");
        let ceiling_only_pid = mk_cloud_proc(&mut t, "/usr/bin/ceiling-only");
        let untouched_pid = mk_cloud_proc(&mut t, "/usr/bin/shell");

        let narrow_tok = RemoteCredRef {
            token: "tok-narrow-refresh".into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "inst-1".into(),
            lineage: "lin-1".into(),
            cloud_access: true,
            scope: RemoteScope {
                cloud_fs: true,
                volumes: true,
                volume_ids: vec!["vol-a".into()],
                ..RemoteScope::default()
            },
        };
        t.bind_minted_remote("host-a", refreshing_pid, narrow_tok)
            .unwrap();
        assert!(t.clear_remote_for_refresh(refreshing_pid, "tok-narrow-refresh"));
        // Fork mid-refresh: child inherits bearerless `cloud_access = true` AND refresh marker.
        let forked_child = t.fork("host-a", refreshing_pid, false, 11).unwrap().pid;
        assert!(t.proc(refreshing_pid).unwrap().cred.remote.is_none());
        assert!(t.proc(refreshing_pid).unwrap().cred.cloud_access);
        assert!(t.proc(forked_child).unwrap().cred.cloud_access);

        // Session invalidation must disable `cloud_access` on refreshing PID, its mid-refresh
        // forked child, AND any PID carrying an explicit ceiling, while leaving an untouched
        // fresh interactive shell intact.
        t.revoke_cloud_access_for_refresh_and_pids([ceiling_only_pid]);
        assert!(!t.proc(refreshing_pid).unwrap().cred.cloud_access);
        assert!(!t.proc(forked_child).unwrap().cred.cloud_access);
        assert!(!t.proc(ceiling_only_pid).unwrap().cred.cloud_access);
        assert!(t.proc(untouched_pid).unwrap().cred.cloud_access);
    }

    #[test]
    fn r8_h14_h15_h18_h19_proc_table_guards() {
        let mut t = table_with_init();
        t.boot_init("host-a", 1).unwrap();

        let pinned = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-a".into()],
            ro_volume_ids: vec!["vol-esp".into()],
            net: Some(abi::net_ctl::NetScope {
                rules: vec![abi::net_ctl::EgressRule {
                    host: abi::net_ctl::HostMatch::Exact("example.com".into()),
                    ports: vec![abi::net_ctl::PortRange {
                        start: 443,
                        end: 443,
                    }],
                    tls: Default::default(),
                }],
                quota: Default::default(),
            }),
            ..RemoteScope::default()
        };
        let mut cred = LocalCred::local_only(id(1000), 0o022);
        cred.cloud_access = true;
        cred.allowed_remote_scope = Some(pinned.clone());
        let p = t
            .spawn(SpawnSpec::new("/usr/bin/pinned", cred, "host-a"), 10)
            .unwrap()
            .pid;

        // R7-H15: malformed inactive `volume_ids` with `volumes == false` is rejected (`EINVAL`).
        let malformed = RemoteScope {
            cloud_fs: true,
            volumes: false,
            volume_ids: vec!["vol-a".into()],
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        assert_eq!(
            t.set_remote_scope_cap("host-a", p, malformed)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        // R7-H14: dropping positive `volume_ids` while keeping `cloud_fs` is rejected (`EPERM`).
        let drop_pin = RemoteScope {
            cloud_fs: true,
            volumes: false,
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        assert_eq!(
            t.set_remote_scope_cap("host-a", p, drop_pin)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );

        // R7-H14: disjoint positive `volume_ids` is also rejected (`EPERM`).
        let disjoint = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-other".into()],
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        assert_eq!(
            t.set_remote_scope_cap("host-a", p, disjoint)
                .unwrap_err()
                .errno,
            Errno::EPERM
        );

        // Pure `net`-only narrowing (no control caps) remains allowed.
        let net_only = RemoteScope {
            net: pinned.net.clone(),
            ro_volume_ids: vec!["vol-esp".into()],
            ..RemoteScope::default()
        };
        t.set_remote_scope_cap("host-a", p, net_only.clone())
            .unwrap();
        let net_tok = RemoteCredRef {
            token: "tok-net-r8".into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "inst-1".into(),
            lineage: "lin-1".into(),
            cloud_access: false,
            scope: net_only.clone(),
        };
        t.bind_minted_remote("host-a", p, net_tok).unwrap();
        assert!(t.clear_remote_for_refresh(p, "tok-net-r8"));
        assert_eq!(t.refresh_pending_token(p), Some("tok-net-r8"));

        // R7-H19: bearerless reexec preserves `refresh_pending_pids` while affirmative `net` cap survives.
        t.reexec(
            "host-a",
            p,
            ReexecSpec {
                path: "/usr/bin/pinned-next".into(),
                argv: vec!["pinned-next".into()],
                env: vec![],
                cwd: None,
                runtime: None,
                cloud_access: false,
                new_remote: None,
            },
            11,
        )
        .unwrap();
        assert!(t.is_refresh_pending(p));

        // R7-H19: ordinary parented `spawn` (`ppid: Some(parent)`) propagates `refresh_pending_pids`.
        let mut parent_cred = LocalCred::local_only(id(1000), 0o022);
        parent_cred.cloud_access = true;
        let parent_pid = t
            .spawn(SpawnSpec::new("/usr/bin/parent", parent_cred.clone(), "host-a"), 12)
            .unwrap()
            .pid;
        t.bind_minted_remote(
            "host-a",
            parent_pid,
            RemoteCredRef {
                token: "tok-parent-r8".into(),
                uid: 1000,
                gid: 1000,
                groups: vec![1000],
                instance_id: "inst-1".into(),
                lineage: "lin-1".into(),
                cloud_access: true,
                scope: RemoteScope::full(),
            },
        )
        .unwrap();
        assert!(t.clear_remote_for_refresh(parent_pid, "tok-parent-r8"));

        let mut child_spec = SpawnSpec::new("/usr/bin/child", parent_cred, "host-a");
        child_spec.ppid = Some(parent_pid);
        let child_pid = t.spawn(child_spec, 13).unwrap().pid;
        assert_eq!(t.refresh_pending_token(child_pid), Some("tok-parent-r8"));

        // Child spawned with `remote: false` (deny-all) does NOT get marked pending.
        let mut no_cloud_cred = LocalCred::local_only(id(1000), 0o022);
        no_cloud_cred.cloud_access = false;
        no_cloud_cred.allowed_remote_scope = Some(RemoteScope::default());
        let mut no_cloud_spec = SpawnSpec::new("/usr/bin/offline", no_cloud_cred, "host-a");
        no_cloud_spec.ppid = Some(parent_pid);
        let offline_pid = t.spawn(no_cloud_spec, 13).unwrap().pid;
        assert!(!t.is_refresh_pending(offline_pid));

        // R7-H18: authoritative revocation of `tok-parent-r8` retires BOTH the refreshing parent
        // AND the ordinary parented child spawned mid-refresh, while `tok-net-r8` retires `p` and
        // preserves `ro_volume_ids`.
        t.drop_revoked_remote_token("tok-parent-r8");
        assert!(!t.proc(parent_pid).unwrap().cred.cloud_access);
        assert!(!t.proc(child_pid).unwrap().cred.cloud_access);
        assert!(!t.is_refresh_pending(parent_pid));
        assert!(!t.is_refresh_pending(child_pid));

        t.drop_revoked_remote_token("tok-net-r8");
        let p_cap = t.proc(p).unwrap().cred.allowed_remote_scope.as_ref().unwrap();
        assert!(!p_cap.has_net());
        assert_eq!(p_cap.ro_volume_ids, vec!["vol-esp".to_string()]);
        assert!(!t.is_refresh_pending(p));

        // R8-H4: Installing a positive `volume_ids` pin via `set_remote_scope_cap` MUST clear and
        // return for revocation an already-cached unpinned `volumes: false, cloud_fs: true` bearer.
        let mut pin_cred = LocalCred::local_only(id(1000), 0o022);
        pin_cred.cloud_access = true;
        pin_cred.remote = Some(RemoteCredRef {
            token: "tok-unpinned-ctrl".into(),
            uid: 1000,
            gid: 1000,
            groups: vec![1000],
            instance_id: "inst-1".into(),
            lineage: "lin-1".into(),
            cloud_access: true,
            scope: RemoteScope {
                cloud_fs: true,
                volumes: false,
                ..RemoteScope::default()
            },
        });
        let pin_pid = t
            .spawn(SpawnSpec::new("/usr/bin/pin-test", pin_cred, "host-a"), 14)
            .unwrap()
            .pid;
        let pinned_cap = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["vol-a".into()],
            ..RemoteScope::default()
        };
        let revoked = t
            .set_remote_scope_cap("host-a", pin_pid, pinned_cap)
            .unwrap();
        assert_eq!(revoked, vec!["tok-unpinned-ctrl".to_string()]);
        assert!(t.proc(pin_pid).unwrap().cred.remote.is_none());
    }

    #[test]
    fn voluntary_sign_out_preserves_unattenuated_cloud_access_and_revokes_attenuated() {
        // #155: Voluntary Cloud sign-out clears remote tokens without permanently flipping
        // `cloud_access = false` on unattenuated processes (e.g. `/usr/bin/settings`), while
        // still enforcing monotonic denial on `--no-cloud`, attenuated, and mid-refresh PIDs.
        let mut t = table_with_init();

        let mk_remote = |tok: &str| RemoteCredRef {
            token: tok.into(),
            uid: 1001,
            gid: 1001,
            groups: vec![1001],
            instance_id: "inst-1".into(),
            lineage: "lin-1".into(),
            cloud_access: false,
            scope: RemoteScope::default(),
        };

        let mut settings_cred = LocalCred::local_only(id(0), 0o022);
        settings_cred.cloud_access = true;
        settings_cred.remote = Some(mk_remote("tok-settings"));
        let settings_pid = t
            .spawn(SpawnSpec::new("/usr/bin/settings", settings_cred, "host-a"), 2)
            .unwrap()
            .pid;

        let mut narrowed_cred = LocalCred::local_only(id(0), 0o022);
        narrowed_cred.cloud_access = true;
        narrowed_cred.allowed_remote_scope = Some(RemoteScope {
            cloud_fs: true,
            ..RemoteScope::default()
        });
        narrowed_cred.remote = Some(mk_remote("tok-settings"));
        let narrowed_pid = t
            .spawn(SpawnSpec::new("/usr/bin/narrowed", narrowed_cred, "host-a"), 3)
            .unwrap()
            .pid;

        let mut nocloud_cred = LocalCred::local_only(id(0), 0o022);
        nocloud_cred.cloud_access = false;
        let nocloud_pid = t
            .spawn(SpawnSpec::new("/usr/bin/offline", nocloud_cred, "host-a"), 4)
            .unwrap()
            .pid;

        let mut refresh_cred = LocalCred::local_only(id(0), 0o022);
        refresh_cred.cloud_access = true;
        refresh_cred.remote = Some(mk_remote("tok-settings"));
        let refresh_pid = t
            .spawn(SpawnSpec::new("/usr/bin/refresh", refresh_cred, "host-a"), 5)
            .unwrap()
            .pid;
        assert!(t.clear_remote_for_refresh(refresh_pid, "tok-settings"));

        // Even if all PIDs are passed in the preserve set, only unattenuated `settings_pid` keeps
        // `cloud_access = true`; narrowed, `--no-cloud`, and mid-refresh PIDs are never escalated.
        let preserve = BTreeSet::from([settings_pid, narrowed_pid, nocloud_pid, refresh_pid]);
        t.clear_remote_token_for_sign_out("tok-settings", &preserve);

        let s = t.proc(settings_pid).unwrap();
        assert!(s.cred.remote.is_none());
        assert!(
            s.cred.cloud_access,
            "#155: unattenuated Settings PID must retain cloud_access after voluntary sign-out"
        );

        let n = t.proc(narrowed_pid).unwrap();
        assert!(n.cred.remote.is_none());
        assert!(
            !n.cred.cloud_access,
            "attenuated process must still lose cloud_access on sign-out"
        );

        let o = t.proc(nocloud_pid).unwrap();
        assert!(!o.cred.cloud_access, "--no-cloud process must stay false");

        let r = t.proc(refresh_pid).unwrap();
        assert!(
            !r.cred.cloud_access,
            "refresh-pending process must still lose cloud_access (R7-H18)"
        );
    }

    #[test]
    fn cgroup_v2_hierarchical_pids_oom_cpu_freeze_no_internal_proc_and_io_pacer() {
        let mut t = LocalProcessTable::new(
            InstanceIdentity {
                instance: "cg-v2-full".into(),
                host: "host-a".into(),
            },
            1_000,
        );
        t.boot_init("host-a", 1_000).unwrap();

        // 1. Create parent & child cgroups and verify no-internal-process rule.
        t.cgroup_create(&id(0), None, "/user/team", None, None)
            .unwrap();
        let mut child_spec = SpawnSpec::new("/usr/bin/a", LocalCred::local_only(id(0), 0o022), "host-a");
        child_spec.cgroup = Some("/user/team".into());
        let p_in_team = t.spawn(child_spec, 1_001).unwrap().pid;

        // Enabling subtree_control on non-builtin `/user/team` while it has a direct live process MUST fail EBUSY!
        assert_eq!(
            t.cgroup_set_effects(&id(0), "/user/team", "cgroup.subtree_control", "+cpu +pids", 1_001)
                .unwrap_err()
                .errno,
            Errno::EBUSY
        );
        // Move process out, enable subtree_control, create child leaf, then verify direct attach into `/user/team` fails EBUSY.
        t.cgroup_attach_effects(&id(0), p_in_team, "/user").unwrap();
        t.cgroup_set_effects(
            &id(0),
            "/user/team",
            "cgroup.subtree_control",
            "+cpu +io +memory +pids",
            1_002,
        )
        .unwrap();
        assert_eq!(
            t.cgroup_attach_effects(&id(0), p_in_team, "/user/team")
                .unwrap_err()
                .errno,
            Errno::EBUSY
        );
        t.cgroup_create(&id(0), None, "/user/team/worker", None, None)
            .unwrap();
        t.cgroup_attach_effects(&id(0), p_in_team, "/user/team/worker")
            .unwrap();

        // 2. Hierarchical `pids.max` enforced on ancestor `/user/team`, incrementing `pids.events max` + watch notification.
        let wd_pids = t
            .watches_mut()
            .add_watch(1, "/sys/fs/cgroup/user/team/pids.events", crate::watch::IN_MODIFY)
            .unwrap();
        t.cgroup_set_effects(&id(0), "/user/team", "pids.max", "1", 1_003)
            .unwrap();
        let mut over_spec = SpawnSpec::new("/usr/bin/b", LocalCred::local_only(id(0), 0o022), "host-a");
        over_spec.cgroup = Some("/user/team/worker".into());
        assert_eq!(t.spawn(over_spec, 1_004).unwrap_err().errno, Errno::EAGAIN);
        assert_eq!(t.cgroup_snapshot("/user/team").unwrap().pids_events.max, 1);
        let pids_ev = t.watches_mut().drain_events(1);
        assert!(pids_ev.iter().any(|e| e.wd == wd_pids));

        // Lift pids.max and spawn a second process with a remote token to test OOM kill + revocation.
        t.cgroup_set_effects(&id(0), "/user/team", "pids.max", "8", 1_005)
            .unwrap();
        let mut big_cred = LocalCred::local_only(id(0), 0o022);
        big_cred.remote = Some(remote("tok-oom-victim", 0, true));
        let mut big_spec = SpawnSpec::new("/usr/bin/hog", big_cred, "host-a");
        big_spec.cgroup = Some("/user/team/worker".into());
        let p_hog = t.spawn(big_spec, 1_006).unwrap().pid;

        // 3. Hierarchical `memory.max`, `memory.peak`, `memory.events`, and OOM-kill `CgroupEffectBatch`.
        t.cgroup_set_effects(&id(0), "/user/team", "memory.max", "1048576", 1_007)
            .unwrap();
        t.reserve_memory_effects("host-a", p_in_team, 262_144, false, 1_008)
            .unwrap();
        t.reserve_memory_effects("host-a", p_hog, 524_288, false, 1_009)
            .unwrap();
        assert_eq!(t.cgroup_snapshot("/user/team").unwrap().memory_peak, 786_432);
        let (oom_res, oom_batch) =
            t.reserve_memory_with_effects("host-a", p_hog, 1_048_576, true, 1_010);
        assert_eq!(oom_res.unwrap_err().errno, Errno::EAGAIN);
        assert_eq!(oom_batch.oom_kills.len(), 1);
        assert_eq!(oom_batch.oom_kills[0].victim_pid, p_hog);
        assert!(oom_batch.signals.iter().any(|s| s.pid == p_hog && s.signal == SIGKILL && s.killed));
        assert!(oom_batch.revoked_tokens.contains(&"tok-oom-victim".to_string()));
        let team_snap = t.cgroup_snapshot("/user/team").unwrap();
        assert!(team_snap.memory_events.max >= 1);
        assert_eq!(team_snap.memory_events.oom, 1);
        assert_eq!(team_snap.memory_events.oom_kill, 1);
        // Ancestor `/` must also receive propagated memory.events counters (P2 #2).
        let root_snap = t.cgroup_snapshot("/").unwrap();
        assert!(root_snap.memory_events.max >= 1);
        assert!(root_snap.memory_events.oom >= 1);
        assert!(root_snap.memory_events.oom_kill >= 1);

        // 4. Hierarchical `cpu.max` + `cpu.weight` throttling & `cpu.stat`.
        t.cgroup_set_effects(&id(0), "/user/team", "cpu.max", "10000 100000", 1_011)
            .unwrap();
        t.cgroup_set_effects(&id(0), "/user/team/worker", "cpu.weight", "250", 1_011)
            .unwrap();
        let d1 = t.request_cpu_slice(p_in_team, 10_000, 10_000).unwrap();
        assert!(matches!(
            d1,
            crate::scheduler::SliceDecision::Granted { slice_usec: 10_000, .. }
        ));
        t.account_cpu_execution(p_in_team, 9_000, 1_000, 10_000, 20_000)
            .unwrap();
        let d2 = t.request_cpu_slice(p_in_team, 20_000, 4_000).unwrap();
        assert!(matches!(
            d2,
            crate::scheduler::SliceDecision::Throttled { quota_throttled: true, .. }
        ));
        let cpu_st = t.cgroup_snapshot("/user/team").unwrap().cpu_stat;
        assert_eq!(cpu_st.usage_usec, 10_000);
        assert_eq!(cpu_st.user_usec, 9_000);
        assert_eq!(cpu_st.system_usec, 1_000);
        assert!(cpu_st.nr_throttled >= 1);

        // 5. Deadlock-free `cgroup.freeze` (`host_critical_depth` guard) + `cgroup.events` + `cgroup.kill`.
        let wd_ev = t
            .watches_mut()
            .add_watch(1, "/sys/fs/cgroup/user/team/cgroup.events", crate::watch::IN_MODIFY)
            .unwrap();
        let freeze_batch = t
            .cgroup_set_effects(&id(0), "/user/team", "cgroup.freeze", "1", 1_012)
            .unwrap();
        assert!(
            freeze_batch
                .freeze_transitions
                .iter()
                .any(|f| f.pid == p_in_team && f.frozen)
        );
        let fgen = freeze_batch.freeze_transitions[0].freeze_gen;
        // Not yet acknowledged -> `cgroup.events frozen` MUST still be false!
        assert!(!t.is_cgroup_effectively_frozen("/user/team"));
        assert!(!t.is_cgroup_effectively_frozen("/user/team/worker"));
        // Inside host critical section -> `ack_freeze(parked=true)` MUST fail EBUSY!
        t.enter_host_critical(p_in_team).unwrap();
        assert!(!t.can_park_for_freeze(p_in_team));
        assert_eq!(
            t.ack_freeze(p_in_team, fgen, true).unwrap_err().errno,
            Errno::EBUSY
        );
        t.exit_host_critical(p_in_team).unwrap();
        assert!(t.can_park_for_freeze(p_in_team));
        t.ack_freeze(p_in_team, fgen, true).unwrap();
        // Now BOTH parent and inherited child report `frozen = 1`!
        assert!(t.is_cgroup_effectively_frozen("/user/team"));
        assert!(t.is_cgroup_effectively_frozen("/user/team/worker"));
        assert!(t.watches_mut().drain_events(1).iter().any(|e| e.wd == wd_ev));

        // Thaw restores non-frozen state and emits transition.
        let thaw_batch = t
            .cgroup_set_effects(&id(0), "/user/team", "cgroup.freeze", "0", 1_013)
            .unwrap();
        assert!(
            thaw_batch
                .freeze_transitions
                .iter()
                .any(|f| f.pid == p_in_team && !f.frozen)
        );
        assert!(!t.is_cgroup_effectively_frozen("/user/team"));

        // 6. Local `io.max` (`rbps`, `wbps`, `riops`, `wiops`) + `io.stat`.
        t.cgroup_set_effects(
            &id(0),
            "/user/team",
            "io.max",
            "254:0 rbps=4096 wbps=2048 riops=10 wiops=5",
            1_014,
        )
        .unwrap();
        let dec1 = t
            .pace_local_io(
                p_in_team,
                "254:0",
                crate::cgroup_accounting::IoDirection::Write,
                4096,
                1,
                10_000,
                false,
            )
            .unwrap();
        // 4096 bytes at wbps=2048 requires 2000 ms admission delay!
        assert_eq!(dec1.sleep_ms, 2_000);
        // Immediate nonblocking second write hits EAGAIN without advancing!
        assert_eq!(
            t.pace_local_io(
                p_in_team,
                "254:0",
                crate::cgroup_accounting::IoDirection::Write,
                4096,
                1,
                10_000,
                true,
            )
            .unwrap_err()
            .errno,
            Errno::EAGAIN
        );
        t.record_local_io(
            p_in_team,
            "254:0",
            crate::cgroup_accounting::IoDirection::Write,
            4096,
        )
        .unwrap();
        let team_io = t.cgroup_snapshot("/user/team").unwrap().io_stat.totals();
        assert_eq!(team_io.wbytes, 4096);
        assert_eq!(team_io.wios, 1);

        // 7. `cgroup.kill` breaks through freeze and emits SIGKILL!
        t.cgroup_set_effects(&id(0), "/user/team", "cgroup.freeze", "1", 1_015)
            .unwrap();
        let kill_batch = t
            .cgroup_set_effects(&id(0), "/user/team", "cgroup.kill", "1", 1_016)
            .unwrap();
        assert!(
            kill_batch
                .signals
                .iter()
                .any(|s| s.pid == p_in_team && s.signal == SIGKILL && s.killed)
        );
    }

    #[test]
    fn cgroup_v2_nested_freeze_idle_scheduler_refund_and_zombie_invariants() {
        let mut t = table_with_init();
        t.cgroup_create(&id(0), None, "/user/parent", None, None).unwrap();
        t.cgroup_set_effects(&id(0), "/user/parent", "cgroup.subtree_control", "+cpu +memory +pids", 101)
            .unwrap();
        t.cgroup_create(&id(0), None, "/user/parent/a", None, None).unwrap();
        t.cgroup_create(&id(0), None, "/user/parent/b", None, None).unwrap();

        let mut sa = SpawnSpec::new("/usr/bin/a", LocalCred::local_only(id(0), 0o022), "host-a");
        sa.cgroup = Some("/user/parent/a".into());
        let pa = t.spawn(sa, 102).unwrap().pid;

        let mut sb = SpawnSpec::new("/usr/bin/b", LocalCred::local_only(id(0), 0o022), "host-a");
        sb.cgroup = Some("/user/parent/b".into());
        let pb = t.spawn(sb, 103).unwrap().pid;

        // 1. Nested parent freeze after child is ALREADY frozen & acked must complete without
        //    requiring a redundant re-ack from the already-parked child (P1 #2).
        let child_fb = t
            .cgroup_set_effects(&id(0), "/user/parent/a", "cgroup.freeze", "1", 104)
            .unwrap();
        let child_gen = child_fb.freeze_transitions[0].freeze_gen;
        t.ack_freeze(pa, child_gen, true).unwrap();
        assert!(t.is_cgroup_effectively_frozen("/user/parent/a"));

        let parent_fb = t
            .cgroup_set_effects(&id(0), "/user/parent", "cgroup.freeze", "1", 105)
            .unwrap();
        let pb_tr = parent_fb
            .freeze_transitions
            .iter()
            .find(|tr| tr.pid == pb)
            .expect("pb transition");
        t.ack_freeze(pb, pb_tr.freeze_gen, true).unwrap();
        // `pa` was already parked, so `/user/parent` MUST now be effectively frozen immediately!
        assert!(t.is_cgroup_effectively_frozen("/user/parent"));
        assert!(t.is_cgroup_effectively_frozen("/user/parent/a"));
        assert!(t.is_cgroup_effectively_frozen("/user/parent/b"));

        // Thaw parent while child `a` remains locally frozen -> `a` stays frozen, `b` thaws.
        t.cgroup_set_effects(&id(0), "/user/parent", "cgroup.freeze", "0", 106)
            .unwrap();
        assert!(!t.is_cgroup_effectively_frozen("/user/parent"));
        assert!(!t.is_cgroup_effectively_frozen("/user/parent/b"));
        assert!(t.is_cgroup_effectively_frozen("/user/parent/a"));

        // Thaw `a` so both can run CPU tests.
        t.cgroup_set_effects(&id(0), "/user/parent/a", "cgroup.freeze", "0", 107)
            .unwrap();

        // 2. Inactive/sleeping sibling auto-expiry + `set_task_active(false)` prevents starvation (P1 #1).
        t.cgroup_set_effects(&id(0), "/user/parent/a", "cpu.weight", "100", 108)
            .unwrap();
        t.cgroup_set_effects(&id(0), "/user/parent/b", "cpu.weight", "100", 108)
            .unwrap();
        // Both request a slice at t = 1_000.
        assert!(matches!(
            t.request_cpu_slice(pa, 1_000, 4_000).unwrap(),
            crate::scheduler::SliceDecision::Granted { .. }
        ));
        assert!(matches!(
            t.request_cpu_slice(pb, 1_000, 4_000).unwrap(),
            crate::scheduler::SliceDecision::Granted { .. }
        ));
        // `pa` goes to sleep (`set_task_active(false)`) and `pb` keeps running: `pb` MUST never starve!
        t.set_task_active(pa, false);
        for i in 0..8u64 {
            let now = 5_000 + i * 4_000;
            let dec = t.request_cpu_slice(pb, now, 4_000).unwrap();
            assert!(
                matches!(dec, crate::scheduler::SliceDecision::Granted { .. }),
                "active peer pb must not be starved by inactive sibling pa at step {i}: {dec:?}"
            );
            t.account_cpu_execution(pb, 4_000, 0, 4_000, now + 4_000).unwrap();
        }
        // Even WITHOUT explicit `set_task_active(false)`, idle expiry (>20 ms) clears stale `pa`.
        assert!(matches!(
            t.request_cpu_slice(pa, 100_000, 4_000).unwrap(),
            crate::scheduler::SliceDecision::Granted { .. }
        ));
        // Advance > 25 ms with only `pb` running: `pb` is granted cleanly.
        for i in 0..6u64 {
            let now = 130_000 + i * 4_000;
            let dec = t.request_cpu_slice(pb, now, 4_000).unwrap();
            assert!(
                matches!(dec, crate::scheduler::SliceDecision::Granted { .. }),
                "stale sibling pa must expire after idle window at step {i}: {dec:?}"
            );
            t.account_cpu_execution(pb, 4_000, 0, 4_000, now + 4_000).unwrap();
        }

        // 3. Cross-period and post-migration CPU refunds MUST NOT corrupt new periods/destinations (P1 #6).
        t.cgroup_set_effects(&id(0), "/user/parent/a", "cpu.max", "10000 100000", 109)
            .unwrap();
        assert!(matches!(
            t.request_cpu_slice(pa, 200_000, 10_000).unwrap(),
            crate::scheduler::SliceDecision::Granted { slice_usec: 10_000, .. }
        ));
        // Jump across period boundary (now = 350_000) and report 0 usage on the old grant:
        // must NOT inflate the new period's quota beyond 10_000!
        t.account_cpu_execution(pa, 0, 0, 10_000, 350_000).unwrap();
        assert!(matches!(
            t.request_cpu_slice(pa, 350_000, 10_000).unwrap(),
            crate::scheduler::SliceDecision::Granted { slice_usec: 10_000, .. }
        ));
        assert!(matches!(
            t.request_cpu_slice(pa, 350_100, 1_000).unwrap(),
            crate::scheduler::SliceDecision::Throttled { quota_throttled: true, .. }
        ));

        // 4. `reserve_memory_with_effects` killing a larger peer allows the requesting smaller peer
        //    to succeed and charge its memory (P1 #9)!
        t.cgroup_set_effects(&id(0), "/user/parent", "memory.max", "1048576", 110)
            .unwrap();
        let (r1, _) = t.reserve_memory_with_effects("host-a", pa, 786_432, false, 111);
        assert!(r1.is_ok());
        let (r2, _) = t.reserve_memory_with_effects("host-a", pb, 262_144, false, 112);
        assert!(r2.is_ok());
        // `pb` requests growth to 524_288 -> breaches 1 MiB -> OOM kills `pa` (786 KiB) -> `pb` succeeds!
        let (r3, b3) = t.reserve_memory_with_effects("host-a", pb, 524_288, true, 113);
        assert!(r3.is_ok(), "pb growth should succeed after OOM kills larger peer pa: {r3:?}");
        assert_eq!(b3.oom_kills.len(), 1);
        assert_eq!(b3.oom_kills[0].victim_pid, pa);
        assert_eq!(t.proc(pb).unwrap().memory_bytes, 524_288);

        // 5. Zombie accounting consistency between `cgroup_stat` and `cgroup_snapshot` (P2 #1):
        //    `pa` is now a Zombie in `/user/parent/a` (not reaped yet).
        let snap_a = t.cgroup_snapshot("/user/parent/a").unwrap();
        let stat_a = t.cgroup_stat("/user/parent/a").unwrap();
        assert_eq!(snap_a.pids_current, 1);
        assert_eq!(stat_a["pids.current"].as_u64(), Some(1));
        assert!(!snap_a.subtree_populated);
        assert_eq!(stat_a["cgroup.events"]["populated"].as_u64(), Some(0));
    }

    #[test]
    fn multithread_task_table_pids_max_memory_once_fork_eagain_freeze_and_exit_group() {
        let mut t = table_with_init();
        t.cgroup_create(&id(0), None, "/user/mt", None, None).unwrap();
        t.cgroup_set_effects(&id(0), "/user/mt", "pids.max", "3", 200)
            .unwrap();
        t.cgroup_set_effects(&id(0), "/user/mt", "memory.max", "1048576", 201)
            .unwrap();

        let mut sp = SpawnSpec::new("/usr/bin/mt", LocalCred::local_only(id(0), 0o022), "host-a");
        sp.cgroup = Some("/user/mt".into());
        let leader = t.spawn(sp, 202).unwrap().pid;
        t.reserve_memory("host-a", leader, 524_288).unwrap();

        // Spawn 2 worker threads (total tasks = 3 == pids.max); memory stays charged ONCE per TGID!
        let th1 = t
            .spawn_thread("host-a", leader, Some(0x1000), 0, 0, 0)
            .unwrap();
        let th2 = t
            .spawn_thread("host-a", leader, None, 0, 0, 0)
            .unwrap();
        assert_ne!(th1.tid, leader);
        assert_ne!(th2.tid, leader);
        assert_ne!(th1.tid, th2.tid);

        let snap = t.cgroup_snapshot("/user/mt").unwrap();
        assert_eq!(snap.pids_current, 3);
        assert_eq!(snap.memory_current, 524_288, "memory.max must be charged once per TGID");
        assert_eq!(snap.direct_pids, vec![leader]);
        assert_eq!(
            t.direct_tids_in_cgroup("/user/mt").unwrap(),
            {
                let mut v = vec![leader, th1.tid, th2.tid];
                v.sort_unstable();
                v
            }
        );

        // 4th task exceeds pids.max = 3 -> EAGAIN + pids.events.max incremented.
        assert_eq!(
            t.spawn_thread("host-a", leader, None, 0, 0, 0)
                .unwrap_err()
                .errno,
            Errno::EAGAIN
        );
        assert_eq!(t.cgroup_snapshot("/user/mt").unwrap().pids_events.max, 1);

        // fork() and reexec() in a multi-threaded process fail cleanly with EAGAIN.
        assert_eq!(
            t.fork("host-a", leader, false, 203).unwrap_err().errno,
            Errno::EAGAIN
        );
        assert_eq!(
            t.reexec(
                "host-a",
                leader,
                ReexecSpec {
                    path: "/usr/bin/other".into(),
                    argv: vec!["other".into()],
                    env: Vec::new(),
                    cwd: None,
                    runtime: None,
                    cloud_access: false,
                    new_remote: None,
                },
                204
            )
            .unwrap_err()
            .errno,
            Errno::EAGAIN
        );

        // Freeze requires ALL live threads (leader + th1 + th2) to acknowledge!
        let fb = t
            .cgroup_set_effects(&id(0), "/user/mt", "cgroup.freeze", "1", 205)
            .unwrap();
        let fgen = fb.freeze_transitions[0].freeze_gen;
        t.ack_freeze(leader, fgen, true).unwrap();
        t.ack_freeze(th1.tid, fgen, true).unwrap();
        assert!(!t.is_cgroup_effectively_frozen("/user/mt"));
        t.ack_freeze(th2.tid, fgen, true).unwrap();
        assert!(t.is_cgroup_effectively_frozen("/user/mt"));
        t.cgroup_set_effects(&id(0), "/user/mt", "cgroup.freeze", "0", 206)
            .unwrap();

        // Worker thread exit frees a pids.max slot without zombifying the process.
        let d1 = t.thread_exit("host-a", th1.tid, 0, 207).unwrap();
        assert_eq!(d1.thread.clear_child_tid, Some(0x1000));
        assert!(d1.process_exit.is_none());
        assert_eq!(t.cgroup_snapshot("/user/mt").unwrap().pids_current, 2);

        // exit_group marks group exiting, blocks new thread spawns, lists remaining sibling th2.
        let eg = t
            .exit_group("host-a", leader, Some(leader), 7, None)
            .unwrap();
        assert_eq!(eg.sibling_tids, vec![th2.tid]);
        assert_eq!(
            t.spawn_thread("host-a", leader, None, 0, 0, 0)
                .unwrap_err()
                .errno,
            Errno::ESRCH
        );

        // Remaining threads exit -> last thread triggers ONE process exit with group status 7.
        assert!(
            t.thread_exit("host-a", th2.tid, 0, 208)
                .unwrap()
                .process_exit
                .is_none()
        );
        let final_exit = t.thread_exit("host-a", leader, 0, 209).unwrap();
        assert!(final_exit.thread.was_last_thread);
        assert!(final_exit.process_exit.is_some());
        assert_eq!(t.proc(leader).unwrap().state, ProcState::Zombie);
        assert_eq!(t.proc(leader).unwrap().exit_status, Some(7));
    }
}
