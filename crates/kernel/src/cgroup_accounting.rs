//! Portable cgroup v2 accounting, side-effect batching (`CgroupEffectBatch`), and hierarchical
//! local VFS `io.max` pacing (`LocalIoPacer`).
//!
//! Zero DOM / zero `wasm-bindgen` / zero async-runtime dependencies so browser `client-kernel`,
//! native `os-native`, and headless unit tests share identical cgroup v2 semantics.

use crate::proc_table::SignalDelivery;
use crate::resource::{IoLimit, io_deadline, io_iops_deadline, parse_io_device_key};
use abi::{Errno, Error};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Default Linux cgroup v2 `cpu.max` period (100 ms = 100,000 µs).
pub const DEFAULT_CPU_PERIOD_USEC: u64 = 100_000;
/// Minimum permitted `cpu.max` period (1 ms = 1,000 µs).
pub const MIN_CPU_PERIOD_USEC: u64 = 1_000;
/// Maximum permitted `cpu.max` period (1 s = 1,000,000 µs).
pub const MAX_CPU_PERIOD_USEC: u64 = 1_000_000;
/// Default Linux cgroup v2 `cpu.weight`.
pub const DEFAULT_CPU_WEIGHT: u32 = 100;
/// Minimum permitted `cpu.weight`.
pub const MIN_CPU_WEIGHT: u32 = 1;
/// Maximum permitted `cpu.weight`.
pub const MAX_CPU_WEIGHT: u32 = 10_000;

/// Stable internal cgroup identifier independent of path reuse.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CgroupId(pub u64);

/// Parsed `cpu.max` quota/period specification (`"$MAX $PERIOD"` or `"max $PERIOD"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuQuota {
    /// `None` means unlimited (`"max"`), `Some(q)` is finite µs per `period_usec`
    /// (may exceed `period_usec` for multi-core parallelism).
    pub quota_usec: Option<u64>,
    /// Period length in microseconds (`1_000..=1_000_000`).
    pub period_usec: u64,
}

impl Default for CpuQuota {
    fn default() -> Self {
        Self {
            quota_usec: None,
            period_usec: DEFAULT_CPU_PERIOD_USEC,
        }
    }
}

impl CpuQuota {
    /// Parse Linux cgroup v2 `cpu.max` text (`"max"`, `"max 100000"`, `"50000 100000"`).
    pub fn parse(raw: &str) -> Result<Self, Error> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Errno::EINVAL.into());
        }
        if trimmed == "max" {
            return Ok(Self::default());
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(Errno::EINVAL.into());
        }
        let quota_usec = if parts[0] == "max" {
            None
        } else {
            if parts[0].is_empty() || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
                return Err(Errno::EINVAL.into());
            }
            let q = parts[0].parse::<u64>().map_err(|_| Errno::EINVAL)?;
            if q == 0 {
                return Err(Errno::EINVAL.into());
            }
            Some(q)
        };
        if parts[1].is_empty() || !parts[1].bytes().all(|b| b.is_ascii_digit()) {
            return Err(Errno::EINVAL.into());
        }
        let period_usec = parts[1].parse::<u64>().map_err(|_| Errno::EINVAL)?;
        if !(MIN_CPU_PERIOD_USEC..=MAX_CPU_PERIOD_USEC).contains(&period_usec) {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "cpu.max period must be within {MIN_CPU_PERIOD_USEC}..={MAX_CPU_PERIOD_USEC} usec"
                ),
            ));
        }
        Ok(Self {
            quota_usec,
            period_usec,
        })
    }

    pub fn is_limited(&self) -> bool {
        self.quota_usec.is_some()
    }

    pub fn format(&self) -> String {
        match self.quota_usec {
            Some(q) => format!("{q} {}", self.period_usec),
            None => format!("max {}", self.period_usec),
        }
    }
}

/// Cumulative CPU accounting counters rendered in `cpu.stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuStat {
    pub usage_usec: u64,
    pub user_usec: u64,
    pub system_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

impl CpuStat {
    pub fn charge_time(&mut self, user_usec: u64, system_usec: u64) {
        self.user_usec = self.user_usec.saturating_add(user_usec);
        self.system_usec = self.system_usec.saturating_add(system_usec);
        self.usage_usec = self.user_usec.saturating_add(self.system_usec);
    }

    pub fn render(&self) -> String {
        format!(
            "usage_usec {}\nuser_usec {}\nsystem_usec {}\nnr_periods {}\nnr_throttled {}\nthrottled_usec {}\n",
            self.usage_usec,
            self.user_usec,
            self.system_usec,
            self.nr_periods,
            self.nr_throttled,
            self.throttled_usec,
        )
    }
}

/// Event counters rendered in `memory.events`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryEvents {
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
}

impl MemoryEvents {
    pub fn render(&self) -> String {
        format!(
            "max {}\noom {}\noom_kill {}\n",
            self.max, self.oom, self.oom_kill
        )
    }
}

/// Event counters rendered in `pids.events`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PidsEvents {
    pub max: u64,
}

impl PidsEvents {
    pub fn render(&self) -> String {
        format!("max {}\n", self.max)
    }
}

/// Per-device byte and IOPS counters rendered in `io.stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoDeviceStat {
    pub rbytes: u64,
    pub wbytes: u64,
    pub rios: u64,
    pub wios: u64,
}

impl IoDeviceStat {
    pub fn record(&mut self, is_write: bool, bytes: u64) {
        if is_write {
            self.wbytes = self.wbytes.saturating_add(bytes);
            self.wios = self.wios.saturating_add(1);
        } else {
            self.rbytes = self.rbytes.saturating_add(bytes);
            self.rios = self.rios.saturating_add(1);
        }
    }
}

/// Hierarchical per-device `io.stat` map keyed by canonical `"MAJ:MIN"`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoStat {
    pub devices: BTreeMap<String, IoDeviceStat>,
}

impl IoStat {
    pub fn record(&mut self, device: &str, is_write: bool, bytes: u64) {
        let canonical = parse_io_device_key(device)
            .map(|(maj, min)| format!("{maj}:{min}"))
            .unwrap_or_else(|| crate::resource::DEFAULT_IO_DEVICE.to_string());
        self.devices
            .entry(canonical)
            .or_default()
            .record(is_write, bytes);
    }

    pub fn totals(&self) -> IoDeviceStat {
        let mut out = IoDeviceStat::default();
        for st in self.devices.values() {
            out.rbytes = out.rbytes.saturating_add(st.rbytes);
            out.wbytes = out.wbytes.saturating_add(st.wbytes);
            out.rios = out.rios.saturating_add(st.rios);
            out.wios = out.wios.saturating_add(st.wios);
        }
        out
    }

    pub fn render(&self) -> String {
        let mut entries: Vec<((u32, u32), &str, IoDeviceStat)> = self
            .devices
            .iter()
            .filter(|(_, st)| st.rbytes > 0 || st.wbytes > 0 || st.rios > 0 || st.wios > 0)
            .map(|(dev, &st)| {
                let key = parse_io_device_key(dev).unwrap_or((u32::MAX, u32::MAX));
                (key, dev.as_str(), st)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
        let mut out = String::new();
        for (_, dev, st) in entries {
            out.push_str(&format!(
                "{dev} rbytes={} wbytes={} rios={} wios={}\n",
                st.rbytes, st.wbytes, st.rios, st.wios
            ));
        }
        out
    }
}

/// Host-visible freeze/thaw transition for one live process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeTransition {
    pub pid: u32,
    pub owner_host: String,
    pub cgroup: String,
    pub frozen: bool,
    pub freeze_gen: u64,
}

/// Host-visible `io.max` policy update for one cgroup subtree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IoPolicyChange {
    pub path: String,
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
    pub riops: Option<u64>,
    pub wiops: Option<u64>,
}

/// Host-visible OOM kill event emitted when `memory.max` enforcement terminates a victim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OomKillEvent {
    pub cgroup_path: String,
    pub victim_pid: u32,
    pub limit_bytes: u64,
    pub usage_bytes: u64,
}

/// Watch notification emitted for cgroup control/event files (`cgroup.events`, `memory.events`,
/// `pids.events`, or cgroup directory removal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupWatchEvent {
    pub cgroup_path: String,
    pub file: Option<String>,
    pub mask: u32,
}

/// Unified batch of host side effects produced by ANY cgroup mutation (`Call::CgroupSet`,
/// `/sys/fs/cgroup` writes, `cgroup.attach`, `cgroup.kill`, `cgroup.freeze`, `memory.max` OOM,
/// `pids.max` denial, or process exit/retirement).
///
/// Hosts MUST drain and apply every field of `CgroupEffectBatch` **after** dropping all
/// `RefCell` borrows on `LocalProcessTable` / `State` so signals, revocations, freeze/thaw
/// wakes, scheduler updates, and watch events are never dropped and never re-entrantly panic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupEffectBatch {
    pub signals: Vec<SignalDelivery>,
    pub revoked_tokens: Vec<String>,
    pub freeze_transitions: Vec<FreezeTransition>,
    pub scheduler_dirty: bool,
    pub scheduler_invalidated_paths: Vec<String>,
    pub io_policy_changes: Vec<IoPolicyChange>,
    pub watch_events: Vec<CgroupWatchEvent>,
    pub oom_kills: Vec<OomKillEvent>,
}

impl CgroupEffectBatch {
    pub fn is_empty(&self) -> bool {
        self.signals.is_empty()
            && self.revoked_tokens.is_empty()
            && self.freeze_transitions.is_empty()
            && !self.scheduler_dirty
            && self.scheduler_invalidated_paths.is_empty()
            && self.io_policy_changes.is_empty()
            && self.watch_events.is_empty()
            && self.oom_kills.is_empty()
    }

    pub fn take(&mut self) -> Self {
        std::mem::take(self)
    }

    pub fn merge(&mut self, other: Self) {
        self.signals.extend(other.signals);
        for tok in other.revoked_tokens {
            if !self.revoked_tokens.contains(&tok) {
                self.revoked_tokens.push(tok);
            }
        }
        self.freeze_transitions.extend(other.freeze_transitions);
        self.scheduler_dirty |= other.scheduler_dirty;
        for path in other.scheduler_invalidated_paths {
            if !self.scheduler_invalidated_paths.contains(&path) {
                self.scheduler_invalidated_paths.push(path);
            }
        }
        self.io_policy_changes.extend(other.io_policy_changes);
        self.watch_events.extend(other.watch_events);
        self.oom_kills.extend(other.oom_kills);
    }

    pub fn mark_scheduler_dirty(&mut self, path: impl Into<String>) {
        self.scheduler_dirty = true;
        let path = path.into();
        if !self.scheduler_invalidated_paths.contains(&path) {
            self.scheduler_invalidated_paths.push(path);
        }
    }

    pub fn push_watch(&mut self, cgroup_path: impl Into<String>, file: Option<&str>, mask: u32) {
        let ev = CgroupWatchEvent {
            cgroup_path: cgroup_path.into(),
            file: file.map(str::to_owned),
            mask,
        };
        if self.watch_events.last() != Some(&ev) {
            self.watch_events.push(ev);
        }
    }
}

/// Direction of a local VFS I/O transfer for `io.max` pacing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IoDirection {
    Read,
    Write,
}

/// Decision returned by [`LocalIoPacer::reserve`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoPaceDecision {
    /// Monotonic millisecond timestamp at which the reserved transfer may proceed.
    pub wait_until_ms: u64,
    /// Relative sleep duration (`wait_until_ms.saturating_sub(now_ms)`).
    pub sleep_ms: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct IoReservationBucket {
    bps_deadline_ms: u64,
    iops_deadline_ms: u64,
}

/// Portable hierarchical local VFS `io.max` pacer enforcing exact `MAJ:MIN` and wildcard `0:0`
/// byte-rate (`rbps`/`wbps`) and IOPS (`riops`/`wiops`) limits across all ancestors atomically.
#[derive(Clone, Debug, Default)]
pub struct LocalIoPacer {
    /// Keyed by `(cgroup_id, canonical_rule_device_key, direction)`.
    buckets: BTreeMap<(CgroupId, String, IoDirection), IoReservationBucket>,
}

impl LocalIoPacer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Atomically reserve `(bytes, ops)` across every ancestor cgroup's exact-device and wildcard
    /// (`"0:0"`) `io.max` limits.
    ///
    /// - Zero idle burst credit (reuses [`io_deadline`] & [`io_iops_deadline`], capped at 30 s).
    /// - If ANY ancestor denies the reservation, zero state is mutated (`Err(Errno::EAGAIN)`).
    /// - If `nonblock == true` and waiting would be required (`sleep_ms > 0`), zero state is
    ///   mutated and `Err(Errno::EAGAIN)` is returned immediately.
    #[allow(clippy::too_many_arguments)]
    pub fn reserve(
        &mut self,
        ancestors: &[(CgroupId, IoLimit, IoLimit)],
        device: &str,
        dir: IoDirection,
        bytes: u64,
        ops: u64,
        now_ms: u64,
        nonblock: bool,
    ) -> Result<IoPaceDecision, Error> {
        if bytes == 0 && ops == 0 {
            return Ok(IoPaceDecision {
                wait_until_ms: now_ms,
                sleep_ms: 0,
            });
        }
        let canonical = parse_io_device_key(device)
            .map(|(maj, min)| format!("{maj}:{min}"))
            .unwrap_or_else(|| crate::resource::DEFAULT_IO_DEVICE.to_string());

        let mut planned: Vec<((CgroupId, String, IoDirection), IoReservationBucket)> = Vec::new();
        let mut max_deadline = now_ms;

        for &(cg_id, exact_lim, wildcard_lim) in ancestors {
            let mut eval_rule = |rule_dev: &str, lim: IoLimit| -> Result<(), Error> {
                let (bps_rate, iops_rate) = match dir {
                    IoDirection::Read => (lim.read, lim.riops),
                    IoDirection::Write => (lim.write, lim.wiops),
                };
                if bps_rate.is_none() && iops_rate.is_none() {
                    return Ok(());
                }
                let key = (cg_id, rule_dev.to_string(), dir);
                let prev = self.buckets.get(&key).copied().unwrap_or_default();
                let next_bps = if bps_rate.is_some() {
                    io_deadline(now_ms, prev.bps_deadline_ms, bps_rate, bytes)?
                } else {
                    prev.bps_deadline_ms
                };
                let next_iops = if iops_rate.is_some() {
                    io_iops_deadline(now_ms, prev.iops_deadline_ms, iops_rate, ops)?
                } else {
                    prev.iops_deadline_ms
                };
                if bps_rate.is_some() {
                    max_deadline = max_deadline.max(next_bps);
                }
                if iops_rate.is_some() {
                    max_deadline = max_deadline.max(next_iops);
                }
                planned.push((
                    key,
                    IoReservationBucket {
                        bps_deadline_ms: next_bps,
                        iops_deadline_ms: next_iops,
                    },
                ));
                Ok(())
            };

            if canonical != crate::resource::DEFAULT_IO_DEVICE {
                eval_rule(&canonical, exact_lim)?;
            }
            eval_rule(crate::resource::DEFAULT_IO_DEVICE, wildcard_lim)?;
        }

        let sleep_ms = max_deadline.saturating_sub(now_ms);
        if nonblock && sleep_ms > 0 {
            return Err(Errno::EAGAIN.into());
        }
        for (key, bucket) in planned {
            self.buckets.insert(key, bucket);
        }
        Ok(IoPaceDecision {
            wait_until_ms: max_deadline,
            sleep_ms,
        })
    }

    pub fn remove_cgroup(&mut self, id: CgroupId) {
        self.buckets.retain(|(cg_id, _, _), _| *cg_id != id);
    }

    pub fn prune_except(&mut self, live: &BTreeSet<CgroupId>) {
        self.buckets.retain(|(cg_id, _, _), _| live.contains(cg_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_quota_parse_and_format_enforces_period_bounds() {
        assert_eq!(CpuQuota::parse("max").unwrap(), CpuQuota::default());
        assert_eq!(
            CpuQuota::parse("50000 100000").unwrap(),
            CpuQuota {
                quota_usec: Some(50_000),
                period_usec: 100_000
            }
        );
        // Quota may exceed period for multi-core parallelism.
        let multi = CpuQuota::parse("200000 100000").unwrap();
        assert_eq!(multi.format(), "200000 100000");

        for bad in [
            "",
            "0 100000",
            "50000 999",
            "50000 1000001",
            "-1 100000",
            "50000",
            "50000 100000 extra",
        ] {
            assert_eq!(CpuQuota::parse(bad).unwrap_err().errno, Errno::EINVAL, "{bad}");
        }
    }

    #[test]
    fn local_io_pacer_enforces_ancestors_iops_nonblock_and_atomicity() {
        let mut pacer = LocalIoPacer::new();
        let parent = CgroupId(1);
        let child = CgroupId(2);
        let parent_lim = IoLimit {
            read: Some(1000),
            write: None,
            riops: None,
            wiops: None,
        };
        let child_lim = IoLimit {
            read: None,
            write: None,
            riops: Some(2), // 500 ms per op
            wiops: None,
        };
        let chain = [
            (parent, parent_lim, IoLimit::default()),
            (child, child_lim, IoLimit::default()),
        ];

        // Nonblock fails EAGAIN without advancing any reservation.
        assert_eq!(
            pacer
                .reserve(&chain, "254:0", IoDirection::Read, 250, 1, 1000, true)
                .unwrap_err()
                .errno,
            Errno::EAGAIN
        );

        // Blocking succeeds: bps needs 250ms, iops needs 500ms -> max is 500ms.
        let d1 = pacer
            .reserve(&chain, "254:0", IoDirection::Read, 250, 1, 1000, false)
            .unwrap();
        assert_eq!(d1.wait_until_ms, 1500);
        assert_eq!(d1.sleep_ms, 500);

        // Oversized request exceeding 30s ceiling fails atomically without mutating parent or child.
        assert_eq!(
            pacer
                .reserve(&chain, "254:0", IoDirection::Read, 50_000, 1, 1000, false)
                .unwrap_err()
                .errno,
            Errno::EAGAIN
        );

        // Next small request still stacks cleanly right after d1 (1500 + 500 = 2000).
        let d2 = pacer
            .reserve(&chain, "254:0", IoDirection::Read, 250, 1, 1000, false)
            .unwrap();
        assert_eq!(d2.wait_until_ms, 2000);
        assert_eq!(d2.sleep_ms, 1000);
    }

    #[test]
    fn io_stat_renders_sorted_numeric_maj_min_order() {
        let mut st = IoStat::default();
        st.record("254:0", true, 4096);
        st.record("8:0", false, 1024);
        st.record("8:0", false, 512);
        assert_eq!(
            st.render(),
            "8:0 rbytes=1536 wbytes=0 rios=2 wios=0\n254:0 rbytes=0 wbytes=4096 rios=0 wios=1\n"
        );
    }
}
