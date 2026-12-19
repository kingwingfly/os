//! Portable, instance-local cgroup v2 policy hierarchy (`pids.max`, `memory.max` `resources-v1`,
//! `io.max`, `devices.allow`/`devices.deny`, `cpu.max`, `cpu.weight`, `cgroup.freeze`,
//! `cgroup.kill`, and `CgroupLifetime::Process` automatic subtree retirement).
//!
//! Zero DOM / zero `wasm-bindgen` dependencies so browser `client-kernel` and `os-native` share
//! identical enforcement logic (`docs/architecture/contract.md` §2.1, §2.4).
use crate::cgroup_accounting::{
    CgroupId, CpuQuota, CpuStat, DEFAULT_CPU_PERIOD_USEC, DEFAULT_CPU_WEIGHT, IoStat,
    MAX_CPU_WEIGHT, MIN_CPU_WEIGHT, MemoryEvents, PidsEvents,
};
use crate::registry::{
    CONTROLLERS, DEVICE_RULES_MAX, in_subtree, may_attach, may_create, may_write,
};
use crate::resource::{
    DEFAULT_IO_DEVICE, IoLimit, IoMaxUpdate, format_io_max, parse_io_device_key,
};
use crate::scheduler::CgroupSchedNode;
use abi::{CgroupLifetime, Errno, Error};
use os_core::permissions::Identity;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// Built-in top-level cgroups seeded for every instance.
pub const ROOT_CGROUPS: [&str; 4] = ["/init", "/user", "/system", "/cluster"];

/// Maximum total cgroups in one instance.
pub const CGROUP_MAX: usize = 512;

/// Maximum active `CgroupLifetime::Process` cgroups owned by a single PID.
pub const PROCESS_CGROUP_MAX: usize = 32;

/// Maximum cgroup path length in bytes.
pub const CGROUP_PATH_MAX: usize = 256;

/// Linear-memory accounting granularity (64 KiB Wasm page).
pub const MEMORY_GRANULARITY: u64 = 65_536;

/// Upper bound on linear-memory reservation (1 TiB, matching `resources.rs`).
pub const MAX_MEMORY: u64 = 1 << 40;

/// Runtime capability marker indicating local `memory.max` enforcement.
pub const RESOURCE_CONTRACT: &str = "resources-v1";

/// Whether `path` is `/` or one of the built-in top-level root slices that may hold both
/// default processes and delegated child cgroups simultaneously.
pub fn is_root_or_builtin_slice(path: &str) -> bool {
    path == "/" || ROOT_CGROUPS.contains(&path)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCgroup {
    #[serde(default)]
    pub id: CgroupId,
    #[serde(default)]
    pub generation: u64,
    pub path: String,
    pub owner: u32,
    #[serde(default)]
    pub owner_gid: u32,
    /// Available controllers (`cgroup.controllers`, inherited from parent's `subtree_control`).
    pub controllers: String,
    /// Enabled child-subtree controllers (`cgroup.subtree_control`, mutated via `+`/`-` deltas).
    #[serde(default)]
    pub subtree_control: String,
    pub cpu_max: Option<String>,
    #[serde(default)]
    pub cpu_quota: Option<CpuQuota>,
    pub cpu_weight: u32,
    #[serde(default)]
    pub cpu_stat: CpuStat,
    pub memory_max: Option<u64>,
    #[serde(default)]
    pub memory_peak: u64,
    #[serde(default)]
    pub memory_events: MemoryEvents,
    pub pids_max: Option<u32>,
    #[serde(default)]
    pub pids_events: PidsEvents,
    pub io_max: Option<String>,
    /// Per-device (`MAJ:MIN`) `io.max` byte-rate and IOPS limits.
    #[serde(default)]
    pub io_limits: BTreeMap<String, IoLimit>,
    pub io_read_bps: Option<u64>,
    pub io_write_bps: Option<u64>,
    #[serde(default)]
    pub io_read_iops: Option<u64>,
    #[serde(default)]
    pub io_write_iops: Option<u64>,
    #[serde(default)]
    pub io_stat: IoStat,
    /// Explicit local freeze request written to `cgroup.freeze` (`0` or `1`).
    #[serde(default)]
    pub requested_freeze: bool,
    /// Inherited freeze state from any proper ancestor's `requested_freeze`.
    #[serde(default)]
    pub inherited_freeze: bool,
    /// Monotonic generation bumped on every effective freeze/thaw transition.
    #[serde(default)]
    pub freeze_gen: u64,
    /// Effective freeze request (`requested_freeze || inherited_freeze`).
    pub frozen: bool,
    pub devices_allow: Vec<String>,
    pub devices_deny: Vec<String>,
    pub lifetime: Option<CgroupLifetime>,
    pub lifetime_owner: Option<u32>,
    pub retired: bool,
}

impl LocalCgroup {
    #[allow(clippy::too_many_arguments)]
    fn new(
        id: CgroupId,
        generation: u64,
        path: String,
        owner: u32,
        owner_gid: u32,
        controllers: String,
        subtree_control: String,
        inherited_freeze: bool,
        freeze_gen: u64,
        lifetime: Option<CgroupLifetime>,
        lifetime_owner: Option<u32>,
    ) -> Self {
        Self {
            id,
            generation,
            path,
            owner,
            owner_gid,
            controllers,
            subtree_control,
            cpu_max: None,
            cpu_quota: None,
            cpu_weight: DEFAULT_CPU_WEIGHT,
            cpu_stat: CpuStat::default(),
            memory_max: None,
            memory_peak: 0,
            memory_events: MemoryEvents::default(),
            pids_max: None,
            pids_events: PidsEvents::default(),
            io_max: None,
            io_limits: BTreeMap::new(),
            io_read_bps: None,
            io_write_bps: None,
            io_read_iops: None,
            io_write_iops: None,
            io_stat: IoStat::default(),
            requested_freeze: false,
            inherited_freeze,
            freeze_gen,
            frozen: inherited_freeze,
            devices_allow: Vec::new(),
            devices_deny: Vec::new(),
            lifetime,
            lifetime_owner,
            retired: false,
        }
    }

    pub fn effective_freeze_requested(&self) -> bool {
        self.requested_freeze || self.inherited_freeze
    }

    pub fn io_limit(&self) -> IoLimit {
        IoLimit {
            read: self.io_read_bps,
            write: self.io_write_bps,
            riops: self.io_read_iops,
            wiops: self.io_write_iops,
        }
    }

    /// Look up the configured `io.max` limit for a specific `"MAJ:MIN"` device key.
    pub fn io_limit_for_device(&self, device: &str) -> IoLimit {
        let canonical = parse_io_device_key(device)
            .map(|(maj, min)| format!("{maj}:{min}"))
            .unwrap_or_else(|| device.to_string());
        self.io_limits.get(&canonical).copied().unwrap_or_default()
    }

    fn sync_io_summary(&mut self) {
        self.io_max = format_io_max(&self.io_limits);
        let mut min_read: Option<u64> = None;
        let mut min_write: Option<u64> = None;
        let mut min_riops: Option<u64> = None;
        let mut min_wiops: Option<u64> = None;
        for lim in self.io_limits.values() {
            if let Some(r) = lim.read {
                min_read = Some(min_read.map_or(r, |cur| cur.min(r)));
            }
            if let Some(w) = lim.write {
                min_write = Some(min_write.map_or(w, |cur| cur.min(w)));
            }
            if let Some(ri) = lim.riops {
                min_riops = Some(min_riops.map_or(ri, |cur| cur.min(ri)));
            }
            if let Some(wi) = lim.wiops {
                min_wiops = Some(min_wiops.map_or(wi, |cur| cur.min(wi)));
            }
        }
        self.io_read_bps = min_read;
        self.io_write_bps = min_write;
        self.io_read_iops = min_riops;
        self.io_write_iops = min_wiops;
    }
}

fn known_controller(name: &str) -> Option<&'static str> {
    CONTROLLERS.iter().copied().find(|&c| c == name)
}

fn parse_controller_set(spec: &str) -> BTreeSet<&'static str> {
    spec.split_whitespace()
        .filter_map(known_controller)
        .collect()
}

fn format_controller_set(set: &BTreeSet<&'static str>) -> String {
    let mut out = Vec::new();
    for &ctrl in &CONTROLLERS {
        if set.contains(ctrl) {
            out.push(ctrl);
        }
    }
    out.join(" ")
}

fn apply_subtree_control_delta(
    available: &str,
    current: &str,
    delta_spec: &str,
) -> Result<(String, Vec<&'static str>, Vec<&'static str>), Error> {
    let avail = parse_controller_set(available);
    let mut next = parse_controller_set(current);
    let mut to_enable: BTreeSet<&'static str> = BTreeSet::new();
    let mut to_disable: BTreeSet<&'static str> = BTreeSet::new();

    for word in delta_spec.split_whitespace() {
        if let Some(name) = word.strip_prefix('+') {
            let ctrl = known_controller(name).ok_or_else(|| {
                Error::because(
                    Errno::EINVAL,
                    format!("{name} is not a controller (cpu, io, memory, pids, devices)"),
                )
            })?;
            to_enable.insert(ctrl);
        } else if let Some(name) = word.strip_prefix('-') {
            let ctrl = known_controller(name).ok_or_else(|| {
                Error::because(
                    Errno::EINVAL,
                    format!("{name} is not a controller (cpu, io, memory, pids, devices)"),
                )
            })?;
            to_disable.insert(ctrl);
        } else {
            return Err(Error::because(
                Errno::EINVAL,
                format!("cgroup.subtree_control requires +/- prefix on '{word}'"),
            ));
        }
    }

    if to_enable.intersection(&to_disable).next().is_some() {
        return Err(Error::because(
            Errno::EINVAL,
            "cannot both enable and disable the same controller in one write",
        ));
    }

    let mut enabled = Vec::new();
    for &ctrl in &to_enable {
        if !avail.contains(ctrl) {
            return Err(Error::because(
                Errno::ENOENT,
                format!("controller {ctrl} is not available in cgroup.controllers"),
            ));
        }
        if next.insert(ctrl) {
            enabled.push(ctrl);
        }
    }

    let mut disabled = Vec::new();
    for &ctrl in &to_disable {
        if next.remove(ctrl) {
            disabled.push(ctrl);
        }
    }

    Ok((format_controller_set(&next), enabled, disabled))
}

/// Side effect requested by a `cgroup.set` mutation (translated into a unified
/// [`crate::cgroup_accounting::CgroupEffectBatch`] by `LocalProcessTable`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CgroupSetEffect {
    None,
    /// `cgroup.kill = 1`: caller (`LocalProcessTable`) must SIGKILL every process in `path`'s subtree.
    KillSubtree(String),
    /// `io.max` updated: caller must refresh local `IoPacer` and sync active remote credentials.
    IoPolicyChanged {
        path: String,
        rbps: Option<u64>,
        wbps: Option<u64>,
        riops: Option<u64>,
        wiops: Option<u64>,
    },
    /// `cpu.max` or `cpu.weight` updated: caller must refresh scheduler policy and wake throttled tasks if needed.
    CpuPolicyChanged { path: String },
    /// `memory.max` updated: caller must enforce OOM if live subtree usage now exceeds `limit`.
    MemoryLimitChanged { path: String, limit: Option<u64> },
    /// `cgroup.freeze` updated: caller must park/wake affected processes and emit `cgroup.events` watches.
    FreezeChanged {
        path: String,
        requested: bool,
        affected: Vec<(String, bool, u64)>,
    },
}

/// Validate and canonicalize a cgroup v2 path (`/` or `/a/b/c`).
pub fn normalize_cgroup_path(raw: &str) -> Result<String, Error> {
    if raw.is_empty() || !raw.starts_with('/') || raw.len() > CGROUP_PATH_MAX || raw.contains('\0')
    {
        return Err(Errno::EINVAL.into());
    }
    if raw == "/" {
        return Ok("/".into());
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok("/".into());
    }
    let mut parts = Vec::new();
    for seg in trimmed[1..].split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.len() > 64
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Errno::EINVAL.into());
        }
        parts.push(seg);
    }
    Ok(format!("/{}", parts.join("/")))
}

/// Parent path of a non-root normalized cgroup path.
pub fn parent_cgroup(path: &str) -> Option<String> {
    if path == "/" {
        return None;
    }
    let idx = path.rfind('/')?;
    if idx == 0 {
        Some("/".into())
    } else {
        Some(path[..idx].to_string())
    }
}

/// All ancestor paths from `"/"` down to `path` inclusive.
pub fn ancestors(path: &str) -> Vec<String> {
    if path == "/" {
        return vec!["/".into()];
    }
    let mut out = vec!["/".into()];
    let mut acc = String::new();
    for seg in path.trim_start_matches('/').split('/') {
        if seg.is_empty() {
            continue;
        }
        acc.push('/');
        acc.push_str(seg);
        out.push(acc.clone());
    }
    out
}

/// Round `bytes` up to the next 64 KiB Wasm linear-memory page boundary, checking `MAX_MEMORY`.
pub fn align_memory(bytes: u64) -> Result<u64, Error> {
    if bytes > MAX_MEMORY {
        return Err(Errno::EINVAL.into());
    }
    if bytes == 0 {
        return Ok(0);
    }
    let rem = bytes % MEMORY_GRANULARITY;
    if rem == 0 {
        Ok(bytes)
    } else {
        bytes
            .checked_add(MEMORY_GRANULARITY - rem)
            .filter(|&v| v <= MAX_MEMORY)
            .ok_or_else(|| Errno::EAGAIN.into())
    }
}

/// Whether a runtime contract string enforces `resources-v1` linear-memory bounds.
pub fn runtime_enforces_memory(runtime: Option<&str>) -> bool {
    runtime
        .is_some_and(|r| r == RESOURCE_CONTRACT || r.starts_with(&format!("{RESOURCE_CONTRACT}:")))
}

#[derive(Clone, Debug)]
pub struct CgroupTable {
    next_id: u64,
    next_freeze_gen: u64,
    groups: BTreeMap<String, LocalCgroup>,
}

impl Default for CgroupTable {
    fn default() -> Self {
        Self::new()
    }
}

impl CgroupTable {
    pub fn new() -> Self {
        let mut groups = BTreeMap::new();
        let all = CONTROLLERS.join(" ");
        let mut next_id = 1u64;
        groups.insert(
            "/".into(),
            LocalCgroup::new(
                CgroupId(next_id),
                1,
                "/".into(),
                0,
                0,
                all.clone(),
                all.clone(),
                false,
                0,
                None,
                None,
            ),
        );
        next_id += 1;
        for root in ROOT_CGROUPS {
            groups.insert(
                root.into(),
                LocalCgroup::new(
                    CgroupId(next_id),
                    1,
                    root.into(),
                    0,
                    0,
                    all.clone(),
                    all.clone(),
                    false,
                    0,
                    None,
                    None,
                ),
            );
            next_id += 1;
        }
        Self {
            next_id,
            next_freeze_gen: 1,
            groups,
        }
    }

    pub fn get(&self, path: &str) -> Option<&LocalCgroup> {
        let norm = normalize_cgroup_path(path).ok()?;
        self.groups.get(&norm)
    }

    pub fn get_mut(&mut self, path: &str) -> Option<&mut LocalCgroup> {
        let norm = normalize_cgroup_path(path).ok()?;
        self.groups.get_mut(&norm)
    }

    pub fn live_ids(&self) -> BTreeSet<CgroupId> {
        self.groups.values().map(|g| g.id).collect()
    }

    pub fn all_paths(&self) -> Vec<String> {
        self.groups.keys().cloned().collect()
    }

    pub fn ancestors_sched_nodes(&self, path: &str) -> Vec<CgroupSchedNode> {
        let mut out = Vec::new();
        let mut prev_id: Option<CgroupId> = None;
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get(&anc) {
                out.push(CgroupSchedNode {
                    id: g.id,
                    parent_id: prev_id,
                    quota: g.cpu_quota,
                    weight: g.cpu_weight,
                });
                prev_id = Some(g.id);
            }
        }
        out
    }

    pub fn ancestors_ids(&self, path: &str) -> Vec<CgroupId> {
        ancestors(path)
            .into_iter()
            .filter_map(|anc| self.groups.get(&anc).map(|g| g.id))
            .collect()
    }

    pub fn ancestors_io_limits(&self, path: &str, device: &str) -> Vec<(CgroupId, IoLimit, IoLimit)> {
        let canonical = parse_io_device_key(device)
            .map(|(maj, min)| format!("{maj}:{min}"))
            .unwrap_or_else(|| DEFAULT_IO_DEVICE.to_string());
        ancestors(path)
            .into_iter()
            .filter_map(|anc| {
                let g = self.groups.get(&anc)?;
                let exact = g.io_limits.get(&canonical).copied().unwrap_or_default();
                let wildcard = g
                    .io_limits
                    .get(DEFAULT_IO_DEVICE)
                    .copied()
                    .unwrap_or_default();
                Some((g.id, exact, wildcard))
            })
            .collect()
    }

    pub fn record_io_stat(&mut self, path: &str, device: &str, is_write: bool, bytes: u64) {
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get_mut(&anc) {
                g.io_stat.record(device, is_write, bytes);
            }
        }
    }

    pub fn update_memory_peak(&mut self, path: &str, subtree_memory: impl Fn(&str) -> u64) {
        for anc in ancestors(path) {
            let cur = subtree_memory(&anc);
            if let Some(g) = self.groups.get_mut(&anc)
                && cur > g.memory_peak
            {
                g.memory_peak = cur;
            }
        }
    }

    pub fn record_pids_max_event(&mut self, path: &str) {
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get_mut(&anc) {
                g.pids_events.max = g.pids_events.max.saturating_add(1);
            }
        }
    }

    pub fn record_memory_max_event(&mut self, path: &str) {
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get_mut(&anc) {
                g.memory_events.max = g.memory_events.max.saturating_add(1);
            }
        }
    }

    pub fn record_memory_oom_event(&mut self, path: &str, killed: bool) {
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get_mut(&anc) {
                g.memory_events.oom = g.memory_events.oom.saturating_add(1);
                if killed {
                    g.memory_events.oom_kill = g.memory_events.oom_kill.saturating_add(1);
                }
            }
        }
    }

    pub fn set_cpu_stat(&mut self, path: &str, stat: CpuStat) {
        if let Some(g) = self.groups.get_mut(path) {
            g.cpu_stat = stat;
        }
    }

    pub fn check_no_internal_process_attach(&self, target_path: &str) -> Result<(), Error> {
        let norm = normalize_cgroup_path(target_path)?;
        let group = self.groups.get(&norm).ok_or(Errno::ENOENT)?;
        if !is_root_or_builtin_slice(&norm) && !group.subtree_control.is_empty() {
            return Err(Error::because(
                Errno::EBUSY,
                format!(
                    "cannot attach process to non-leaf cgroup {norm} with active cgroup.subtree_control"
                ),
            ));
        }
        Ok(())
    }

    pub fn create(
        &mut self,
        cred: &Identity,
        owner_pid: Option<u32>,
        raw_path: &str,
        ctrl_spec: Option<&str>,
        lifetime: Option<CgroupLifetime>,
    ) -> Result<(), Error> {
        let path = normalize_cgroup_path(raw_path)?;
        if path == "/" {
            return Err(Errno::EEXIST.into());
        }
        if self.groups.contains_key(&path) {
            return Err(Errno::EEXIST.into());
        }
        if self.groups.len() >= CGROUP_MAX {
            return Err(Errno::ENOSPC.into());
        }
        let parent_path = parent_cgroup(&path).ok_or(Errno::EINVAL)?;
        let parent = self.groups.get(&parent_path).ok_or(Errno::ENOENT)?;
        if parent.retired || self.any_ancestor_retired(&parent_path) {
            return Err(Errno::ENOENT.into());
        }
        if !may_create(cred, &parent_path, parent.owner) {
            return Err(Errno::EACCES.into());
        }
        let lifetime_owner = match lifetime {
            None => None,
            Some(CgroupLifetime::Process) => {
                let pid = owner_pid.ok_or(Errno::EPERM)?;
                let owned_count = self
                    .groups
                    .values()
                    .filter(|g| {
                        !g.retired
                            && g.lifetime == Some(CgroupLifetime::Process)
                            && g.lifetime_owner == Some(pid)
                    })
                    .count();
                if owned_count >= PROCESS_CGROUP_MAX {
                    return Err(Errno::ENOSPC.into());
                }
                Some(pid)
            }
        };
        let available = parent.subtree_control.clone();
        let inherited_freeze = parent.effective_freeze_requested();
        let parent_freeze_gen = parent.freeze_gen;
        let subtree_control = match ctrl_spec {
            Some(spec) => {
                let avail_set = parse_controller_set(&available);
                let mut enabled = BTreeSet::new();
                for word in spec.split_whitespace() {
                    let name = word.strip_prefix('+').unwrap_or(word);
                    let ctrl = known_controller(name).ok_or_else(|| {
                        Error::because(
                            Errno::EINVAL,
                            format!("{name} is not a controller (cpu, io, memory, pids, devices)"),
                        )
                    })?;
                    if !avail_set.contains(ctrl) {
                        return Err(Error::because(
                            Errno::ENOENT,
                            format!("controller {ctrl} is not available in parent cgroup"),
                        ));
                    }
                    enabled.insert(ctrl);
                }
                format_controller_set(&enabled)
            }
            None => String::new(),
        };
        let id = CgroupId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        self.groups.insert(
            path.clone(),
            LocalCgroup::new(
                id,
                1,
                path,
                cred.id,
                cred.group,
                available,
                subtree_control,
                inherited_freeze,
                parent_freeze_gen,
                lifetime,
                lifetime_owner,
            ),
        );
        Ok(())
    }

    /// Delegate ownership of a non-root, non-builtin cgroup directory to `new_owner`/`new_gid`
    /// (root only, matching Linux cgroup v2 `chown <uid>:<gid> /sys/fs/cgroup/...`).
    pub fn chown(
        &mut self,
        cred: &Identity,
        raw_path: &str,
        new_owner: Option<u32>,
        new_gid: Option<u32>,
    ) -> Result<(), Error> {
        if cred.id != 0 {
            return Err(Errno::EPERM.into());
        }
        let path = normalize_cgroup_path(raw_path)?;
        if is_root_or_builtin_slice(&path) {
            return Err(Errno::EPERM.into());
        }
        let group = self.groups.get_mut(&path).ok_or(Errno::ENOENT)?;
        if group.retired {
            return Err(Errno::ENOENT.into());
        }
        if let Some(uid) = new_owner {
            group.owner = uid;
        }
        if let Some(gid) = new_gid {
            group.owner_gid = gid;
        }
        Ok(())
    }

    pub fn remove(
        &mut self,
        cred: &Identity,
        raw_path: &str,
        subtree_has_procs: impl Fn(&str) -> bool,
    ) -> Result<(), Error> {
        let path = normalize_cgroup_path(raw_path)?;
        if path == "/" || ROOT_CGROUPS.contains(&path.as_str()) {
            return Err(Errno::EBUSY.into());
        }
        let group = self.groups.get(&path).ok_or(Errno::ENOENT)?;
        if !may_write(cred, group.owner) {
            return Err(Errno::EACCES.into());
        }
        let has_children = self
            .groups
            .keys()
            .any(|p| p != &path && in_subtree(p, &path));
        if has_children || subtree_has_procs(&path) {
            return Err(Errno::EBUSY.into());
        }
        self.groups.remove(&path);
        Ok(())
    }

    pub fn set(
        &mut self,
        cred: &Identity,
        raw_path: &str,
        key: &str,
        value: &str,
    ) -> Result<CgroupSetEffect, Error> {
        self.set_checked(cred, raw_path, key, value, |_| false)
    }

    pub fn set_checked(
        &mut self,
        cred: &Identity,
        raw_path: &str,
        key: &str,
        value: &str,
        subtree_has_untracked: impl Fn(&str) -> bool,
    ) -> Result<CgroupSetEffect, Error> {
        self.set_checked_full(cred, raw_path, key, value, subtree_has_untracked, |_| false)
    }

    pub fn set_checked_full(
        &mut self,
        cred: &Identity,
        raw_path: &str,
        key: &str,
        value: &str,
        subtree_has_untracked: impl Fn(&str) -> bool,
        has_direct_live_procs: impl Fn(&str) -> bool,
    ) -> Result<CgroupSetEffect, Error> {
        let path = normalize_cgroup_path(raw_path)?;
        let (owner, retired) = {
            let group = self.groups.get(&path).ok_or(Errno::ENOENT)?;
            (group.owner, group.retired)
        };
        if !may_write(cred, owner) {
            return Err(Errno::EACCES.into());
        }
        if retired && key != "cgroup.kill" {
            return Err(Errno::ENOENT.into());
        }
        let trimmed = value.trim();
        match key {
            "cgroup.subtree_control" => {
                let (available, current) = {
                    let g = self.groups.get(&path).unwrap();
                    (g.controllers.clone(), g.subtree_control.clone())
                };
                let (next, enabled, disabled) =
                    apply_subtree_control_delta(&available, &current, trimmed)?;
                // Linux cgroup v2 no-internal-process rule: a non-root/non-builtin cgroup with
                // direct member processes cannot enable child controllers in `subtree_control`.
                if !enabled.is_empty()
                    && !is_root_or_builtin_slice(&path)
                    && has_direct_live_procs(&path)
                {
                    return Err(Error::because(
                        Errno::EBUSY,
                        format!(
                            "cannot enable subtree controllers on {path}: cgroup has direct member processes"
                        ),
                    ));
                }
                if !disabled.is_empty() {
                    for (child_path, child) in &self.groups {
                        if parent_cgroup(child_path).as_deref() == Some(path.as_str()) {
                            let child_sub = parse_controller_set(&child.subtree_control);
                            for &ctrl in &disabled {
                                if child_sub.contains(ctrl) {
                                    return Err(Error::because(
                                        Errno::EBUSY,
                                        format!(
                                            "cannot disable {ctrl}: enabled in child {child_path}"
                                        ),
                                    ));
                                }
                            }
                        }
                    }
                }
                self.groups.get_mut(&path).unwrap().subtree_control = next.clone();
                // Propagate updated `subtree_control` to every direct child's `cgroup.controllers`.
                let direct_children: Vec<String> = self
                    .groups
                    .keys()
                    .filter(|p| parent_cgroup(p).as_deref() == Some(path.as_str()))
                    .cloned()
                    .collect();
                for child_path in direct_children {
                    if let Some(child) = self.groups.get_mut(&child_path) {
                        child.controllers = next.clone();
                    }
                }
                Ok(CgroupSetEffect::None)
            }
            "pids.max" => {
                let next = if trimmed == "max" {
                    None
                } else {
                    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Errno::EINVAL.into());
                    }
                    Some(trimmed.parse::<u32>().map_err(|_| Errno::EINVAL)?)
                };
                self.groups.get_mut(&path).unwrap().pids_max = next;
                Ok(CgroupSetEffect::None)
            }
            "memory.max" => {
                let next = if trimmed == "max" {
                    None
                } else {
                    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Errno::EINVAL.into());
                    }
                    let limit = trimmed.parse::<u64>().map_err(|_| Errno::EINVAL)?;
                    if subtree_has_untracked(&path) {
                        return Err(Error::because(
                            Errno::EOPNOTSUPP,
                            "memory.max requires resources-v1 runtime enforcement",
                        ));
                    }
                    Some(limit)
                };
                self.groups.get_mut(&path).unwrap().memory_max = next;
                Ok(CgroupSetEffect::MemoryLimitChanged { path, limit: next })
            }
            "io.max" => {
                let upd = IoMaxUpdate::parse(trimmed)?;
                let group = self.groups.get_mut(&path).unwrap();
                if upd.clear_all {
                    group.io_limits.clear();
                } else {
                    let mut cur = group.io_limits.get(&upd.device).copied().unwrap_or_default();
                    if let Some(next_r) = upd.read {
                        cur.read = next_r;
                    }
                    if let Some(next_w) = upd.write {
                        cur.write = next_w;
                    }
                    if let Some(next_ri) = upd.riops {
                        cur.riops = next_ri;
                    }
                    if let Some(next_wi) = upd.wiops {
                        cur.wiops = next_wi;
                    }
                    if cur.is_empty() {
                        group.io_limits.remove(&upd.device);
                    } else {
                        group.io_limits.insert(upd.device, cur);
                    }
                }
                group.sync_io_summary();
                let rbps = group.io_read_bps;
                let wbps = group.io_write_bps;
                let riops = group.io_read_iops;
                let wiops = group.io_write_iops;
                Ok(CgroupSetEffect::IoPolicyChanged {
                    path,
                    rbps,
                    wbps,
                    riops,
                    wiops,
                })
            }
            "cpu.max" => {
                let quota = CpuQuota::parse(trimmed)?;
                let group = self.groups.get_mut(&path).unwrap();
                if quota.is_limited() {
                    group.cpu_quota = Some(quota);
                    group.cpu_max = Some(quota.format());
                } else if quota.period_usec != DEFAULT_CPU_PERIOD_USEC {
                    group.cpu_quota = Some(quota);
                    group.cpu_max = Some(quota.format());
                } else {
                    group.cpu_quota = None;
                    group.cpu_max = None;
                }
                Ok(CgroupSetEffect::CpuPolicyChanged { path })
            }
            "cpu.weight" => {
                if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Errno::EINVAL.into());
                }
                let weight = trimmed.parse::<u32>().map_err(|_| Errno::EINVAL)?;
                if !(MIN_CPU_WEIGHT..=MAX_CPU_WEIGHT).contains(&weight) {
                    return Err(Errno::EINVAL.into());
                }
                self.groups.get_mut(&path).unwrap().cpu_weight = weight;
                Ok(CgroupSetEffect::CpuPolicyChanged { path })
            }
            "cgroup.freeze" => {
                if path == "/" {
                    return Err(Errno::EINVAL.into());
                }
                let requested = match trimmed {
                    "0" => false,
                    "1" => true,
                    _ => return Err(Errno::EINVAL.into()),
                };
                self.groups.get_mut(&path).unwrap().requested_freeze = requested;
                // Recompute inherited & effective freeze states across `path`'s entire subtree.
                let mut subtree_paths: Vec<String> = self
                    .groups
                    .keys()
                    .filter(|p| in_subtree(p, &path))
                    .cloned()
                    .collect();
                // Sort shallowest first so parents are computed before descendants.
                subtree_paths.sort_by_key(|p| p.len());
                let op_gen = self.next_freeze_gen;
                self.next_freeze_gen = self.next_freeze_gen.saturating_add(1);
                let mut affected = Vec::new();
                for sub_path in subtree_paths {
                    let inherited = ancestors(&sub_path)
                        .into_iter()
                        .filter(|anc| anc != &sub_path)
                        .any(|anc| {
                            self.groups
                                .get(&anc)
                                .is_some_and(|g| g.requested_freeze)
                        });
                    let g = self.groups.get_mut(&sub_path).unwrap();
                    let prev_eff = g.frozen;
                    g.inherited_freeze = inherited;
                    let next_eff = g.requested_freeze || g.inherited_freeze;
                    g.frozen = next_eff;
                    // Propagate `op_gen` across the whole frozen subtree (or any transitioning
                    // / targeted node) so nested parent-after-child freezes share one consistent
                    // generation and already-parked descendants stay acknowledged.
                    if prev_eff != next_eff || sub_path == path || next_eff {
                        g.freeze_gen = op_gen;
                        affected.push((sub_path, next_eff, op_gen));
                    }
                }
                Ok(CgroupSetEffect::FreezeChanged {
                    path,
                    requested,
                    affected,
                })
            }
            "devices.allow" => {
                if trimmed.is_empty() || trimmed.len() > 128 || trimmed.contains('\0') {
                    return Err(Errno::EINVAL.into());
                }
                let group = self.groups.get_mut(&path).unwrap();
                if !group.devices_allow.iter().any(|r| r == trimmed) {
                    if group.devices_allow.len() >= DEVICE_RULES_MAX {
                        return Err(Errno::ENOSPC.into());
                    }
                    group.devices_allow.push(trimmed.to_string());
                }
                group.devices_deny.retain(|r| r != trimmed);
                Ok(CgroupSetEffect::None)
            }
            "devices.deny" => {
                if trimmed.is_empty() || trimmed.len() > 128 || trimmed.contains('\0') {
                    return Err(Errno::EINVAL.into());
                }
                let group = self.groups.get_mut(&path).unwrap();
                if !group.devices_deny.iter().any(|r| r == trimmed) {
                    if group.devices_deny.len() >= DEVICE_RULES_MAX {
                        return Err(Errno::ENOSPC.into());
                    }
                    group.devices_deny.push(trimmed.to_string());
                }
                group.devices_allow.retain(|r| r != trimmed);
                Ok(CgroupSetEffect::None)
            }
            "cgroup.kill" => {
                if path == "/" || trimmed != "1" {
                    return Err(Errno::EINVAL.into());
                }
                Ok(CgroupSetEffect::KillSubtree(path))
            }
            _ => Err(Errno::ENOENT.into()),
        }
    }

    pub fn authorize_attach(
        &self,
        cred: &Identity,
        target_uid: u32,
        raw_path: &str,
    ) -> Result<String, Error> {
        let path = normalize_cgroup_path(raw_path)?;
        let group = self.groups.get(&path).ok_or(Errno::ENOENT)?;
        if group.retired || self.any_ancestor_retired(&path) {
            return Err(Errno::ENOENT.into());
        }
        if !may_attach(cred, target_uid, &path, group.owner) {
            return Err(Errno::EACCES.into());
        }
        Ok(path)
    }

    pub fn authorize_migration(
        &self,
        cred: &Identity,
        uid: u32,
        source: &str,
        destination: &str,
    ) -> Result<String, Error> {
        let dest = self.authorize_attach(cred, uid, destination)?;
        let source_group = self.groups.get(source).ok_or(Errno::ENOENT)?;
        let mut common = source_group.path.as_str();
        while !in_subtree(&dest, common) {
            common = match common.rsplit_once('/') {
                Some(("", _)) | None => "/",
                Some((parent, _)) => parent,
            };
        }
        for path in [source, &dest, common] {
            if !may_write(cred, self.groups.get(path).ok_or(Errno::ENOENT)?.owner) {
                return Err(Errno::EACCES.into());
            }
        }
        Ok(dest)
    }

    pub fn any_ancestor_retired(&self, path: &str) -> bool {
        ancestors(path)
            .into_iter()
            .any(|anc| self.groups.get(&anc).is_some_and(|g| g.retired))
    }

    pub fn has_memory_limit(&self, path: &str) -> bool {
        ancestors(path).into_iter().any(|anc| {
            self.groups
                .get(&anc)
                .is_some_and(|g| g.memory_max.is_some())
        })
    }

    /// Effective minimum `(rbps, wbps, riops, wiops)` across all ancestors of `path`.
    pub fn effective_io_limit(&self, path: &str) -> IoLimit {
        let mut read: Option<u64> = None;
        let mut write: Option<u64> = None;
        let mut riops: Option<u64> = None;
        let mut wiops: Option<u64> = None;
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get(&anc) {
                if let Some(r) = g.io_read_bps {
                    read = Some(read.map_or(r, |cur| cur.min(r)));
                }
                if let Some(w) = g.io_write_bps {
                    write = Some(write.map_or(w, |cur| cur.min(w)));
                }
                if let Some(ri) = g.io_read_iops {
                    riops = Some(riops.map_or(ri, |cur| cur.min(ri)));
                }
                if let Some(wi) = g.io_write_iops {
                    wiops = Some(wiops.map_or(wi, |cur| cur.min(wi)));
                }
            }
        }
        IoLimit {
            read,
            write,
            riops,
            wiops,
        }
    }

    /// Effective minimum `(rbps, wbps, riops, wiops)` across all ancestors of `path` for a
    /// specific `"MAJ:MIN"` block device (applying both exact-device and wildcard `"0:0"` limits).
    pub fn effective_io_limit_for_device(&self, path: &str, device: &str) -> IoLimit {
        let canonical = parse_io_device_key(device)
            .map(|(maj, min)| format!("{maj}:{min}"))
            .unwrap_or_else(|| device.to_string());
        let mut read: Option<u64> = None;
        let mut write: Option<u64> = None;
        let mut riops: Option<u64> = None;
        let mut wiops: Option<u64> = None;
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get(&anc) {
                for key in [canonical.as_str(), DEFAULT_IO_DEVICE] {
                    if let Some(lim) = g.io_limits.get(key) {
                        if let Some(r) = lim.read {
                            read = Some(read.map_or(r, |cur| cur.min(r)));
                        }
                        if let Some(w) = lim.write {
                            write = Some(write.map_or(w, |cur| cur.min(w)));
                        }
                        if let Some(ri) = lim.riops {
                            riops = Some(riops.map_or(ri, |cur| cur.min(ri)));
                        }
                        if let Some(wi) = lim.wiops {
                            wiops = Some(wiops.map_or(wi, |cur| cur.min(wi)));
                        }
                    }
                }
            }
        }
        IoLimit {
            read,
            write,
            riops,
            wiops,
        }
    }

    /// Verify that adding `delta` processes into `target_path` (when migrating from `from_path`,
    /// common ancestors see net zero change) satisfies every ancestor's `pids.max` and is not retired.
    pub fn check_pids_admit(
        &self,
        from_path: Option<&str>,
        target_path: &str,
        delta: usize,
        subtree_count: impl Fn(&str) -> usize,
    ) -> Result<(), Error> {
        self.find_pids_admit_breach(from_path, target_path, delta, subtree_count)
            .map_err(|(_, err)| err)
    }

    /// Mutable variant of [`Self::check_pids_admit`] that increments `pids.events max` on the
    /// breaching ancestor cgroup(s) when rejecting with `EAGAIN`, returning the breaching path.
    pub fn check_pids_admit_and_record(
        &mut self,
        from_path: Option<&str>,
        target_path: &str,
        delta: usize,
        subtree_count: impl Fn(&str) -> usize,
    ) -> Result<(), (Option<String>, Error)> {
        match self.find_pids_admit_breach(from_path, target_path, delta, subtree_count) {
            Ok(()) => Ok(()),
            Err((Some(breached), err)) => {
                self.record_pids_max_event(&breached);
                Err((Some(breached), err))
            }
            Err((None, err)) => Err((None, err)),
        }
    }

    fn find_pids_admit_breach(
        &self,
        from_path: Option<&str>,
        target_path: &str,
        delta: usize,
        subtree_count: impl Fn(&str) -> usize,
    ) -> Result<(), (Option<String>, Error)> {
        let norm = normalize_cgroup_path(target_path).map_err(|e| (None, e))?;
        if !self.groups.contains_key(&norm) {
            return Err((None, Errno::ENOENT.into()));
        }
        for anc in ancestors(&norm) {
            let group = self
                .groups
                .get(&anc)
                .ok_or_else(|| (None, Error::from(Errno::ENOENT)))?;
            if group.retired {
                return Err((None, Errno::ENOENT.into()));
            }
            // If migrating from `from_path` and `from_path` is already inside `anc`, net delta is 0.
            if from_path.is_some_and(|from| in_subtree(from, &anc)) {
                continue;
            }
            if let Some(limit) = group.pids_max {
                let current = subtree_count(&anc);
                if current.saturating_add(delta) > limit as usize {
                    return Err((Some(anc), Errno::EAGAIN.into()));
                }
            }
        }
        Ok(())
    }

    /// Verify that `target_path` (with `delta_bytes` additional memory, or migration of
    /// `moving_bytes` from `from_path`) satisfies every ancestor's `memory.max` and runtime tracking.
    pub fn check_memory_admit(
        &self,
        from_path: Option<&str>,
        target_path: &str,
        delta_bytes: u64,
        runtime_tracked: bool,
        subtree_memory: impl Fn(&str) -> u64,
    ) -> Result<(), Error> {
        self.find_memory_admit_breach(
            from_path,
            target_path,
            delta_bytes,
            runtime_tracked,
            subtree_memory,
        )
        .map_err(|(_, err)| err)
    }

    /// Mutable variant of [`Self::check_memory_admit`] that increments `memory.events max` on the
    /// breaching ancestor cgroup when rejecting with `EAGAIN`, returning the breaching path.
    pub fn check_memory_admit_and_record(
        &mut self,
        from_path: Option<&str>,
        target_path: &str,
        delta_bytes: u64,
        runtime_tracked: bool,
        subtree_memory: impl Fn(&str) -> u64,
    ) -> Result<(), (Option<String>, Error)> {
        match self.find_memory_admit_breach(
            from_path,
            target_path,
            delta_bytes,
            runtime_tracked,
            subtree_memory,
        ) {
            Ok(()) => Ok(()),
            Err((Some(breached), err)) => {
                self.record_memory_max_event(&breached);
                Err((Some(breached), err))
            }
            Err((None, err)) => Err((None, err)),
        }
    }

    fn find_memory_admit_breach(
        &self,
        from_path: Option<&str>,
        target_path: &str,
        delta_bytes: u64,
        runtime_tracked: bool,
        subtree_memory: impl Fn(&str) -> u64,
    ) -> Result<(), (Option<String>, Error)> {
        let norm = normalize_cgroup_path(target_path).map_err(|e| (None, e))?;
        for anc in ancestors(&norm) {
            let group = self
                .groups
                .get(&anc)
                .ok_or_else(|| (None, Error::from(Errno::ENOENT)))?;
            let Some(limit) = group.memory_max else {
                continue;
            };
            if !runtime_tracked {
                return Err((
                    None,
                    Error::because(
                        Errno::EOPNOTSUPP,
                        "memory.max requires resources-v1 runtime enforcement",
                    ),
                ));
            }
            if from_path.is_some_and(|from| in_subtree(from, &anc)) {
                continue;
            }
            let current = subtree_memory(&anc);
            if delta_bytes > 0 && current.saturating_add(delta_bytes) > limit {
                return Err((
                    Some(anc.clone()),
                    Error::because(Errno::EAGAIN, format!("memory.max reached at {anc}")),
                ));
            }
        }
        Ok(())
    }

    /// Mark all `CgroupLifetime::Process` cgroups owned by `owner_pid` as retired and return
    /// their paths so their subtrees can be SIGKILLed immediately.
    pub fn retire_owned_by(&mut self, owner_pid: u32) -> Vec<String> {
        let mut retired_paths = Vec::new();
        for (path, group) in &mut self.groups {
            if group.lifetime == Some(CgroupLifetime::Process)
                && group.lifetime_owner == Some(owner_pid)
                && !group.retired
            {
                group.retired = true;
                retired_paths.push(path.clone());
            }
        }
        // Also mark descendants of newly retired cgroups as retired so no new child can attach.
        if !retired_paths.is_empty() {
            for (path, group) in &mut self.groups {
                if retired_paths.iter().any(|root| in_subtree(path, root)) {
                    group.retired = true;
                }
            }
        }
        retired_paths
    }

    /// Remove any retired cgroup whose subtree contains no processes and no remaining children,
    /// returning the list of pruned canonical cgroup paths so callers can emit `IN_DELETE_SELF`.
    pub fn prune_retired(&mut self, subtree_has_procs: impl Fn(&str) -> bool) -> Vec<String> {
        let mut candidates: Vec<String> = self
            .groups
            .iter()
            .filter(|(p, g)| g.retired && *p != "/" && !ROOT_CGROUPS.contains(&p.as_str()))
            .map(|(p, _)| p.clone())
            .collect();
        // Deepest paths first so empty children prune before their retired parent.
        candidates.sort_by_key(|p| std::cmp::Reverse(p.len()));
        let mut pruned = Vec::new();
        for path in candidates {
            let has_children = self
                .groups
                .keys()
                .any(|p| p != &path && in_subtree(p, &path));
            if !has_children && !subtree_has_procs(&path) {
                self.groups.remove(&path);
                pruned.push(path);
            }
        }
        pruned
    }

    pub fn list(&self, raw_path: &str) -> Vec<String> {
        let Ok(root) = normalize_cgroup_path(raw_path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (path, group) in &self.groups {
            if group.retired {
                continue;
            }
            if path != &root && parent_cgroup(path).as_deref() == Some(root.as_str()) {
                out.push(path.clone());
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stat_with_accounting(
        &self,
        raw_path: &str,
        direct_procs: Vec<u32>,
        subtree_procs: Vec<u32>,
        subtree_memory: u64,
        memory_untracked: usize,
        cpu_stat: CpuStat,
        effective_frozen: bool,
        populated: bool,
    ) -> Result<Value, Error> {
        let path = normalize_cgroup_path(raw_path)?;
        let group = self.groups.get(&path).ok_or(Errno::ENOENT)?;
        let children = self.list(&path);
        let pids_max = match group.pids_max {
            Some(n) => json!(n),
            None => json!("max"),
        };
        let memory_max = match group.memory_max {
            Some(n) => json!(n.to_string()),
            None => json!("max"),
        };
        let io_max = group.io_max.clone().unwrap_or_else(|| "max".to_string());
        let cpu_max = group
            .cpu_max
            .clone()
            .unwrap_or_else(|| format!("max {DEFAULT_CPU_PERIOD_USEC}"));
        let enforced = if memory_untracked == 0 {
            vec![
                "pids.max",
                "memory.max",
                "io.max",
                "cpu.max",
                "cpu.weight",
                "cgroup.freeze",
            ]
        } else {
            vec!["pids.max", "io.max", "cpu.max", "cpu.weight", "cgroup.freeze"]
        };
        let io_totals = group.io_stat.totals();
        Ok(json!({
            "id": group.id.0,
            "generation": group.generation,
            "path": group.path,
            "parent": parent_cgroup(&path).unwrap_or_default(),
            "owner": group.owner,
            "controllers": group.controllers,
            "cgroup.subtree_control": group.subtree_control,
            "pids.current": subtree_procs.len(),
            "pids.max": pids_max,
            "pids.events": { "max": group.pids_events.max },
            "memory.current": subtree_memory,
            "memory.max": memory_max,
            "memory.peak": group.memory_peak.max(subtree_memory),
            "memory.events": {
                "max": group.memory_events.max,
                "oom": group.memory_events.oom,
                "oom_kill": group.memory_events.oom_kill,
            },
            "memory.untracked": memory_untracked,
            "memory.scope": "WASM linear memory, including runtime scratch; excludes host heap, tables, compiled code and retained GC backing stores",
            "io.max": io_max,
            "io.stat": {
                "rbytes": io_totals.rbytes,
                "wbytes": io_totals.wbytes,
                "rios": io_totals.rios,
                "wios": io_totals.wios,
                "devices": group.io_stat.devices,
            },
            "io.scope": "local VFS enforces rbps/wbps/riops/wiops; remote CloudFs enforces rbps/wbps; admission pacing caps reservation at 30s",
            "cpu.max": cpu_max,
            "cpu.weight": group.cpu_weight,
            "cpu.stat": {
                "usage_usec": cpu_stat.usage_usec,
                "user_usec": cpu_stat.user_usec,
                "system_usec": cpu_stat.system_usec,
                "nr_periods": cpu_stat.nr_periods,
                "nr_throttled": cpu_stat.nr_throttled,
                "throttled_usec": cpu_stat.throttled_usec,
            },
            "cgroup.freeze": if group.requested_freeze { "1" } else { "0" },
            "cgroup.events": {
                "populated": if populated { 1 } else { 0 },
                "frozen": if effective_frozen { 1 } else { 0 },
            },
            "devices.allow": group.devices_allow,
            "devices.deny": group.devices_deny,
            "lifetime": group.lifetime,
            "retired": group.retired,
            "cgroup.procs": direct_procs,
            "subtree.procs": subtree_procs,
            "children": children,
            "resource.enforced": enforced,
            "resource.unsupported": [],
        }))
    }

    pub fn stat(
        &self,
        raw_path: &str,
        direct_procs: Vec<u32>,
        subtree_procs: Vec<u32>,
        subtree_memory: u64,
        memory_untracked: usize,
    ) -> Result<Value, Error> {
        let norm = normalize_cgroup_path(raw_path)?;
        let g = self.groups.get(&norm).ok_or(Errno::ENOENT)?;
        let populated = !subtree_procs.is_empty();
        self.stat_with_accounting(
            &norm,
            direct_procs,
            subtree_procs,
            subtree_memory,
            memory_untracked,
            g.cpu_stat,
            g.frozen,
            populated,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn user(id: u32) -> Identity {
        Identity {
            id,
            group: id,
            groups: BTreeSet::from([id]),
        }
    }

    #[test]
    fn root_cgroups_and_delegation_rules() {
        let mut table = CgroupTable::new();
        let ann = user(1000);
        let bob = user(1001);

        // Non-root cannot create under /system, can create under /user.
        assert_eq!(
            table
                .create(&ann, Some(2), "/system/denied", None, None)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        table
            .create(&ann, Some(2), "/user/ann-app", None, None)
            .unwrap();
        // Bob cannot mutate or remove Ann's cgroup.
        assert_eq!(
            table
                .set(&bob, "/user/ann-app", "pids.max", "5")
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            table
                .remove(&bob, "/user/ann-app", |_| false)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        // Ann sets pids.max, memory.max, io.max, devices.deny.
        table.set(&ann, "/user/ann-app", "pids.max", "2").unwrap();
        table
            .set(&ann, "/user/ann-app", "memory.max", "131072")
            .unwrap();
        let eff = table
            .set(&ann, "/user/ann-app", "io.max", "rbps=4096 wbps=8192")
            .unwrap();
        assert_eq!(
            eff,
            CgroupSetEffect::IoPolicyChanged {
                path: "/user/ann-app".into(),
                rbps: Some(4096),
                wbps: Some(8192),
                riops: None,
                wiops: None,
            }
        );
        assert_eq!(
            table.effective_io_limit("/user/ann-app"),
            IoLimit {
                read: Some(4096),
                write: Some(8192),
                riops: None,
                wiops: None,
            }
        );
    }

    #[test]
    fn hierarchical_pids_and_memory_limits_enforce_strictly() {
        let mut table = CgroupTable::new();
        let root = Identity::root();
        table
            .create(&root, Some(1), "/user/parent", None, None)
            .unwrap();
        table
            .create(&root, Some(1), "/user/parent/child", None, None)
            .unwrap();
        table.set(&root, "/user/parent", "pids.max", "2").unwrap();
        table
            .set(&root, "/user/parent", "memory.max", "131072")
            .unwrap();

        // Overflow pids.max -> EAGAIN.
        assert_eq!(
            table
                .check_pids_admit(None, "/user/parent/child", 1, |_| 2)
                .unwrap_err()
                .errno,
            Errno::EAGAIN
        );
        // Migrating inside same parent subtree sees net-zero pid delta -> Ok.
        table
            .check_pids_admit(Some("/user/parent"), "/user/parent/child", 1, |_| 2)
            .unwrap();

        // Untracked runtime with memory.max -> EOPNOTSUPP.
        assert_eq!(
            table
                .check_memory_admit(None, "/user/parent/child", 65536, false, |_| 0)
                .unwrap_err()
                .errno,
            Errno::EOPNOTSUPP
        );
        // Tracked runtime within limit -> Ok; over limit -> EAGAIN.
        table
            .check_memory_admit(None, "/user/parent/child", 65536, true, |_| 65536)
            .unwrap();
        assert_eq!(
            table
                .check_memory_admit(None, "/user/parent/child", 65537, true, |_| 65536)
                .unwrap_err()
                .errno,
            Errno::EAGAIN
        );

        // Bad limit strings -> EINVAL.
        for bad in ["", "-1", "+5", "abc", "1.5"] {
            assert_eq!(
                table
                    .set(&root, "/user/parent", "pids.max", bad)
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );
            assert_eq!(
                table
                    .set(&root, "/user/parent", "memory.max", bad)
                    .unwrap_err()
                    .errno,
                Errno::EINVAL
            );
        }
    }

    #[test]
    fn process_lifetime_cgroup_retires_and_prunes_when_empty() {
        let mut table = CgroupTable::new();
        let ann = user(1000);
        table
            .create(
                &ann,
                Some(42),
                "/user/sup-42",
                None,
                Some(CgroupLifetime::Process),
            )
            .unwrap();
        table
            .create(&ann, Some(42), "/user/sup-42/nested", None, None)
            .unwrap();
        let retired = table.retire_owned_by(42);
        assert_eq!(retired, vec!["/user/sup-42".to_string()]);
        // Retired cgroup rejects new attaches and child creations.
        assert_eq!(
            table
                .authorize_attach(&ann, 1000, "/user/sup-42/nested")
                .unwrap_err()
                .errno,
            Errno::ENOENT
        );
        // While procs remain, prune keeps them; once empty, both nested & parent prune.
        table.prune_retired(|_| true);
        assert!(table.get("/user/sup-42").is_some());
        table.prune_retired(|_| false);
        assert!(table.get("/user/sup-42").is_none());
        assert!(table.get("/user/sup-42/nested").is_none());
    }

    #[test]
    fn root_cgroup_kill_untracked_memory_and_unenforced_controls_fail_closed() {
        let mut table = CgroupTable::new();
        let root = Identity::root();
        let ann = user(1000);
        table
            .create(&ann, Some(2), "/user/strict", None, None)
            .unwrap();

        // F3-05: cgroup.kill on root "/" MUST fail with EINVAL.
        assert_eq!(
            table.set(&root, "/", "cgroup.kill", "1").unwrap_err().errno,
            Errno::EINVAL
        );
        assert_eq!(
            table
                .set(&root, "///", "cgroup.kill", "1")
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        // Non-root cgroup.kill still succeeds.
        assert_eq!(
            table.set(&ann, "/user/strict", "cgroup.kill", "1").unwrap(),
            CgroupSetEffect::KillSubtree("/user/strict".into())
        );

        // F3-05: finite memory.max with an untracked live member fails EOPNOTSUPP without mutating.
        assert_eq!(
            table
                .set_checked(&ann, "/user/strict", "memory.max", "131072", |_| true)
                .unwrap_err()
                .errno,
            Errno::EOPNOTSUPP
        );
        assert_eq!(table.get("/user/strict").unwrap().memory_max, None);
        // "max" clears without error even if untracked members exist.
        table
            .set_checked(&ann, "/user/strict", "memory.max", "max", |_| true)
            .unwrap();

        // Phase 2: finite cpu.max, cpu.weight (1..=10000), and cgroup.freeze (non-root) are supported!
        assert_eq!(
            table
                .set(&ann, "/user/strict", "cpu.max", "50000 100000")
                .unwrap(),
            CgroupSetEffect::CpuPolicyChanged {
                path: "/user/strict".into(),
            }
        );
        assert_eq!(
            table.get("/user/strict").unwrap().cpu_max.as_deref(),
            Some("50000 100000")
        );
        table
            .set(&ann, "/user/strict", "cpu.max", "max 100000")
            .unwrap();
        assert_eq!(table.get("/user/strict").unwrap().cpu_max, None);
        table.set(&ann, "/user/strict", "cpu.max", "max").unwrap();
        assert_eq!(
            table
                .set(&ann, "/user/strict", "cpu.max", "bogus")
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        assert_eq!(
            table.set(&ann, "/user/strict", "cpu.weight", "200").unwrap(),
            CgroupSetEffect::CpuPolicyChanged {
                path: "/user/strict".into(),
            }
        );
        assert_eq!(table.get("/user/strict").unwrap().cpu_weight, 200);
        table
            .set(&ann, "/user/strict", "cpu.weight", "100")
            .unwrap();
        assert_eq!(
            table
                .set(&ann, "/user/strict", "cpu.weight", "0")
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        // Root cgroup cannot be frozen (EINVAL); non-root freeze/thaw succeeds and propagates.
        assert_eq!(
            table
                .set(&root, "/", "cgroup.freeze", "1")
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
        assert!(matches!(
            table.set(&ann, "/user/strict", "cgroup.freeze", "1").unwrap(),
            CgroupSetEffect::FreezeChanged {
                requested: true,
                ..
            }
        ));
        assert!(table.get("/user/strict").unwrap().requested_freeze);
        assert!(table.get("/user/strict").unwrap().frozen);
        table
            .set(&ann, "/user/strict", "cgroup.freeze", "0")
            .unwrap();
        assert!(!table.get("/user/strict").unwrap().requested_freeze);
        assert!(!table.get("/user/strict").unwrap().frozen);
        assert_eq!(
            table
                .set(&ann, "/user/strict", "cgroup.freeze", "2")
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );
    }

    #[test]
    fn subtree_control_deltas_are_parent_checked_and_separate_from_controllers() {
        let mut table = CgroupTable::new();
        let ann = user(1000);

        table
            .create(&ann, Some(2), "/user/parent", None, None)
            .unwrap();
        // Available `cgroup.controllers` comes from `/user`'s `subtree_control`; newly created
        // cgroup starts with empty `cgroup.subtree_control`!
        let p = table.get("/user/parent").unwrap();
        assert_eq!(p.controllers, "cpu io memory pids devices");
        assert_eq!(p.subtree_control, "");

        // Bare tokens (without +/-) and unknown/conflicting ops fail EINVAL without mutating.
        for bad in ["pids", "memory io", "+bogus", "-bogus", "+pids -pids", "+"] {
            assert_eq!(
                table
                    .set(&ann, "/user/parent", "cgroup.subtree_control", bad)
                    .unwrap_err()
                    .errno,
                Errno::EINVAL,
                "must reject invalid delta {bad:?}"
            );
        }
        assert_eq!(table.get("/user/parent").unwrap().subtree_control, "");

        // Incremental `+` deltas ADD rather than overwrite!
        table
            .set(&ann, "/user/parent", "cgroup.subtree_control", "+pids")
            .unwrap();
        assert_eq!(table.get("/user/parent").unwrap().subtree_control, "pids");
        table
            .set(
                &ann,
                "/user/parent",
                "cgroup.subtree_control",
                "+memory +io",
            )
            .unwrap();
        assert_eq!(
            table.get("/user/parent").unwrap().subtree_control,
            "io memory pids"
        );
        // `cgroup.controllers` on `/user/parent` stays unchanged (available from `/user`).
        assert_eq!(
            table.get("/user/parent").unwrap().controllers,
            "cpu io memory pids devices"
        );

        // Child inherits ONLY parent's enabled `subtree_control` into its `cgroup.controllers`.
        table
            .create(&ann, Some(2), "/user/parent/child", None, None)
            .unwrap();
        let c = table.get("/user/parent/child").unwrap();
        assert_eq!(c.controllers, "io memory pids");
        assert_eq!(c.subtree_control, "");

        // Enabling a controller NOT enabled in parent's `subtree_control` (`+cpu`) fails ENOENT!
        assert_eq!(
            table
                .set(&ann, "/user/parent/child", "cgroup.subtree_control", "+cpu")
                .unwrap_err()
                .errno,
            Errno::ENOENT
        );
        // Enabling an available controller (`+pids`) succeeds!
        table
            .set(&ann, "/user/parent/child", "cgroup.subtree_control", "+pids")
            .unwrap();
        assert_eq!(
            table.get("/user/parent/child").unwrap().subtree_control,
            "pids"
        );

        // Parent cannot disable `-pids` while child still has `pids` in its `subtree_control` (`EBUSY`).
        assert_eq!(
            table
                .set(&ann, "/user/parent", "cgroup.subtree_control", "-pids")
                .unwrap_err()
                .errno,
            Errno::EBUSY
        );
        // Disabling `-io` (not enabled in child's `subtree_control`) succeeds and updates child's `cgroup.controllers`!
        table
            .set(&ann, "/user/parent", "cgroup.subtree_control", "-io")
            .unwrap();
        assert_eq!(
            table.get("/user/parent").unwrap().subtree_control,
            "memory pids"
        );
        assert_eq!(
            table.get("/user/parent/child").unwrap().controllers,
            "memory pids"
        );

        // Once child disables `-pids`, parent can disable `-pids` too!
        table
            .set(&ann, "/user/parent/child", "cgroup.subtree_control", "-pids")
            .unwrap();
        table
            .set(&ann, "/user/parent", "cgroup.subtree_control", "-pids")
            .unwrap();
        assert_eq!(table.get("/user/parent").unwrap().subtree_control, "memory");
        assert_eq!(
            table.get("/user/parent/child").unwrap().controllers,
            "memory"
        );
    }

    #[test]
    fn io_max_supports_per_maj_min_devices_and_partial_direction_updates() {
        let mut table = CgroupTable::new();
        let ann = user(1000);
        table.create(&ann, Some(2), "/user/io", None, None).unwrap();

        // Set rbps on 8:0, then partial-update wbps + riops + wiops on 8:0 without wiping rbps!
        table
            .set(&ann, "/user/io", "io.max", "8:0 rbps=4096")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("8:0"),
            IoLimit {
                read: Some(4096),
                write: None,
                riops: None,
                wiops: None,
            }
        );
        table
            .set(&ann, "/user/io", "io.max", "8:0 wbps=8192 riops=120 wiops=60")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("8:0"),
            IoLimit {
                read: Some(4096),
                write: Some(8192),
                riops: Some(120),
                wiops: Some(60),
            }
        );

        // Add a second device 259:0 independently; 8:0 remains intact!
        table
            .set(&ann, "/user/io", "io.max", "259:0 rbps=1024")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_max.as_deref(),
            Some("8:0 rbps=4096 wbps=8192 riops=120 wiops=60\n259:0 rbps=1024 wbps=max riops=max wiops=max")
        );
        assert_eq!(
            table.effective_io_limit_for_device("/user/io", "8:0"),
            IoLimit {
                read: Some(4096),
                write: Some(8192),
                riops: Some(120),
                wiops: Some(60),
            }
        );
        assert_eq!(
            table.effective_io_limit_for_device("/user/io", "259:0"),
            IoLimit {
                read: Some(1024),
                write: None,
                riops: None,
                wiops: None,
            }
        );

        // Partial clear `rbps=max riops=max wiops=max` on 8:0 preserves `wbps=8192`!
        table
            .set(&ann, "/user/io", "io.max", "8:0 rbps=max riops=max wiops=max")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("8:0"),
            IoLimit {
                read: None,
                write: Some(8192),
                riops: None,
                wiops: None,
            }
        );
        // Clearing remaining `wbps=max` removes 8:0 while keeping 259:0!
        table
            .set(&ann, "/user/io", "io.max", "8:0 wbps=max")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_max.as_deref(),
            Some("259:0 rbps=1024 wbps=max riops=max wiops=max")
        );

        // Legacy device-less partial updates preserve sibling direction too.
        table.set(&ann, "/user/io", "io.max", "rbps=2048").unwrap();
        table.set(&ann, "/user/io", "io.max", "wbps=512").unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("0:0"),
            IoLimit {
                read: Some(2048),
                write: Some(512),
                riops: None,
                wiops: None,
            }
        );
        // Bare `"max"` clears all device limits.
        table.set(&ann, "/user/io", "io.max", "max").unwrap();
        assert_eq!(table.get("/user/io").unwrap().io_max, None);
        assert_eq!(
            table.effective_io_limit("/user/io"),
            IoLimit {
                read: None,
                write: None,
                riops: None,
                wiops: None,
            }
        );

        // Malformed MAJ:MIN keys rejected with EINVAL.
        for bad in ["8:0", "8: rbps=1", ":0 rbps=1", "8:0:1 rbps=1", "x:0 rbps=1"] {
            assert_eq!(
                table.set(&ann, "/user/io", "io.max", bad).unwrap_err().errno,
                Errno::EINVAL,
                "must reject bad io.max {bad:?}"
            );
        }
    }

    #[test]
    fn root_can_delegate_cgroup_ownership_for_user_session_migrations() {
        let mut table = CgroupTable::new();
        let root = Identity::root();
        let alice = user(60001);
        let bob = user(60002);

        // Root-controlled session slice enforces session-wide limits for all delegated descendants.
        table
            .create(&root, None, "/user/slice-60001", None, None)
            .unwrap();
        table
            .set(
                &root,
                "/user/slice-60001",
                "cgroup.subtree_control",
                "+cpu +io +memory +pids +devices",
            )
            .unwrap();
        table
            .set(&root, "/user/slice-60001", "pids.max", "2")
            .unwrap();
        table
            .create(&root, None, "/user/slice-60001/services", None, None)
            .unwrap();
        table
            .set(
                &root,
                "/user/slice-60001/services",
                "cgroup.subtree_control",
                "+cpu +io +memory +pids +devices",
            )
            .unwrap();
        table
            .create(
                &root,
                None,
                "/user/slice-60001/services/init.scope",
                None,
                None,
            )
            .unwrap();

        // Non-root cannot chown any cgroup; root cannot chown root/built-in slices.
        assert_eq!(
            table
                .chown(&alice, "/user/slice-60001/services", Some(60001), Some(60001))
                .unwrap_err()
                .errno,
            Errno::EPERM
        );
        for slice in ["/", "/init", "/user", "/system", "/cluster"] {
            assert_eq!(
                table
                    .chown(&root, slice, Some(60001), Some(60001))
                    .unwrap_err()
                    .errno,
                Errno::EPERM
            );
        }

        // Delegate services subtree and init.scope (uid + gid) to alice while keeping slice-60001 root-owned.
        table
            .chown(&root, "/user/slice-60001/services", Some(60001), Some(60001))
            .unwrap();
        table
            .chown(
                &root,
                "/user/slice-60001/services/init.scope",
                Some(60001),
                Some(60001),
            )
            .unwrap();
        assert_eq!(table.get("/user/slice-60001").unwrap().owner, 0);
        assert_eq!(table.get("/user/slice-60001/services").unwrap().owner, 60001);
        assert_eq!(
            table.get("/user/slice-60001/services").unwrap().owner_gid,
            60001
        );
        assert_eq!(
            table
                .get("/user/slice-60001/services/init.scope")
                .unwrap()
                .owner,
            60001
        );
        assert_eq!(
            table
                .get("/user/slice-60001/services/init.scope")
                .unwrap()
                .owner_gid,
            60001
        );

        // Alice CANNOT weaken limits on the root-owned session slice or escape back to /user.
        assert_eq!(
            table
                .set(&alice, "/user/slice-60001", "pids.max", "max")
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            table
                .authorize_migration(
                    &alice,
                    60001,
                    "/user/slice-60001/services/init.scope",
                    "/user",
                )
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Alice can create child service cgroups and migrate her children from init.scope.
        table
            .create(
                &alice,
                Some(16),
                "/user/slice-60001/services/mountd.service-test",
                None,
                Some(CgroupLifetime::Process),
            )
            .unwrap();
        assert_eq!(
            table
                .authorize_migration(
                    &alice,
                    60001,
                    "/user/slice-60001/services/init.scope",
                    "/user/slice-60001/services/mountd.service-test",
                )
                .unwrap(),
            "/user/slice-60001/services/mountd.service-test"
        );

        // Hierarchical limits on root-owned /user/slice-60001 enforce across sibling user services.
        assert_eq!(
            table
                .check_pids_admit(
                    None,
                    "/user/slice-60001/services/mountd.service-test",
                    1,
                    |anc| if anc == "/user/slice-60001" { 2 } else { 1 },
                )
                .unwrap_err()
                .errno,
            Errno::EAGAIN
        );

        // Bob cannot create inside or migrate into alice's delegated subtree.
        assert_eq!(
            table
                .create(
                    &bob,
                    Some(99),
                    "/user/slice-60001/services/evil",
                    None,
                    None,
                )
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
        assert_eq!(
            table
                .authorize_migration(
                    &bob,
                    60002,
                    "/user/slice-60001/services/init.scope",
                    "/user/slice-60001/services/mountd.service-test",
                )
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
    }
}
