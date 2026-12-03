//! Portable, instance-local cgroup v2 policy hierarchy (`pids.max`, `memory.max` `resources-v1`,
//! `io.max`, `devices.allow`/`devices.deny`, `cpu.max`, `cpu.weight`, `cgroup.freeze`,
//! `cgroup.kill`, and `CgroupLifetime::Process` automatic subtree retirement).
//!
//! Zero DOM / zero `wasm-bindgen` dependencies so browser `client-kernel` and `os-native` share
//! identical enforcement logic (`docs/architecture/contract.md` §2.1, §2.4).
use crate::registry::{
    CONTROLLERS, DEVICE_RULES_MAX, in_subtree, may_attach, may_create, may_write,
};
use crate::resource::{
    DEFAULT_IO_DEVICE, IoLimit, IoMaxUpdate, format_io_max, parse_io_device_key,
};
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCgroup {
    pub path: String,
    pub owner: u32,
    /// Available controllers (`cgroup.controllers`, inherited from parent's `subtree_control`).
    pub controllers: String,
    /// Enabled child-subtree controllers (`cgroup.subtree_control`, mutated via `+`/`-` deltas).
    #[serde(default)]
    pub subtree_control: String,
    pub cpu_max: Option<String>,
    pub cpu_weight: u32,
    pub memory_max: Option<u64>,
    pub pids_max: Option<u32>,
    pub io_max: Option<String>,
    /// Per-device (`MAJ:MIN`) `io.max` byte-rate limits.
    #[serde(default)]
    pub io_limits: BTreeMap<String, IoLimit>,
    pub io_read_bps: Option<u64>,
    pub io_write_bps: Option<u64>,
    pub frozen: bool,
    pub devices_allow: Vec<String>,
    pub devices_deny: Vec<String>,
    pub lifetime: Option<CgroupLifetime>,
    pub lifetime_owner: Option<u32>,
    pub retired: bool,
}

impl LocalCgroup {
    fn new(
        path: String,
        owner: u32,
        controllers: String,
        subtree_control: String,
        lifetime: Option<CgroupLifetime>,
        lifetime_owner: Option<u32>,
    ) -> Self {
        Self {
            path,
            owner,
            controllers,
            subtree_control,
            cpu_max: None,
            cpu_weight: 100,
            memory_max: None,
            pids_max: None,
            io_max: None,
            io_limits: BTreeMap::new(),
            io_read_bps: None,
            io_write_bps: None,
            frozen: false,
            devices_allow: Vec::new(),
            devices_deny: Vec::new(),
            lifetime,
            lifetime_owner,
            retired: false,
        }
    }

    pub fn io_limit(&self) -> IoLimit {
        IoLimit {
            read: self.io_read_bps,
            write: self.io_write_bps,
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
        for lim in self.io_limits.values() {
            if let Some(r) = lim.read {
                min_read = Some(min_read.map_or(r, |cur| cur.min(r)));
            }
            if let Some(w) = lim.write {
                min_write = Some(min_write.map_or(w, |cur| cur.min(w)));
            }
        }
        self.io_read_bps = min_read;
        self.io_write_bps = min_write;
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
) -> Result<(String, Vec<&'static str>), Error> {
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

    for &ctrl in &to_enable {
        if !avail.contains(ctrl) {
            return Err(Error::because(
                Errno::ENOENT,
                format!("controller {ctrl} is not available in cgroup.controllers"),
            ));
        }
        next.insert(ctrl);
    }

    let mut disabled = Vec::new();
    for &ctrl in &to_disable {
        if next.remove(ctrl) {
            disabled.push(ctrl);
        }
    }

    Ok((format_controller_set(&next), disabled))
}

/// Side effect requested by a `cgroup.set` mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CgroupSetEffect {
    None,
    /// `cgroup.kill = 1`: caller (`LocalProcessTable`) must SIGKILL every process in `path`'s subtree.
    KillSubtree(String),
    /// `io.max` updated: caller may sync effective policy for active remote credentials in subtree.
    IoPolicyChanged {
        path: String,
        rbps: Option<u64>,
        wbps: Option<u64>,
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
        groups.insert(
            "/".into(),
            LocalCgroup::new("/".into(), 0, all.clone(), all.clone(), None, None),
        );
        for root in ROOT_CGROUPS {
            groups.insert(
                root.into(),
                LocalCgroup::new(root.into(), 0, all.clone(), all.clone(), None, None),
            );
        }
        Self { groups }
    }

    pub fn get(&self, path: &str) -> Option<&LocalCgroup> {
        let norm = normalize_cgroup_path(path).ok()?;
        self.groups.get(&norm)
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
        self.groups.insert(
            path.clone(),
            LocalCgroup::new(
                path,
                cred.id,
                available,
                subtree_control,
                lifetime,
                lifetime_owner,
            ),
        );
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
                let (next, disabled) = apply_subtree_control_delta(&available, &current, trimmed)?;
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
                Ok(CgroupSetEffect::None)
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
                    if cur.read.is_none() && cur.write.is_none() {
                        group.io_limits.remove(&upd.device);
                    } else {
                        group.io_limits.insert(upd.device, cur);
                    }
                }
                group.sync_io_summary();
                let rbps = group.io_read_bps;
                let wbps = group.io_write_bps;
                Ok(CgroupSetEffect::IoPolicyChanged { path, rbps, wbps })
            }
            "cpu.max" => {
                if trimmed == "max" {
                    self.groups.get_mut(&path).unwrap().cpu_max = None;
                } else {
                    let parts: Vec<&str> = trimmed.split_whitespace().collect();
                    if parts.len() != 2 {
                        return Err(Errno::EINVAL.into());
                    }
                    let quota_ok = parts[0] == "max"
                        || (!parts[0].is_empty()
                            && parts[0].bytes().all(|b| b.is_ascii_digit())
                            && parts[0].parse::<u64>().is_ok_and(|n| n > 0));
                    let period_ok = !parts[1].is_empty()
                        && parts[1].bytes().all(|b| b.is_ascii_digit())
                        && parts[1].parse::<u64>().is_ok_and(|n| n > 0);
                    if !quota_ok || !period_ok {
                        return Err(Errno::EINVAL.into());
                    }
                    if parts[0] != "max" {
                        return Err(Error::because(
                            Errno::EOPNOTSUPP,
                            "cpu.max quota enforcement is not supported",
                        ));
                    }
                    self.groups.get_mut(&path).unwrap().cpu_max = None;
                }
                Ok(CgroupSetEffect::None)
            }
            "cpu.weight" => {
                if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Errno::EINVAL.into());
                }
                let weight = trimmed.parse::<u32>().map_err(|_| Errno::EINVAL)?;
                if !(1..=10_000).contains(&weight) {
                    return Err(Errno::EINVAL.into());
                }
                if weight != 100 {
                    return Err(Error::because(
                        Errno::EOPNOTSUPP,
                        "cpu.weight enforcement is not supported",
                    ));
                }
                self.groups.get_mut(&path).unwrap().cpu_weight = weight;
                Ok(CgroupSetEffect::None)
            }
            "cgroup.freeze" => {
                match trimmed {
                    "0" => self.groups.get_mut(&path).unwrap().frozen = false,
                    "1" => {
                        return Err(Error::because(
                            Errno::EOPNOTSUPP,
                            "cgroup.freeze is not supported",
                        ));
                    }
                    _ => return Err(Errno::EINVAL.into()),
                }
                Ok(CgroupSetEffect::None)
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

    /// Effective minimum `(rbps, wbps)` across all ancestors of `path`.
    pub fn effective_io_limit(&self, path: &str) -> IoLimit {
        let mut read: Option<u64> = None;
        let mut write: Option<u64> = None;
        for anc in ancestors(path) {
            if let Some(g) = self.groups.get(&anc) {
                if let Some(r) = g.io_read_bps {
                    read = Some(read.map_or(r, |cur| cur.min(r)));
                }
                if let Some(w) = g.io_write_bps {
                    write = Some(write.map_or(w, |cur| cur.min(w)));
                }
            }
        }
        IoLimit { read, write }
    }

    /// Effective minimum `(rbps, wbps)` across all ancestors of `path` for a specific `"MAJ:MIN"`
    /// block device (applying both exact-device limits and wildcard `"0:0"` limits).
    pub fn effective_io_limit_for_device(&self, path: &str, device: &str) -> IoLimit {
        let canonical = parse_io_device_key(device)
            .map(|(maj, min)| format!("{maj}:{min}"))
            .unwrap_or_else(|| device.to_string());
        let mut read: Option<u64> = None;
        let mut write: Option<u64> = None;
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
                    }
                }
            }
        }
        IoLimit { read, write }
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
        let norm = normalize_cgroup_path(target_path)?;
        if !self.groups.contains_key(&norm) {
            return Err(Errno::ENOENT.into());
        }
        for anc in ancestors(&norm) {
            let group = self.groups.get(&anc).ok_or(Errno::ENOENT)?;
            if group.retired {
                return Err(Errno::ENOENT.into());
            }
            // If migrating from `from_path` and `from_path` is already inside `anc`, net delta is 0.
            if from_path.is_some_and(|from| in_subtree(from, &anc)) {
                continue;
            }
            if let Some(limit) = group.pids_max {
                let current = subtree_count(&anc);
                if current.saturating_add(delta) > limit as usize {
                    return Err(Errno::EAGAIN.into());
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
        let norm = normalize_cgroup_path(target_path)?;
        for anc in ancestors(&norm) {
            let group = self.groups.get(&anc).ok_or(Errno::ENOENT)?;
            let Some(limit) = group.memory_max else {
                continue;
            };
            if !runtime_tracked {
                return Err(Error::because(
                    Errno::EOPNOTSUPP,
                    "memory.max requires resources-v1 runtime enforcement",
                ));
            }
            if from_path.is_some_and(|from| in_subtree(from, &anc)) {
                continue;
            }
            let current = subtree_memory(&anc);
            if delta_bytes > 0 && current.saturating_add(delta_bytes) > limit {
                return Err(Error::because(
                    Errno::EAGAIN,
                    format!("memory.max reached at {anc}"),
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

    /// Remove any retired cgroup whose subtree contains no processes and no remaining children.
    pub fn prune_retired(&mut self, subtree_has_procs: impl Fn(&str) -> bool) {
        let mut candidates: Vec<String> = self
            .groups
            .iter()
            .filter(|(p, g)| g.retired && *p != "/" && !ROOT_CGROUPS.contains(&p.as_str()))
            .map(|(p, _)| p.clone())
            .collect();
        // Deepest paths first so empty children prune before their retired parent.
        candidates.sort_by_key(|p| std::cmp::Reverse(p.len()));
        for path in candidates {
            let has_children = self
                .groups
                .keys()
                .any(|p| p != &path && in_subtree(p, &path));
            if !has_children && !subtree_has_procs(&path) {
                self.groups.remove(&path);
            }
        }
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

    pub fn stat(
        &self,
        raw_path: &str,
        direct_procs: Vec<u32>,
        subtree_procs: Vec<u32>,
        subtree_memory: u64,
        memory_untracked: usize,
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
        let cpu_max = group.cpu_max.clone().unwrap_or_else(|| "max".to_string());
        let enforced = if memory_untracked == 0 {
            vec!["pids.max", "memory.max", "io.max"]
        } else {
            vec!["pids.max", "io.max"]
        };
        Ok(json!({
            "path": group.path,
            "parent": parent_cgroup(&path).unwrap_or_default(),
            "owner": group.owner,
            "controllers": group.controllers,
            "cgroup.subtree_control": group.subtree_control,
            "pids.current": subtree_procs.len(),
            "pids.max": pids_max,
            "memory.current": subtree_memory,
            "memory.max": memory_max,
            "memory.untracked": memory_untracked,
            "memory.scope": "WASM linear memory, including runtime scratch; excludes host heap, tables, compiled code and retained GC backing stores",
            "io.max": io_max,
            "io.scope": "authorized filesystem byte transfers; rbps/wbps admission pacing, at most 30 seconds reserved; excludes metadata, local devices and compiler work",
            "cpu.max": cpu_max,
            "cpu.weight": group.cpu_weight,
            "cgroup.freeze": if group.frozen { "1" } else { "0" },
            "devices.allow": group.devices_allow,
            "devices.deny": group.devices_deny,
            "lifetime": group.lifetime,
            "retired": group.retired,
            "cgroup.procs": direct_procs,
            "subtree.procs": subtree_procs,
            "children": children,
            "resource.enforced": enforced,
            "resource.unsupported": ["cpu.max", "cpu.weight", "cgroup.freeze"],
        }))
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
            }
        );
        assert_eq!(
            table.effective_io_limit("/user/ann-app"),
            IoLimit {
                read: Some(4096),
                write: Some(8192)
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

        // F3-09: finite cpu.max, non-default cpu.weight, and cgroup.freeze=1 return EOPNOTSUPP.
        assert_eq!(
            table
                .set(&ann, "/user/strict", "cpu.max", "50000 100000")
                .unwrap_err()
                .errno,
            Errno::EOPNOTSUPP
        );
        table
            .set(&ann, "/user/strict", "cpu.max", "max 100000")
            .unwrap();
        table.set(&ann, "/user/strict", "cpu.max", "max").unwrap();
        assert_eq!(
            table
                .set(&ann, "/user/strict", "cpu.max", "bogus")
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        assert_eq!(
            table
                .set(&ann, "/user/strict", "cpu.weight", "200")
                .unwrap_err()
                .errno,
            Errno::EOPNOTSUPP
        );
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

        assert_eq!(
            table
                .set(&ann, "/user/strict", "cgroup.freeze", "1")
                .unwrap_err()
                .errno,
            Errno::EOPNOTSUPP
        );
        assert!(!table.get("/user/strict").unwrap().frozen);
        table
            .set(&ann, "/user/strict", "cgroup.freeze", "0")
            .unwrap();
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

        // Set rbps on 8:0, then partial-update wbps on 8:0 without wiping rbps!
        table
            .set(&ann, "/user/io", "io.max", "8:0 rbps=4096")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("8:0"),
            IoLimit {
                read: Some(4096),
                write: None,
            }
        );
        table
            .set(&ann, "/user/io", "io.max", "8:0 wbps=8192")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("8:0"),
            IoLimit {
                read: Some(4096),
                write: Some(8192),
            }
        );

        // Add a second device 259:0 independently; 8:0 remains intact!
        table
            .set(&ann, "/user/io", "io.max", "259:0 rbps=1024")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_max.as_deref(),
            Some("8:0 rbps=4096 wbps=8192\n259:0 rbps=1024 wbps=max")
        );
        assert_eq!(
            table.effective_io_limit_for_device("/user/io", "8:0"),
            IoLimit {
                read: Some(4096),
                write: Some(8192),
            }
        );
        assert_eq!(
            table.effective_io_limit_for_device("/user/io", "259:0"),
            IoLimit {
                read: Some(1024),
                write: None,
            }
        );

        // Partial clear `rbps=max` on 8:0 preserves `wbps=8192`!
        table
            .set(&ann, "/user/io", "io.max", "8:0 rbps=max")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("8:0"),
            IoLimit {
                read: None,
                write: Some(8192),
            }
        );
        // Clearing remaining `wbps=max` removes 8:0 while keeping 259:0!
        table
            .set(&ann, "/user/io", "io.max", "8:0 wbps=max")
            .unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_max.as_deref(),
            Some("259:0 rbps=1024 wbps=max")
        );

        // Legacy device-less partial updates preserve sibling direction too.
        table.set(&ann, "/user/io", "io.max", "rbps=2048").unwrap();
        table.set(&ann, "/user/io", "io.max", "wbps=512").unwrap();
        assert_eq!(
            table.get("/user/io").unwrap().io_limit_for_device("0:0"),
            IoLimit {
                read: Some(2048),
                write: Some(512),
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
}
