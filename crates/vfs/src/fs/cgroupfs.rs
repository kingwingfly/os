//! `/sys/fs/cgroup` cgroup v2 virtual filesystem (`cgroup2` fstype, `CGROUP2_SUPER_MAGIC`).
//!
//! Exposes the portable cgroup v2 hierarchy (`crates/kernel/src/local_cgroups.rs`) through the
//! standard Linux filesystem interface:
//! - `mkdir` / `rmdir` create and remove sub-cgroups with owner delegation checks
//! - `cgroup.controllers`, `cgroup.subtree_control`, `cgroup.procs`, `cgroup.threads`,
//!   `cgroup.events`, `cgroup.stat`, `cgroup.kill` (non-root), `cgroup.freeze` (non-root)
//! - `pids.current`, `pids.max`, `pids.events`, `memory.current`, `memory.max`, `memory.peak`,
//!   `memory.events`, `io.max`, `io.stat`, `cpu.max`, `cpu.weight`, `cpu.stat`,
//!   `devices.allow`, `devices.deny`, `devices.list`

use crate::{
    Access, BoxFuture, Conflict, Cred, DirEntry, Entry, FILE_MAX, FileType, Filesystem, FsId,
    Handle, LockFamily, LockKind, LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags,
    Result, SetAttr, StatFs, Stop, Timespec, Walked, WriteAt, Written, XattrFlags, check_component,
    profiles,
};
use abi::Errno;
use abi::contract::FsCapabilities;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

const GENERATION: u64 = 1;
const ROOT_INO: u64 = 1;
const KNOWN_CONTROLLERS: [&str; 5] = ["cpu", "io", "memory", "pids", "devices"];
const DEFAULT_IO_DEVICE: &str = "0:0";

/// Cumulative CPU counters rendered in `cpu.stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupCpuStat {
    pub usage_usec: u64,
    pub user_usec: u64,
    pub system_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

/// Memory event counters rendered in `memory.events`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupMemoryEvents {
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
}

/// PIDs event counters rendered in `pids.events`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupPidsEvents {
    pub max: u64,
}

/// Per-device byte and IOPS counters rendered in `io.stat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CgroupIoDeviceStat {
    pub rbytes: u64,
    pub wbytes: u64,
    pub rios: u64,
    pub wios: u64,
}

/// Live metadata snapshot of one cgroup v2 directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupDirInfo {
    /// Canonical cgroup path (`"/"`, `"/user"`, `"/user/work"`, ...).
    pub path: String,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub controllers: String,
    pub pids_current: u64,
    pub pids_max: Option<u32>,
    pub pids_events: CgroupPidsEvents,
    pub memory_current: u64,
    pub memory_max: Option<u64>,
    pub memory_peak: u64,
    pub memory_events: CgroupMemoryEvents,
    pub io_max: Option<String>,
    pub io_stat: BTreeMap<String, CgroupIoDeviceStat>,
    pub cpu_max: Option<String>,
    pub cpu_weight: u32,
    pub cpu_stat: CgroupCpuStat,
    /// Local requested freeze state written to `cgroup.freeze` (`0` or `1`).
    pub requested_freeze: bool,
    /// Effective acknowledged freeze state reported in `cgroup.events frozen`.
    pub frozen: bool,
    pub devices_allow: Vec<String>,
    pub devices_deny: Vec<String>,
    pub direct_pids: Vec<u32>,
    pub subtree_populated: bool,
}

/// Bridge connecting [`CgroupFs`] to the instance's cgroup v2 engine (`LocalProcessTable`).
pub trait CgroupBridge {
    fn stat_cgroup(&self, path: &str) -> Result<CgroupDirInfo>;
    /// Enabled child-subtree controllers (`cgroup.subtree_control`) for `path`, distinct from
    /// available controllers in `CgroupDirInfo::controllers` (`cgroup.controllers`).
    fn subtree_control(&self, path: &str) -> Result<String> {
        Ok(self.stat_cgroup(path)?.controllers)
    }
    /// Direct live thread IDs (TIDs) assigned to `path` for `cgroup.threads` rendering.
    /// Defaults to `direct_pids` for single-threaded bridges.
    fn direct_threads(&self, path: &str) -> Result<Vec<u32>> {
        Ok(self.stat_cgroup(path)?.direct_pids)
    }
    fn list_children(&self, path: &str) -> Result<Vec<String>>;
    fn create_cgroup(&self, cred: &Cred, path: &str) -> Result<()>;
    fn remove_cgroup(&self, cred: &Cred, path: &str) -> Result<()>;
    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> Result<()>;
    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> Result<()>;
    /// Delegate cgroup directory ownership (`chown <uid>:<gid> /sys/fs/cgroup/...`, root only).
    fn chown_cgroup(
        &self,
        _cred: &Cred,
        _path: &str,
        _uid: Option<u32>,
        _gid: Option<u32>,
    ) -> Result<()> {
        Err(Errno::EPERM)
    }
}

fn known_ctrl(name: &str) -> Option<&'static str> {
    KNOWN_CONTROLLERS.iter().copied().find(|&c| c == name)
}

fn parse_ctrl_set(s: &str) -> BTreeSet<&'static str> {
    s.split_whitespace().filter_map(known_ctrl).collect()
}

fn format_ctrl_set(set: &BTreeSet<&'static str>) -> String {
    let mut out = Vec::new();
    for &c in &KNOWN_CONTROLLERS {
        if set.contains(c) {
            out.push(c);
        }
    }
    out.join(" ")
}

fn parse_io_dev(tok: &str) -> Option<(u32, u32)> {
    let (maj_s, min_s) = tok.split_once(':')?;
    if maj_s.is_empty()
        || min_s.is_empty()
        || min_s.contains(':')
        || !maj_s.bytes().all(|b| b.is_ascii_digit())
        || !min_s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((maj_s.parse().ok()?, min_s.parse().ok()?))
}

#[derive(Clone, Copy, Debug, Default)]
struct InMemoryIoLimit {
    rbps: Option<u64>,
    wbps: Option<u64>,
    riops: Option<u64>,
    wiops: Option<u64>,
}

impl InMemoryIoLimit {
    fn is_empty(&self) -> bool {
        self.rbps.is_none() && self.wbps.is_none() && self.riops.is_none() && self.wiops.is_none()
    }
}

fn format_io_limits(limits: &BTreeMap<String, InMemoryIoLimit>) -> Option<String> {
    struct IoLimitEntry<'a> {
        key: (u32, u32),
        dev: &'a str,
        lim: InMemoryIoLimit,
    }
    let mut entries: Vec<IoLimitEntry<'_>> = limits
        .iter()
        .filter(|(_, lim)| !lim.is_empty())
        .map(|(dev, &lim)| IoLimitEntry {
            key: parse_io_dev(dev).unwrap_or((u32::MAX, u32::MAX)),
            dev: dev.as_str(),
            lim,
        })
        .collect();
    if entries.is_empty() {
        return None;
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.dev.cmp(b.dev)));
    let fmt = |v: Option<u64>| v.map_or_else(|| "max".into(), |n| n.to_string());
    let lines: Vec<String> = entries
        .into_iter()
        .map(|entry| {
            format!(
                "{} rbps={} wbps={} riops={} wiops={}",
                entry.dev,
                fmt(entry.lim.rbps),
                fmt(entry.lim.wbps),
                fmt(entry.lim.riops),
                fmt(entry.lim.wiops),
            )
        })
        .collect();
    Some(lines.join("\n"))
}

fn is_root_or_builtin(path: &str) -> bool {
    matches!(path, "/" | "/init" | "/user" | "/system" | "/cluster")
}

fn in_cg_subtree(path: &str, root: &str) -> bool {
    root == "/"
        || path == root
        || path
            .strip_prefix(root)
            .is_some_and(|tail| tail.starts_with('/'))
}

struct InMemoryGroup {
    info: CgroupDirInfo,
    subtree_control: String,
    io_limits: BTreeMap<String, InMemoryIoLimit>,
}

/// Standalone in-memory [`CgroupBridge`] used by [`crate::DefaultFilesystemFactory`] when no
/// `LocalProcessTable` bridge is attached.
pub struct InMemoryCgroupBridge {
    groups: RefCell<BTreeMap<String, InMemoryGroup>>,
}

impl Default for InMemoryCgroupBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCgroupBridge {
    pub fn new() -> Self {
        let mut map = BTreeMap::new();
        let all = KNOWN_CONTROLLERS.join(" ");
        for p in ["/", "/init", "/user", "/system", "/cluster"] {
            map.insert(
                p.to_string(),
                InMemoryGroup {
                    info: CgroupDirInfo {
                        path: p.to_string(),
                        owner_uid: 0,
                        owner_gid: 0,
                        controllers: all.clone(),
                        pids_current: 0,
                        pids_max: None,
                        pids_events: CgroupPidsEvents::default(),
                        memory_current: 0,
                        memory_max: None,
                        memory_peak: 0,
                        memory_events: CgroupMemoryEvents::default(),
                        io_max: None,
                        io_stat: BTreeMap::new(),
                        cpu_max: None,
                        cpu_weight: 100,
                        cpu_stat: CgroupCpuStat::default(),
                        requested_freeze: false,
                        frozen: false,
                        devices_allow: Vec::new(),
                        devices_deny: Vec::new(),
                        direct_pids: Vec::new(),
                        subtree_populated: false,
                    },
                    subtree_control: all.clone(),
                    io_limits: BTreeMap::new(),
                },
            );
        }
        Self {
            groups: RefCell::new(map),
        }
    }
}

impl CgroupBridge for InMemoryCgroupBridge {
    fn stat_cgroup(&self, path: &str) -> Result<CgroupDirInfo> {
        self.groups
            .borrow()
            .get(path)
            .map(|g| g.info.clone())
            .ok_or(Errno::ENOENT)
    }

    fn subtree_control(&self, path: &str) -> Result<String> {
        self.groups
            .borrow()
            .get(path)
            .map(|g| g.subtree_control.clone())
            .ok_or(Errno::ENOENT)
    }

    fn list_children(&self, path: &str) -> Result<Vec<String>> {
        let groups = self.groups.borrow();
        if !groups.contains_key(path) {
            return Err(Errno::ENOENT);
        }
        let prefix = if path == "/" {
            "/".to_string()
        } else {
            format!("{path}/")
        };
        let mut out = Vec::new();
        for key in groups.keys() {
            if let Some(rest) = key.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(rest.to_string());
            }
        }
        Ok(out)
    }

    fn create_cgroup(&self, cred: &Cred, path: &str) -> Result<()> {
        let mut groups = self.groups.borrow_mut();
        if groups.contains_key(path) {
            return Err(Errno::EEXIST);
        }
        let parent = parent_cgroup_path(path).ok_or(Errno::EINVAL)?;
        let (parent_owner, available, parent_frozen) = {
            let parent_group = groups.get(parent).ok_or(Errno::ENOENT)?;
            (
                parent_group.info.owner_uid,
                parent_group.subtree_control.clone(),
                parent_group.info.frozen,
            )
        };
        if cred.identity.id != 0
            && !(path.starts_with("/user/") && (parent == "/user" || parent_owner == cred.identity.id))
        {
            return Err(Errno::EACCES);
        }
        groups.insert(
            path.to_string(),
            InMemoryGroup {
                info: CgroupDirInfo {
                    path: path.to_string(),
                    owner_uid: cred.identity.id,
                    owner_gid: cred.identity.group,
                    controllers: available,
                    pids_current: 0,
                    pids_max: None,
                    pids_events: CgroupPidsEvents::default(),
                    memory_current: 0,
                    memory_max: None,
                    memory_peak: 0,
                    memory_events: CgroupMemoryEvents::default(),
                    io_max: None,
                    io_stat: BTreeMap::new(),
                    cpu_max: None,
                    cpu_weight: 100,
                    cpu_stat: CgroupCpuStat::default(),
                    requested_freeze: false,
                    frozen: parent_frozen,
                    devices_allow: Vec::new(),
                    devices_deny: Vec::new(),
                    direct_pids: Vec::new(),
                    subtree_populated: false,
                },
                subtree_control: String::new(),
                io_limits: BTreeMap::new(),
            },
        );
        Ok(())
    }

    fn remove_cgroup(&self, cred: &Cred, path: &str) -> Result<()> {
        if matches!(path, "/" | "/init" | "/user" | "/system" | "/cluster") {
            return Err(Errno::EBUSY);
        }
        let mut groups = self.groups.borrow_mut();
        let group = groups.get(path).ok_or(Errno::ENOENT)?;
        if cred.identity.id != 0 && group.info.owner_uid != cred.identity.id {
            return Err(Errno::EACCES);
        }
        let prefix = format!("{path}/");
        if groups.keys().any(|k| k.starts_with(&prefix)) || !group.info.direct_pids.is_empty() {
            return Err(Errno::EBUSY);
        }
        groups.remove(path);
        Ok(())
    }

    fn chown_cgroup(
        &self,
        cred: &Cred,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<()> {
        if cred.identity.id != 0
            || matches!(path, "/" | "/init" | "/user" | "/system" | "/cluster")
        {
            return Err(Errno::EPERM);
        }
        let mut groups = self.groups.borrow_mut();
        let group = groups.get_mut(path).ok_or(Errno::ENOENT)?;
        if let Some(u) = uid {
            group.info.owner_uid = u;
        }
        if let Some(g) = gid {
            group.info.owner_gid = g;
        }
        Ok(())
    }

    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> Result<()> {
        let mut groups = self.groups.borrow_mut();
        let owner_uid = groups.get(path).ok_or(Errno::ENOENT)?.info.owner_uid;
        if cred.identity.id != 0 && owner_uid != cred.identity.id {
            return Err(Errno::EACCES);
        }
        match key {
            "pids.max" => {
                let info = &mut groups.get_mut(path).unwrap().info;
                if value == "max" {
                    info.pids_max = None;
                } else {
                    info.pids_max = Some(value.parse::<u32>().map_err(|_| Errno::EINVAL)?);
                }
                Ok(())
            }
            "memory.max" => {
                let info = &mut groups.get_mut(path).unwrap().info;
                if value == "max" {
                    info.memory_max = None;
                } else {
                    info.memory_max = Some(value.parse::<u64>().map_err(|_| Errno::EINVAL)?);
                }
                Ok(())
            }
            "io.max" => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(Errno::EINVAL);
                }
                let group = groups.get_mut(path).unwrap();
                if trimmed == "max" {
                    group.io_limits.clear();
                    group.info.io_max = None;
                    return Ok(());
                }
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                let (device, fields) = if parts[0].contains(':') {
                    let (maj, min) = parse_io_dev(parts[0]).ok_or(Errno::EINVAL)?;
                    if parts.len() < 2 {
                        return Err(Errno::EINVAL);
                    }
                    (format!("{maj}:{min}"), &parts[1..])
                } else {
                    (DEFAULT_IO_DEVICE.to_string(), parts.as_slice())
                };
                if fields == ["max"] {
                    group.io_limits.remove(&device);
                    group.info.io_max = format_io_limits(&group.io_limits);
                    return Ok(());
                }
                let mut next_r: Option<Option<u64>> = None;
                let mut next_w: Option<Option<u64>> = None;
                let mut next_ri: Option<Option<u64>> = None;
                let mut next_wi: Option<Option<u64>> = None;
                let mut seen = 0u8;
                for part in fields {
                    let (name, raw) = part.split_once('=').ok_or(Errno::EINVAL)?;
                    let (slot, bit) = match name {
                        "rbps" => (&mut next_r, 1u8),
                        "wbps" => (&mut next_w, 2u8),
                        "riops" => (&mut next_ri, 4u8),
                        "wiops" => (&mut next_wi, 8u8),
                        _ => return Err(Errno::EINVAL),
                    };
                    if seen & bit != 0 {
                        return Err(Errno::EINVAL);
                    }
                    seen |= bit;
                    let val = if raw == "max" {
                        None
                    } else {
                        if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                            return Err(Errno::EINVAL);
                        }
                        Some(raw.parse::<u64>().map_err(|_| Errno::EINVAL)?)
                    };
                    *slot = Some(val);
                }
                if seen == 0 {
                    return Err(Errno::EINVAL);
                }
                let mut cur = group.io_limits.get(&device).copied().unwrap_or_default();
                if let Some(r) = next_r {
                    cur.rbps = r;
                }
                if let Some(w) = next_w {
                    cur.wbps = w;
                }
                if let Some(ri) = next_ri {
                    cur.riops = ri;
                }
                if let Some(wi) = next_wi {
                    cur.wiops = wi;
                }
                if cur.is_empty() {
                    group.io_limits.remove(&device);
                } else {
                    group.io_limits.insert(device, cur);
                }
                group.info.io_max = format_io_limits(&group.io_limits);
                Ok(())
            }
            "cpu.max" => {
                let trimmed = value.trim();
                let info = &mut groups.get_mut(path).unwrap().info;
                if trimmed == "max" {
                    info.cpu_max = None;
                    return Ok(());
                }
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() != 2 {
                    return Err(Errno::EINVAL);
                }
                let quota = if parts[0] == "max" {
                    None
                } else {
                    if parts[0].is_empty() || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Errno::EINVAL);
                    }
                    let q = parts[0].parse::<u64>().map_err(|_| Errno::EINVAL)?;
                    if q == 0 {
                        return Err(Errno::EINVAL);
                    }
                    Some(q)
                };
                if parts[1].is_empty() || !parts[1].bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Errno::EINVAL);
                }
                let period = parts[1].parse::<u64>().map_err(|_| Errno::EINVAL)?;
                if !(1_000..=1_000_000).contains(&period) {
                    return Err(Errno::EINVAL);
                }
                info.cpu_max = match quota {
                    Some(q) => Some(format!("{q} {period}")),
                    None if period != 100_000 => Some(format!("max {period}")),
                    None => None,
                };
                Ok(())
            }
            "cpu.weight" => {
                let trimmed = value.trim();
                if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Errno::EINVAL);
                }
                let weight = trimmed.parse::<u32>().map_err(|_| Errno::EINVAL)?;
                if !(1..=10_000).contains(&weight) {
                    return Err(Errno::EINVAL);
                }
                groups.get_mut(path).unwrap().info.cpu_weight = weight;
                Ok(())
            }
            "cgroup.freeze" => {
                if path == "/" {
                    return Err(Errno::EINVAL);
                }
                let requested = match value.trim() {
                    "0" => false,
                    "1" => true,
                    _ => return Err(Errno::EINVAL),
                };
                groups.get_mut(path).unwrap().info.requested_freeze = requested;
                let mut sub_paths: Vec<String> = groups
                    .keys()
                    .filter(|p| in_cg_subtree(p, path))
                    .cloned()
                    .collect();
                sub_paths.sort_by_key(|p| p.len());
                for sp in sub_paths {
                    let mut inherited = false;
                    let mut cur = parent_cgroup_path(&sp);
                    while let Some(anc) = cur {
                        if groups.get(anc).is_some_and(|g| g.info.requested_freeze) {
                            inherited = true;
                            break;
                        }
                        cur = parent_cgroup_path(anc);
                    }
                    let g = groups.get_mut(&sp).unwrap();
                    g.info.frozen = g.info.requested_freeze || inherited;
                }
                Ok(())
            }
            "cgroup.kill" => {
                if path == "/" || value != "1" {
                    Err(Errno::EINVAL)
                } else {
                    let sub_paths: Vec<String> = groups
                        .keys()
                        .filter(|p| in_cg_subtree(p, path))
                        .cloned()
                        .collect();
                    for sp in sub_paths {
                        if let Some(g) = groups.get_mut(&sp) {
                            g.info.direct_pids.clear();
                            g.info.pids_current = 0;
                            g.info.subtree_populated = false;
                        }
                    }
                    Ok(())
                }
            }
            "cgroup.subtree_control" => {
                let (avail_str, cur_str, has_direct_procs) = {
                    let g = groups.get(path).unwrap();
                    (
                        g.info.controllers.clone(),
                        g.subtree_control.clone(),
                        !g.info.direct_pids.is_empty(),
                    )
                };
                let avail = parse_ctrl_set(&avail_str);
                let mut next = parse_ctrl_set(&cur_str);
                let mut to_enable: BTreeSet<&'static str> = BTreeSet::new();
                let mut to_disable: BTreeSet<&'static str> = BTreeSet::new();
                for word in value.split_whitespace() {
                    if let Some(name) = word.strip_prefix('+') {
                        to_enable.insert(known_ctrl(name).ok_or(Errno::EINVAL)?);
                    } else if let Some(name) = word.strip_prefix('-') {
                        to_disable.insert(known_ctrl(name).ok_or(Errno::EINVAL)?);
                    } else {
                        return Err(Errno::EINVAL);
                    }
                }
                if to_enable.intersection(&to_disable).next().is_some() {
                    return Err(Errno::EINVAL);
                }
                let mut newly_enabled = false;
                for &ctrl in &to_enable {
                    if !avail.contains(ctrl) {
                        return Err(Errno::ENOENT);
                    }
                    if next.insert(ctrl) {
                        newly_enabled = true;
                    }
                }
                if newly_enabled && !is_root_or_builtin(path) && has_direct_procs {
                    return Err(Errno::EBUSY);
                }
                let mut disabled = Vec::new();
                for &ctrl in &to_disable {
                    if next.remove(ctrl) {
                        disabled.push(ctrl);
                    }
                }
                if !disabled.is_empty() {
                    for (child_path, child) in groups.iter() {
                        if parent_cgroup_path(child_path) == Some(path) {
                            let child_sub = parse_ctrl_set(&child.subtree_control);
                            if disabled.iter().any(|c| child_sub.contains(c)) {
                                return Err(Errno::EBUSY);
                            }
                        }
                    }
                }
                let formatted = format_ctrl_set(&next);
                groups.get_mut(path).unwrap().subtree_control = formatted.clone();
                let direct_children: Vec<String> = groups
                    .keys()
                    .filter(|p| parent_cgroup_path(p) == Some(path))
                    .cloned()
                    .collect();
                for child_path in direct_children {
                    if let Some(child) = groups.get_mut(&child_path) {
                        child.info.controllers = formatted.clone();
                    }
                }
                Ok(())
            }
            "devices.allow" => {
                groups
                    .get_mut(path)
                    .unwrap()
                    .info
                    .devices_allow
                    .push(value.to_string());
                Ok(())
            }
            "devices.deny" => {
                groups
                    .get_mut(path)
                    .unwrap()
                    .info
                    .devices_deny
                    .push(value.to_string());
                Ok(())
            }
            _ => Err(Errno::ENOENT),
        }
    }

    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> Result<()> {
        let mut groups = self.groups.borrow_mut();
        let (owner_uid, has_subtree_ctrl) = {
            let g = groups.get(path).ok_or(Errno::ENOENT)?;
            (g.info.owner_uid, !g.subtree_control.is_empty())
        };
        if cred.identity.id != 0 && owner_uid != cred.identity.id {
            return Err(Errno::EACCES);
        }
        if !is_root_or_builtin(path) && has_subtree_ctrl {
            return Err(Errno::EBUSY);
        }
        let info = &mut groups.get_mut(path).unwrap().info;
        if let Some(limit) = info.pids_max
            && !info.direct_pids.contains(&pid)
            && info.direct_pids.len() >= limit as usize
        {
            info.pids_events.max = info.pids_events.max.saturating_add(1);
            return Err(Errno::EAGAIN);
        }
        if !info.direct_pids.contains(&pid) {
            info.direct_pids.push(pid);
            info.pids_current = info.direct_pids.len() as u64;
            info.subtree_populated = true;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ControlAccess {
    ReadOnly,
    ReadWrite,
    WriteOnly,
}

#[derive(Clone, Copy, Debug)]
struct ControlSpec {
    name: &'static str,
    access: ControlAccess,
    non_root_only: bool,
}

const CONTROLS: &[ControlSpec] = &[
    ControlSpec {
        name: "cgroup.controllers",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "cgroup.events",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "cgroup.freeze",
        access: ControlAccess::ReadWrite,
        non_root_only: true,
    },
    ControlSpec {
        name: "cgroup.kill",
        access: ControlAccess::WriteOnly,
        non_root_only: true,
    },
    ControlSpec {
        name: "cgroup.procs",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "cgroup.stat",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "cgroup.subtree_control",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "cgroup.threads",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "cpu.max",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "cpu.stat",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "cpu.weight",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "devices.allow",
        access: ControlAccess::WriteOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "devices.deny",
        access: ControlAccess::WriteOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "devices.list",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "io.max",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "io.stat",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "memory.current",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "memory.events",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "memory.max",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "memory.peak",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "pids.current",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "pids.events",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "pids.max",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
];

fn find_control(is_root: bool, name: &str) -> Option<ControlSpec> {
    CONTROLS
        .iter()
        .copied()
        .find(|c| c.name == name && !(c.non_root_only && is_root))
}

fn control_mode(access: ControlAccess) -> u16 {
    match access {
        ControlAccess::ReadOnly => 0o444,
        ControlAccess::ReadWrite => 0o644,
        ControlAccess::WriteOnly => 0o200,
    }
}

fn parent_cgroup_path(path: &str) -> Option<&str> {
    if path == "/" {
        return None;
    }
    match path.rsplit_once('/') {
        Some(("", _)) => Some("/"),
        Some((p, _)) => Some(p),
        None => None,
    }
}

fn join_cgroup_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum CgroupNodeKey {
    Dir(String),
    Control { cg_path: String, file: String },
}

struct NodeTable {
    key_to_ino: HashMap<CgroupNodeKey, u64>,
    ino_to_key: HashMap<u64, CgroupNodeKey>,
    next_ino: u64,
}

impl NodeTable {
    fn new() -> Self {
        let mut key_to_ino = HashMap::new();
        let mut ino_to_key = HashMap::new();
        key_to_ino.insert(CgroupNodeKey::Dir("/".into()), ROOT_INO);
        ino_to_key.insert(ROOT_INO, CgroupNodeKey::Dir("/".into()));
        Self {
            key_to_ino,
            ino_to_key,
            next_ino: ROOT_INO + 1,
        }
    }

    fn intern(&mut self, key: CgroupNodeKey) -> u64 {
        if let Some(&ino) = self.key_to_ino.get(&key) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino = if ino >= abi::fs::JS_SAFE {
            ROOT_INO + 1
        } else {
            ino + 1
        };
        self.key_to_ino.insert(key.clone(), ino);
        self.ino_to_key.insert(ino, key);
        ino
    }

    fn remove_cgroup(&mut self, path: &str) {
        self.key_to_ino.retain(|key, ino| {
            let owner = match key {
                CgroupNodeKey::Dir(dir) => dir,
                CgroupNodeKey::Control { cg_path, .. } => cg_path,
            };
            if owner == path {
                self.ino_to_key.remove(ino);
                return false;
            }
            true
        });
    }

    fn get(&self, ino: u64) -> Option<CgroupNodeKey> {
        self.ino_to_key.get(&ino).cloned()
    }
}

struct OpenCgroupFile {
    key: CgroupNodeKey,
    cred: Cred,
    snapshot: Option<Vec<u8>>,
}

/// `/sys/fs/cgroup` cgroup v2 virtual filesystem (`cgroup2` fstype).
pub struct CgroupFs {
    id: FsId,
    mounted_at: Timespec,
    bridge: Rc<dyn CgroupBridge>,
    nodes: RefCell<NodeTable>,
    next_open: Cell<u64>,
    opens: RefCell<HashMap<u64, OpenCgroupFile>>,
}

impl CgroupFs {
    pub fn new(id: FsId, mounted_at: Timespec, bridge: Rc<dyn CgroupBridge>) -> Self {
        Self {
            id,
            mounted_at,
            bridge,
            nodes: RefCell::new(NodeTable::new()),
            next_open: Cell::new(1),
            opens: RefCell::new(HashMap::new()),
        }
    }

    fn handle_for(&self, ino: u64) -> Handle {
        Handle {
            fs: self.id.clone(),
            node: NodeId {
                ino,
                generation: GENERATION,
            },
            proof: String::new(),
        }
    }

    fn check_handle(&self, handle: &Handle) -> Result<CgroupNodeKey> {
        if handle.fs != self.id {
            return Err(Errno::EACCES);
        }
        if handle.node.generation != GENERATION {
            return Err(Errno::ESTALE);
        }
        self.nodes
            .borrow()
            .get(handle.node.ino)
            .ok_or(Errno::ESTALE)
    }

    fn render_control(&self, info: &CgroupDirInfo, file: &str) -> Result<Vec<u8>> {
        let s = match file {
            "cgroup.controllers" => {
                if info.controllers.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", info.controllers)
                }
            }
            "cgroup.subtree_control" => {
                let sub = self.bridge.subtree_control(&info.path)?;
                if sub.is_empty() {
                    String::new()
                } else {
                    format!("{sub}\n")
                }
            }
            "cgroup.events" => format!(
                "populated {}\nfrozen {}\n",
                if info.subtree_populated { 1 } else { 0 },
                if info.frozen { 1 } else { 0 }
            ),
            "cgroup.stat" => {
                let nr = self
                    .bridge
                    .list_children(&info.path)
                    .map(|v| v.len())
                    .unwrap_or(0);
                format!("nr_descendants {nr}\n")
            }
            "cgroup.freeze" => format!("{}\n", if info.requested_freeze { 1 } else { 0 }),
            "cgroup.procs" => {
                let mut pids = info.direct_pids.clone();
                pids.sort_unstable();
                let mut out = String::new();
                for pid in pids {
                    out.push_str(&format!("{pid}\n"));
                }
                out
            }
            "cgroup.threads" => {
                let mut tids = self
                    .bridge
                    .direct_threads(&info.path)
                    .unwrap_or_else(|_| info.direct_pids.clone());
                tids.sort_unstable();
                let mut out = String::new();
                for tid in tids {
                    out.push_str(&format!("{tid}\n"));
                }
                out
            }
            "pids.current" => format!("{}\n", info.pids_current),
            "pids.max" => match info.pids_max {
                Some(n) => format!("{n}\n"),
                None => "max\n".into(),
            },
            "pids.events" => format!("max {}\n", info.pids_events.max),
            "memory.current" => format!("{}\n", info.memory_current),
            "memory.max" => match info.memory_max {
                Some(n) => format!("{n}\n"),
                None => "max\n".into(),
            },
            "memory.peak" => format!("{}\n", info.memory_peak),
            "memory.events" => format!(
                "max {}\noom {}\noom_kill {}\n",
                info.memory_events.max, info.memory_events.oom, info.memory_events.oom_kill
            ),
            "io.max" => match &info.io_max {
                Some(v) => format!("{v}\n"),
                None => String::new(),
            },
            "io.stat" => {
                let mut entries: Vec<((u32, u32), &str, CgroupIoDeviceStat)> = info
                    .io_stat
                    .iter()
                    .filter(|(_, st)| st.rbytes > 0 || st.wbytes > 0 || st.rios > 0 || st.wios > 0)
                    .map(|(dev, &st)| {
                        let key = parse_io_dev(dev).unwrap_or((u32::MAX, u32::MAX));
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
            "cpu.max" => match &info.cpu_max {
                Some(v) => format!("{v}\n"),
                None => "max 100000\n".into(),
            },
            "cpu.stat" => format!(
                "usage_usec {}\nuser_usec {}\nsystem_usec {}\nnr_periods {}\nnr_throttled {}\nthrottled_usec {}\n",
                info.cpu_stat.usage_usec,
                info.cpu_stat.user_usec,
                info.cpu_stat.system_usec,
                info.cpu_stat.nr_periods,
                info.cpu_stat.nr_throttled,
                info.cpu_stat.throttled_usec,
            ),
            "cpu.weight" => format!("{}\n", info.cpu_weight),
            "devices.list" => {
                let mut out = String::new();
                for r in &info.devices_allow {
                    out.push_str(&format!("allow {r}\n"));
                }
                for r in &info.devices_deny {
                    out.push_str(&format!("deny {r}\n"));
                }
                out
            }
            "cgroup.kill" | "devices.allow" | "devices.deny" => return Err(Errno::EACCES),
            _ => return Err(Errno::ENOENT),
        };
        Ok(s.into_bytes())
    }

    fn meta_for_key(&self, key: &CgroupNodeKey) -> Result<Metadata> {
        match key {
            CgroupNodeKey::Dir(path) => {
                let info = self.bridge.stat_cgroup(path)?;
                Ok(Metadata {
                    file_type: FileType::Dir,
                    mode: 0o755,
                    nlink: 2,
                    uid: info.owner_uid,
                    gid: info.owner_gid,
                    size: 0,
                    atime: self.mounted_at,
                    mtime: self.mounted_at,
                    ctime: self.mounted_at,
                    rdev: None,
                    acl: false,
                })
            }
            CgroupNodeKey::Control { cg_path, file } => {
                let info = self.bridge.stat_cgroup(cg_path)?;
                let spec = find_control(cg_path == "/", file).ok_or(Errno::ENOENT)?;
                Ok(Metadata {
                    file_type: FileType::File,
                    mode: control_mode(spec.access),
                    nlink: 1,
                    uid: info.owner_uid,
                    gid: info.owner_gid,
                    size: 0,
                    atime: self.mounted_at,
                    mtime: self.mounted_at,
                    ctime: self.mounted_at,
                    rdev: None,
                    acl: false,
                })
            }
        }
    }

    fn lookup_child(&self, dir_path: &str, name: &str) -> Result<Entry> {
        check_component(name)?;
        let _ = self.bridge.stat_cgroup(dir_path)?;
        if find_control(dir_path == "/", name).is_some() {
            let key = CgroupNodeKey::Control {
                cg_path: dir_path.to_string(),
                file: name.to_string(),
            };
            let meta = self.meta_for_key(&key)?;
            let ino = self.nodes.borrow_mut().intern(key);
            return Ok(Entry {
                handle: self.handle_for(ino),
                metadata: meta,
            });
        }
        let child_path = join_cgroup_path(dir_path, name);
        let key = CgroupNodeKey::Dir(child_path);
        let meta = self.meta_for_key(&key)?;
        let ino = self.nodes.borrow_mut().intern(key);
        Ok(Entry {
            handle: self.handle_for(ino),
            metadata: meta,
        })
    }
}

impl Filesystem for CgroupFs {
    fn id(&self) -> &FsId {
        &self.id
    }

    fn capabilities(&self) -> FsCapabilities {
        profiles::CGROUP2
    }

    fn root(&self) -> Handle {
        self.handle_for(ROOT_INO)
    }

    fn lookup<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            let CgroupNodeKey::Dir(dir_path) = self.check_handle(dir)? else {
                return Err(Errno::ENOTDIR);
            };
            self.lookup_child(&dir_path, name)
        })
    }

    fn walk<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            for name in names {
                check_component(name)?;
            }
            let CgroupNodeKey::Dir(mut cur_path) = self.check_handle(dir)? else {
                return Err(Errno::ENOTDIR);
            };
            let _ = self.bridge.stat_cgroup(&cur_path)?;
            let mut entries = Vec::new();
            for (idx, name) in names.iter().enumerate() {
                match self.lookup_child(&cur_path, name) {
                    Ok(entry) => {
                        let is_dir = entry.metadata.is_dir();
                        entries.push(entry);
                        if !is_dir {
                            if idx + 1 < names.len() {
                                return Ok(Walked {
                                    entries,
                                    stop: Some(Stop::NotDirectory(idx)),
                                });
                            }
                            return Ok(Walked {
                                entries,
                                stop: None,
                            });
                        }
                        cur_path = join_cgroup_path(&cur_path, name);
                    }
                    Err(Errno::ENOENT) => {
                        return Ok(Walked {
                            entries,
                            stop: Some(Stop::Missing(idx)),
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(Walked {
                entries,
                stop: None,
            })
        })
    }

    fn parent<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async move {
            match self.check_handle(dir)? {
                CgroupNodeKey::Dir(path) => {
                    let Some(parent_path) = parent_cgroup_path(&path) else {
                        return Ok(None);
                    };
                    let leaf = path
                        .rsplit_once('/')
                        .map(|(_, n)| n.to_string())
                        .unwrap_or_default();
                    let pkey = CgroupNodeKey::Dir(parent_path.to_string());
                    let meta = self.meta_for_key(&pkey)?;
                    let ino = self.nodes.borrow_mut().intern(pkey);
                    Ok(Some((
                        Entry {
                            handle: self.handle_for(ino),
                            metadata: meta,
                        },
                        leaf,
                    )))
                }
                CgroupNodeKey::Control { cg_path, file } => {
                    let pkey = CgroupNodeKey::Dir(cg_path);
                    let meta = self.meta_for_key(&pkey)?;
                    let ino = self.nodes.borrow_mut().intern(pkey);
                    Ok(Some((
                        Entry {
                            handle: self.handle_for(ino),
                            metadata: meta,
                        },
                        file,
                    )))
                }
            }
        })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let key = self.check_handle(handle)?;
            self.meta_for_key(&key)
        })
    }

    fn setattr<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let key = self.check_handle(handle)?;
            let meta = self.meta_for_key(&key)?;
            if *attr == SetAttr::default() {
                return Ok(meta);
            }
            if let CgroupNodeKey::Dir(ref dir_path) = key
                && (attr.uid.is_some() || attr.gid.is_some())
                && attr.mode.is_none()
                && attr.size.is_none()
                && attr.atime == abi::Time::Omit
                && attr.mtime == abi::Time::Omit
            {
                self.bridge.chown_cgroup(cred, dir_path, attr.uid, attr.gid)?;
                return self.meta_for_key(&key);
            }
            Err(Errno::EPERM)
        })
    }

    fn read_dir<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            let CgroupNodeKey::Dir(dir_path) = self.check_handle(dir)? else {
                return Err(Errno::ENOTDIR);
            };
            let _ = self.bridge.stat_cgroup(&dir_path)?;
            let is_root = dir_path == "/";
            let mut out = Vec::new();
            for ctrl in CONTROLS {
                if ctrl.non_root_only && is_root {
                    continue;
                }
                let key = CgroupNodeKey::Control {
                    cg_path: dir_path.clone(),
                    file: ctrl.name.to_string(),
                };
                let ino = self.nodes.borrow_mut().intern(key);
                out.push(DirEntry {
                    name: ctrl.name.to_string(),
                    node: NodeId {
                        ino,
                        generation: GENERATION,
                    },
                    file_type: FileType::File,
                });
            }
            let mut children = self.bridge.list_children(&dir_path)?;
            children.sort();
            for child in children {
                let key = CgroupNodeKey::Dir(join_cgroup_path(&dir_path, &child));
                let ino = self.nodes.borrow_mut().intern(key);
                out.push(DirEntry {
                    name: child,
                    node: NodeId {
                        ino,
                        generation: GENERATION,
                    },
                    file_type: FileType::Dir,
                });
            }
            Ok(out)
        })
    }

    fn read_link<'a>(&'a self, _cred: &'a Cred, _link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async move {
            check_component(name)?;
            let CgroupNodeKey::Dir(dir_path) = self.check_handle(dir)? else {
                return Err(Errno::ENOTDIR);
            };
            match self.lookup_child(&dir_path, name) {
                Ok(entry) => {
                    if options.is_create_new() {
                        return Err(Errno::EEXIST);
                    }
                    if entry.metadata.is_dir() {
                        return Err(Errno::EISDIR);
                    }
                    let open = self.open(cred, &entry.handle, options).await?;
                    Ok((entry, open))
                }
                Err(Errno::ENOENT) => Err(Errno::EPERM),
                Err(e) => Err(e),
            }
        })
    }

    fn mkdir<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        _mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            check_component(name)?;
            let CgroupNodeKey::Dir(dir_path) = self.check_handle(dir)? else {
                return Err(Errno::ENOTDIR);
            };
            if find_control(dir_path == "/", name).is_some() {
                return Err(Errno::EEXIST);
            }
            let child_path = join_cgroup_path(&dir_path, name);
            self.bridge.create_cgroup(cred, &child_path)?;
            let key = CgroupNodeKey::Dir(child_path);
            let meta = self.meta_for_key(&key)?;
            let ino = self.nodes.borrow_mut().intern(key);
            Ok(Entry {
                handle: self.handle_for(ino),
                metadata: meta,
            })
        })
    }

    fn mknod<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
        _rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn symlink<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn link<'a>(
        &'a self,
        _cred: &'a Cred,
        _target: &'a Handle,
        _dir: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn unlink<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn rmdir<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            check_component(name)?;
            let CgroupNodeKey::Dir(dir_path) = self.check_handle(dir)? else {
                return Err(Errno::ENOTDIR);
            };
            if find_control(dir_path == "/", name).is_some() {
                return Err(Errno::ENOTDIR);
            }
            let child_path = join_cgroup_path(&dir_path, name);
            self.bridge.remove_cgroup(cred, &child_path)?;
            self.nodes.borrow_mut().remove_cgroup(&child_path);
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        _cred: &'a Cred,
        _from_dir: &'a Handle,
        _from: &'a str,
        _to_dir: &'a Handle,
        _to: &'a str,
        _flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn getxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Err(Errno::ENODATA)
        })
    }

    fn setxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        _name: &'a str,
        _value: &'a [u8],
        _flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Err(Errno::EOPNOTSUPP)
        })
    }

    fn listxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Ok(Vec::new())
        })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let _ = self.check_handle(handle)?;
            Err(Errno::EOPNOTSUPP)
        })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            Ok(StatFs {
                block_size: 4096,
                blocks: 0,
                blocks_free: 0,
                files: 0,
                files_free: 0,
                name_max: abi::NAME_MAX as u64,
            })
        })
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            let key = self.check_handle(handle)?;
            let access = options.access()?;
            match &key {
                CgroupNodeKey::Dir(path) => {
                    let _ = self.bridge.stat_cgroup(path)?;
                    if access.writes() || options.is_truncate() {
                        return Err(Errno::EISDIR);
                    }
                    let id = self.next_open.get();
                    self.next_open.set(id + 1);
                    self.opens.borrow_mut().insert(
                        id,
                        OpenCgroupFile {
                            key,
                            cred: cred.clone(),
                            snapshot: None,
                        },
                    );
                    Ok(OpenRef {
                        fs: self.id.clone(),
                        id,
                        node: handle.node,
                        access,
                    })
                }
                CgroupNodeKey::Control { cg_path, file } => {
                    let info = self.bridge.stat_cgroup(cg_path)?;
                    let spec = find_control(cg_path == "/", file).ok_or(Errno::ENOENT)?;
                    if access == Access::Exec {
                        return Err(Errno::EACCES);
                    }
                    if access.reads() && spec.access == ControlAccess::WriteOnly {
                        return Err(Errno::EACCES);
                    }
                    if access.writes() || options.is_truncate() {
                        if spec.access == ControlAccess::ReadOnly {
                            return Err(Errno::EACCES);
                        }
                        if cred.identity.id != 0 && cred.identity.id != info.owner_uid {
                            return Err(Errno::EACCES);
                        }
                    }
                    let snapshot = if access.reads() {
                        Some(self.render_control(&info, file)?)
                    } else {
                        None
                    };
                    let id = self.next_open.get();
                    self.next_open.set(id + 1);
                    self.opens.borrow_mut().insert(
                        id,
                        OpenCgroupFile {
                            key,
                            cred: cred.clone(),
                            snapshot,
                        },
                    );
                    Ok(OpenRef {
                        fs: self.id.clone(),
                        id,
                        node: handle.node,
                        access,
                    })
                }
            }
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            let key = self
                .opens
                .borrow()
                .get(&open.id)
                .map(|o| o.key.clone())
                .ok_or(Errno::EBADF)?;
            self.meta_for_key(&key)
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            if !open.access.reads() {
                return Err(Errno::EBADF);
            }
            if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            let (key, cached) = {
                let opens = self.opens.borrow();
                let entry = opens.get(&open.id).ok_or(Errno::EBADF)?;
                (entry.key.clone(), entry.snapshot.clone())
            };
            let CgroupNodeKey::Control { cg_path, file } = key else {
                return Err(Errno::EISDIR);
            };
            let bytes = if offset == 0 || cached.is_none() {
                let info = self.bridge.stat_cgroup(&cg_path)?;
                let fresh = self.render_control(&info, &file)?;
                if let Some(entry) = self.opens.borrow_mut().get_mut(&open.id) {
                    entry.snapshot = Some(fresh.clone());
                }
                fresh
            } else {
                cached.unwrap_or_default()
            };
            if offset >= bytes.len() as u64 {
                return Ok(0);
            }
            let start = offset as usize;
            let n = (bytes.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&bytes[start..start + n]);
            Ok(n)
        })
    }

    fn write_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a [u8],
        at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            if !open.access.writes() {
                return Err(Errno::EBADF);
            }
            let (key, cred) = {
                let opens = self.opens.borrow();
                let entry = opens.get(&open.id).ok_or(Errno::EBADF)?;
                (entry.key.clone(), entry.cred.clone())
            };
            let CgroupNodeKey::Control { cg_path, file } = key else {
                return Err(Errno::EISDIR);
            };
            let offset = match at {
                WriteAt::Offset(o) => o,
                WriteAt::End => 0,
            };
            if buf.is_empty() {
                return Ok(Written { offset, len: 0 });
            }
            let text = std::str::from_utf8(buf).map_err(|_| Errno::EINVAL)?;
            let trimmed = text.trim();
            if file == "cgroup.procs" || file == "cgroup.threads" {
                let pid = trimmed.parse::<u32>().map_err(|_| Errno::EINVAL)?;
                self.bridge.attach_pid(&cred, pid, &cg_path)?;
            } else {
                self.bridge.set_control(&cred, &cg_path, &file, trimmed)?;
            }
            if let Some(entry) = self.opens.borrow_mut().get_mut(&open.id) {
                entry.snapshot = None;
            }
            Ok(Written {
                offset,
                len: buf.len(),
            })
        })
    }

    fn set_len<'a>(&'a self, open: &'a OpenRef, size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            if !open.access.writes() {
                return Err(Errno::EINVAL);
            }
            if size == 0 {
                // Linux cgroupfs treats O_TRUNC / ftruncate(0) on control files as a no-op so
                // shell redirection (`echo 16 > pids.max`) succeeds.
                return Ok(());
            }
            Err(Errno::EINVAL)
        })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs != self.id || !self.opens.borrow().contains_key(&open.id) {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn try_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn unlock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn test_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs == self.id {
                self.opens.borrow_mut().remove(&open.id);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block_on<F: std::future::Future>(fut: F) -> F::Output {
        use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
        fn noop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
        let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("CgroupFs futures must resolve synchronously"),
        }
    }

    #[test]
    fn setattr_updates_uid_and_gid_on_directory_and_controls() {
        let bridge = Rc::new(InMemoryCgroupBridge::new());
        let fs = CgroupFs::new(FsId("cgroup2".into()), Timespec::default(), bridge);
        let root = Cred::root();
        let alice = Cred::new(os_core::permissions::Identity {
            id: 60001,
            group: 60001,
            groups: BTreeSet::from([60001]),
        });

        let user_dir = block_on(fs.lookup(&root, &fs.root(), "user")).unwrap();
        let sub = block_on(fs.mkdir(&root, &user_dir.handle, "delegated", 0o755)).unwrap();
        assert_eq!(sub.metadata.uid, 0);
        assert_eq!(sub.metadata.gid, 0);

        // Non-root chown fails closed with EPERM.
        let err = block_on(fs.setattr(
            &alice,
            &sub.handle,
            &SetAttr {
                uid: Some(60001),
                gid: Some(60001),
                ..Default::default()
            },
        ))
        .unwrap_err();
        assert_eq!(err, Errno::EPERM);

        // Root chown updates both uid and gid, visible on dir and its control files.
        let updated = block_on(fs.setattr(
            &root,
            &sub.handle,
            &SetAttr {
                uid: Some(60001),
                gid: Some(60002),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(updated.uid, 60001);
        assert_eq!(updated.gid, 60002);

        let procs = block_on(fs.lookup(&root, &sub.handle, "cgroup.procs")).unwrap();
        assert_eq!(procs.metadata.uid, 60001);
        assert_eq!(procs.metadata.gid, 60002);

        // gid-only chgrp preserves uid and updates gid.
        let chgrped = block_on(fs.setattr(
            &root,
            &sub.handle,
            &SetAttr {
                gid: Some(60003),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(chgrped.uid, 60001);
        assert_eq!(chgrped.gid, 60003);
    }
}
