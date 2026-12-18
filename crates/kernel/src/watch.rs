//! Portable instance-local inotify watch table (`LocalWatchTable`) for `/sys/fs/cgroup`
//! (`cgroup.events`, `memory.events`, `pids.events`) and local filesystem notifications.
//!
//! Zero DOM / zero `wasm-bindgen` dependencies so native `os-native` and browser `client-kernel`
//! deliver identical `IN_MODIFY` / `IN_DELETE_SELF` / `IN_IGNORED` / `IN_Q_OVERFLOW` semantics.

use abi::{Errno, Error};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Standard Linux `inotify(7)` event mask bits.
pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_Q_OVERFLOW: u32 = 0x0000_4000;
pub const IN_IGNORED: u32 = 0x0000_8000;

/// Maximum active local watches per process.
pub const MAX_WATCHES_PER_PID: usize = 256;
/// Maximum queued watch events per process before emitting `IN_Q_OVERFLOW`.
pub const MAX_WATCH_EVENTS_PER_PID: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WatchEntry {
    wd: i32,
    path: String,
    mask: u32,
}

#[derive(Clone, Debug, Default)]
struct PidWatches {
    watches: BTreeMap<i32, WatchEntry>,
    queue: VecDeque<WatchEvent>,
    overflowed: bool,
}

impl PidWatches {
    fn push_event(&mut self, ev: WatchEvent) {
        // Coalesce identical duplicate events already pending for the same watch descriptor.
        if self.queue.iter().rev().find(|e| e.wd == ev.wd) == Some(&ev) {
            return;
        }
        if self.queue.len() >= MAX_WATCH_EVENTS_PER_PID {
            if !self.overflowed {
                self.overflowed = true;
                self.queue.push_back(WatchEvent {
                    wd: -1,
                    mask: IN_Q_OVERFLOW,
                    cookie: 0,
                    name: String::new(),
                });
            }
            return;
        }
        self.queue.push_back(ev);
    }
}

fn canonical_watch_path(raw: &str) -> Result<String, Error> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err(Errno::EINVAL.into());
    }
    if trimmed == "/" {
        return Ok("/".to_string());
    }
    let clean = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(clean.to_string())
    }
}

/// Convert a cgroup path (e.g. `"/"` or `"/user/work"`) and optional control file name into its
/// canonical `/sys/fs/cgroup/...` path.
pub fn cgroup_fs_path(cgroup_path: &str, file: Option<&str>) -> String {
    let base = if cgroup_path == "/" || cgroup_path.is_empty() {
        "/sys/fs/cgroup".to_string()
    } else {
        format!("/sys/fs/cgroup{}", cgroup_path.trim_end_matches('/'))
    };
    match file {
        Some(f) if !f.is_empty() => format!("{base}/{f}"),
        _ => base,
    }
}

/// Instance-local inotify watch table.
#[derive(Clone, Debug, Default)]
pub struct LocalWatchTable {
    next_wd: i32,
    by_pid: BTreeMap<u32, PidWatches>,
}

impl LocalWatchTable {
    pub fn new() -> Self {
        Self {
            next_wd: 1,
            by_pid: BTreeMap::new(),
        }
    }

    /// Add or update a watch on `path` for `pid`, returning the watch descriptor (`wd >= 1`).
    pub fn add_watch(&mut self, pid: u32, path: &str, mask: u32) -> Result<i32, Error> {
        if mask == 0 {
            return Err(Errno::EINVAL.into());
        }
        let norm = canonical_watch_path(path)?;
        let slot = self.by_pid.entry(pid).or_default();
        if let Some(existing) = slot.watches.values_mut().find(|w| w.path == norm) {
            existing.mask = mask;
            return Ok(existing.wd);
        }
        if slot.watches.len() >= MAX_WATCHES_PER_PID {
            return Err(Errno::ENOSPC.into());
        }
        let wd = self.next_wd.max(1);
        self.next_wd = wd.checked_add(1).unwrap_or(1);
        slot.watches.insert(
            wd,
            WatchEntry {
                wd,
                path: norm,
                mask,
            },
        );
        Ok(wd)
    }

    /// Remove an existing watch descriptor for `pid`, queueing `IN_IGNORED`.
    pub fn rm_watch(&mut self, pid: u32, wd: i32) -> Result<(), Error> {
        let slot = self.by_pid.get_mut(&pid).ok_or(Errno::EINVAL)?;
        if slot.watches.remove(&wd).is_none() {
            return Err(Errno::EINVAL.into());
        }
        slot.push_event(WatchEvent {
            wd,
            mask: IN_IGNORED,
            cookie: 0,
            name: String::new(),
        });
        Ok(())
    }

    /// Deliver an event for a cgroup control file (e.g. `cgroup.events`, `memory.events`,
    /// `pids.events`) or cgroup directory (`file == None`).
    pub fn notify_cgroup_event(&mut self, cgroup_path: &str, file: Option<&str>, mask: u32) {
        let dir_path = cgroup_fs_path(cgroup_path, None);
        let file_path = file.map(|f| cgroup_fs_path(cgroup_path, Some(f)));
        let remove_self = (mask & IN_DELETE_SELF) != 0 && file.is_none();

        for slot in self.by_pid.values_mut() {
            let mut to_remove = Vec::new();
            let mut events = Vec::new();
            for entry in slot.watches.values() {
                if let Some(ref fpath) = file_path {
                    if entry.path == *fpath && (entry.mask & mask) != 0 {
                        events.push(WatchEvent {
                            wd: entry.wd,
                            mask,
                            cookie: 0,
                            name: String::new(),
                        });
                    } else if entry.path == dir_path && (entry.mask & mask) != 0 {
                        events.push(WatchEvent {
                            wd: entry.wd,
                            mask,
                            cookie: 0,
                            name: file.unwrap_or_default().to_string(),
                        });
                    }
                } else if remove_self
                    && (entry.path == dir_path
                        || entry.path.starts_with(&format!("{dir_path}/")))
                {
                    if (entry.mask & IN_DELETE_SELF) != 0 {
                        events.push(WatchEvent {
                            wd: entry.wd,
                            mask: IN_DELETE_SELF,
                            cookie: 0,
                            name: String::new(),
                        });
                    }
                    events.push(WatchEvent {
                        wd: entry.wd,
                        mask: IN_IGNORED,
                        cookie: 0,
                        name: String::new(),
                    });
                    to_remove.push(entry.wd);
                } else if entry.path == dir_path && (entry.mask & mask) != 0 {
                    events.push(WatchEvent {
                        wd: entry.wd,
                        mask,
                        cookie: 0,
                        name: String::new(),
                    });
                }
            }
            for wd in to_remove {
                slot.watches.remove(&wd);
            }
            for ev in events {
                slot.push_event(ev);
            }
        }
    }

    pub fn has_events(&self, pid: u32) -> bool {
        self.by_pid
            .get(&pid)
            .is_some_and(|slot| !slot.queue.is_empty())
    }

    pub fn drain_events(&mut self, pid: u32) -> Vec<WatchEvent> {
        let Some(slot) = self.by_pid.get_mut(&pid) else {
            return Vec::new();
        };
        slot.overflowed = false;
        slot.queue.drain(..).collect()
    }

    pub fn remove_process(&mut self, pid: u32) {
        self.by_pid.remove(&pid);
    }

    pub fn owns_wd(&self, pid: u32, wd: i32) -> bool {
        self.by_pid
            .get(&pid)
            .is_some_and(|slot| slot.watches.contains_key(&wd))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_events_watch_delivers_modify_coalesces_and_emits_ignored_on_rmdir() {
        let mut tbl = LocalWatchTable::new();
        let wd_file = tbl
            .add_watch(10, "/sys/fs/cgroup/user/work/cgroup.events", IN_MODIFY)
            .unwrap();
        let wd_dir = tbl
            .add_watch(
                10,
                "/sys/fs/cgroup/user/work",
                IN_MODIFY | IN_DELETE_SELF,
            )
            .unwrap();

        // Duplicate identical modify coalesces cleanly.
        tbl.notify_cgroup_event("/user/work", Some("cgroup.events"), IN_MODIFY);
        tbl.notify_cgroup_event("/user/work", Some("cgroup.events"), IN_MODIFY);
        let evs = tbl.drain_events(10);
        assert_eq!(evs.len(), 2);
        assert!(evs.iter().any(|e| e.wd == wd_file && e.mask == IN_MODIFY && e.name.is_empty()));
        assert!(evs.iter().any(|e| e.wd == wd_dir && e.mask == IN_MODIFY && e.name == "cgroup.events"));

        // Removing cgroup emits IN_DELETE_SELF + IN_IGNORED and drops watches.
        tbl.notify_cgroup_event("/user/work", None, IN_DELETE_SELF);
        let rem = tbl.drain_events(10);
        assert!(rem.iter().any(|e| e.wd == wd_file && e.mask == IN_IGNORED));
        assert!(rem.iter().any(|e| e.wd == wd_dir && e.mask == IN_DELETE_SELF));
        assert!(rem.iter().any(|e| e.wd == wd_dir && e.mask == IN_IGNORED));
        assert!(!tbl.owns_wd(10, wd_file));
        assert!(!tbl.owns_wd(10, wd_dir));
    }
}
