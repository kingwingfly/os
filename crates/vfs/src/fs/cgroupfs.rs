//! `/sys/fs/cgroup` cgroup v2 virtual filesystem (`cgroup2` fstype, `CGROUP2_SUPER_MAGIC`).
//!
//! Exposes the portable cgroup v2 hierarchy (`crates/kernel/src/local_cgroups.rs`) through the
//! standard Linux filesystem interface:
//! - `mkdir` / `rmdir` create and remove sub-cgroups with owner delegation checks
//! - `cgroup.controllers`, `cgroup.subtree_control`, `cgroup.procs`, `cgroup.threads`,
//!   `cgroup.events`, `cgroup.stat`, `cgroup.kill` (non-root), `cgroup.freeze` (non-root)
//! - `pids.current`, `pids.max`, `memory.current`, `memory.max`, `io.max`, `cpu.max`,
//!   `cpu.weight`, `devices.allow`, `devices.deny`, `devices.list`

use crate::{
    Access, BoxFuture, Conflict, Cred, DirEntry, Entry, FILE_MAX, FileType, Filesystem, FsId,
    Handle, LockFamily, LockKind, LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags,
    Result, SetAttr, StatFs, Stop, Timespec, Walked, WriteAt, Written, XattrFlags, check_component,
    profiles,
};
use abi::Errno;
use abi::contract::FsCapabilities;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

const GENERATION: u64 = 1;
const ROOT_INO: u64 = 1;

/// Live metadata snapshot of one cgroup v2 directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupDirInfo {
    /// Canonical cgroup path (`"/"`, `"/user"`, `"/user/work"`, ...).
    pub path: String,
    pub owner_uid: u32,
    pub controllers: String,
    pub pids_current: u64,
    pub pids_max: Option<u32>,
    pub memory_current: u64,
    pub memory_max: Option<u64>,
    pub io_max: Option<String>,
    pub cpu_max: Option<String>,
    pub cpu_weight: u32,
    pub frozen: bool,
    pub devices_allow: Vec<String>,
    pub devices_deny: Vec<String>,
    pub direct_pids: Vec<u32>,
    pub subtree_populated: bool,
}

/// Bridge connecting [`CgroupFs`] to the instance's cgroup v2 engine (`LocalProcessTable`).
pub trait CgroupBridge {
    fn stat_cgroup(&self, path: &str) -> Result<CgroupDirInfo>;
    fn list_children(&self, path: &str) -> Result<Vec<String>>;
    fn create_cgroup(&self, cred: &Cred, path: &str) -> Result<()>;
    fn remove_cgroup(&self, cred: &Cred, path: &str) -> Result<()>;
    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> Result<()>;
    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> Result<()>;
}

/// Standalone in-memory [`CgroupBridge`] used by [`crate::DefaultFilesystemFactory`] when no
/// `LocalProcessTable` bridge is attached.
pub struct InMemoryCgroupBridge {
    groups: RefCell<BTreeMap<String, CgroupDirInfo>>,
}

impl Default for InMemoryCgroupBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryCgroupBridge {
    pub fn new() -> Self {
        let mut map = BTreeMap::new();
        for p in ["/", "/init", "/user", "/system", "/cluster"] {
            map.insert(
                p.to_string(),
                CgroupDirInfo {
                    path: p.to_string(),
                    owner_uid: 0,
                    controllers: "pids memory io devices".into(),
                    pids_current: 0,
                    pids_max: None,
                    memory_current: 0,
                    memory_max: None,
                    io_max: None,
                    cpu_max: None,
                    cpu_weight: 100,
                    frozen: false,
                    devices_allow: Vec::new(),
                    devices_deny: Vec::new(),
                    direct_pids: Vec::new(),
                    subtree_populated: false,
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
        self.groups.borrow().get(path).cloned().ok_or(Errno::ENOENT)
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
        let parent_info = groups.get(parent).ok_or(Errno::ENOENT)?;
        if cred.identity.id != 0
            && !(path.starts_with("/user/")
                && (parent == "/user" || parent_info.owner_uid == cred.identity.id))
        {
            return Err(Errno::EACCES);
        }
        groups.insert(
            path.to_string(),
            CgroupDirInfo {
                path: path.to_string(),
                owner_uid: cred.identity.id,
                controllers: "pids memory io devices".into(),
                pids_current: 0,
                pids_max: None,
                memory_current: 0,
                memory_max: None,
                io_max: None,
                cpu_max: None,
                cpu_weight: 100,
                frozen: false,
                devices_allow: Vec::new(),
                devices_deny: Vec::new(),
                direct_pids: Vec::new(),
                subtree_populated: false,
            },
        );
        Ok(())
    }

    fn remove_cgroup(&self, cred: &Cred, path: &str) -> Result<()> {
        if matches!(path, "/" | "/init" | "/user" | "/system" | "/cluster") {
            return Err(Errno::EBUSY);
        }
        let mut groups = self.groups.borrow_mut();
        let info = groups.get(path).ok_or(Errno::ENOENT)?;
        if cred.identity.id != 0 && info.owner_uid != cred.identity.id {
            return Err(Errno::EACCES);
        }
        let prefix = format!("{path}/");
        if groups.keys().any(|k| k.starts_with(&prefix)) || !info.direct_pids.is_empty() {
            return Err(Errno::EBUSY);
        }
        groups.remove(path);
        Ok(())
    }

    fn set_control(&self, cred: &Cred, path: &str, key: &str, value: &str) -> Result<()> {
        let mut groups = self.groups.borrow_mut();
        let info = groups.get_mut(path).ok_or(Errno::ENOENT)?;
        if cred.identity.id != 0 && info.owner_uid != cred.identity.id {
            return Err(Errno::EACCES);
        }
        match key {
            "pids.max" => {
                if value == "max" {
                    info.pids_max = None;
                } else {
                    info.pids_max = Some(value.parse::<u32>().map_err(|_| Errno::EINVAL)?);
                }
                Ok(())
            }
            "memory.max" => {
                if value == "max" {
                    info.memory_max = None;
                } else {
                    info.memory_max = Some(value.parse::<u64>().map_err(|_| Errno::EINVAL)?);
                }
                Ok(())
            }
            "io.max" => {
                info.io_max = if value.is_empty() || value == "max" {
                    None
                } else {
                    Some(value.to_string())
                };
                Ok(())
            }
            "cpu.max" | "cpu.weight" => Err(Errno::EOPNOTSUPP),
            "cgroup.freeze" => {
                if value == "0" {
                    info.frozen = false;
                    Ok(())
                } else if value == "1" {
                    Err(Errno::EOPNOTSUPP)
                } else {
                    Err(Errno::EINVAL)
                }
            }
            "cgroup.kill" => {
                if value == "1" {
                    Ok(())
                } else {
                    Err(Errno::EINVAL)
                }
            }
            "cgroup.subtree_control" => Ok(()),
            "devices.allow" => {
                info.devices_allow.push(value.to_string());
                Ok(())
            }
            "devices.deny" => {
                info.devices_deny.push(value.to_string());
                Ok(())
            }
            _ => Err(Errno::ENOENT),
        }
    }

    fn attach_pid(&self, cred: &Cred, pid: u32, path: &str) -> Result<()> {
        let mut groups = self.groups.borrow_mut();
        let info = groups.get_mut(path).ok_or(Errno::ENOENT)?;
        if cred.identity.id != 0 && info.owner_uid != cred.identity.id {
            return Err(Errno::EACCES);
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
        name: "memory.current",
        access: ControlAccess::ReadOnly,
        non_root_only: false,
    },
    ControlSpec {
        name: "memory.max",
        access: ControlAccess::ReadWrite,
        non_root_only: false,
    },
    ControlSpec {
        name: "pids.current",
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
            "cgroup.controllers" => format!("{}\n", info.controllers),
            "cgroup.subtree_control" => format!("{}\n", info.controllers),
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
            "cgroup.freeze" => format!("{}\n", if info.frozen { 1 } else { 0 }),
            "cgroup.procs" | "cgroup.threads" => {
                let mut pids = info.direct_pids.clone();
                pids.sort_unstable();
                let mut out = String::new();
                for pid in pids {
                    out.push_str(&format!("{pid}\n"));
                }
                out
            }
            "pids.current" => format!("{}\n", info.pids_current),
            "pids.max" => match info.pids_max {
                Some(n) => format!("{n}\n"),
                None => "max\n".into(),
            },
            "memory.current" => format!("{}\n", info.memory_current),
            "memory.max" => match info.memory_max {
                Some(n) => format!("{n}\n"),
                None => "max\n".into(),
            },
            "io.max" => match &info.io_max {
                Some(v) => format!("{v}\n"),
                None => String::new(),
            },
            "cpu.max" => match &info.cpu_max {
                Some(v) => format!("{v}\n"),
                None => "max 100000\n".into(),
            },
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
                    gid: 0,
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
                    gid: 0,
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
        _cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            let key = self.check_handle(handle)?;
            let meta = self.meta_for_key(&key)?;
            if *attr == SetAttr::default() {
                return Ok(meta);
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
