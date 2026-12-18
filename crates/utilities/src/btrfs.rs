//! `btrfs` — Arch-familiar subvolume & snapshot CLI facade backed by `os-cowfs` subvolumes,
//! persistent `SubvolCatalog` IDs/defaults/RO flags, and Merkle delta `send`/`receive`.
//!
//! Supported commands:
//! - `btrfs subvolume create <PATH>...`
//! - `btrfs subvolume list [-p] [-g] [-o] [-r] [-s] [--json] <PATH>`
//! - `btrfs subvolume delete <PATH>...`
//! - `btrfs subvolume snapshot [-r] <SRC> <DEST>`
//! - `btrfs subvolume set-default <SUBVOLID|NAME> <PATH>`
//! - `btrfs subvolume get-default <PATH>`
//! - `btrfs subvolume show <PATH>`
//! - `btrfs filesystem show [PATH]`
//! - `btrfs filesystem df <PATH>`

use abi::Errno;
use abi::contract::cowfs_ioctl;
use abi::volume::{CowfsInfoResp, CowfsSubvolEntry, CowfsSubvolReq, CowfsSubvolResp};
use serde_json::Value;
use std::io;
use std::path::Path;

const USAGE: &str = "\
Usage:
  btrfs subvolume create <PATH>...
  btrfs subvolume list [-p] [-g] [-o] [-r] [-s] [--json] <PATH>
  btrfs subvolume delete <PATH>...
  btrfs subvolume snapshot [-r] <SOURCE> <DEST>
  btrfs subvolume set-default <SUBVOLID|NAME> <PATH>
  btrfs subvolume get-default <PATH>
  btrfs subvolume show <PATH>
  btrfs filesystem show [PATH]
  btrfs filesystem df [PATH]

Manage os-cowfs subvolumes and snapshots with btrfs-compatible commands.
";

/// Abstraction over `COWFS_IOC_SUBVOL` and `COWFS_IOC_INFO` ioctls so `btrfs` works both in
/// real WASI/native userland and in deterministic integration tests.
pub trait BtrfsBackend {
    fn cowfs_info(&self, path: &str) -> io::Result<CowfsInfoResp>;
    fn cowfs_subvol(&self, path: &str, req: &CowfsSubvolReq) -> io::Result<CowfsSubvolResp>;
}

fn abi_err_io(err: abi::Error) -> io::Error {
    let detail = err
        .detail
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| err.errno.text());
    let kind = match err.errno {
        Errno::EPERM | Errno::EACCES => io::ErrorKind::PermissionDenied,
        Errno::ENOENT => io::ErrorKind::NotFound,
        Errno::EEXIST => io::ErrorKind::AlreadyExists,
        Errno::EINVAL => io::ErrorKind::InvalidInput,
        _ => io::ErrorKind::Other,
    };
    io::Error::new(
        kind,
        os_posix::OsCallError(abi::Error::because(err.errno, detail)),
    )
}

fn errno_io(errno: Errno, detail: &str) -> io::Error {
    abi_err_io(abi::Error::because(errno, detail))
}

fn call_one(call: abi::Call) -> io::Result<Value> {
    let mut reply = os_posix::batch(&[call])?;
    reply
        .results
        .remove(0)
        .into_result()
        .map_err(abi_err_io)
}

pub struct OsBtrfsBackend;

impl OsBtrfsBackend {
    fn ioctl_path(&self, path: &str, request: u32, arg: Value) -> io::Result<Value> {
        let open_val = call_one(abi::Call::Open {
            path: path.to_string(),
            flags: abi::O_RDONLY,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        })?;
        let fd = open_val["fd"]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| errno_io(Errno::EIO, "invalid fd"))?;
        let res = call_one(abi::Call::Ioctl {
            fd: fd.into(),
            request,
            arg,
        });
        let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
        res
    }
}

impl BtrfsBackend for OsBtrfsBackend {
    fn cowfs_info(&self, path: &str) -> io::Result<CowfsInfoResp> {
        let val = self.ioctl_path(path, cowfs_ioctl::COWFS_IOC_INFO, Value::Null)?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }

    fn cowfs_subvol(&self, path: &str, req: &CowfsSubvolReq) -> io::Result<CowfsSubvolResp> {
        let arg = serde_json::to_value(req).map_err(|e| errno_io(Errno::EINVAL, &e.to_string()))?;
        let val = self.ioctl_path(path, cowfs_ioctl::COWFS_IOC_SUBVOL, arg)?;
        serde_json::from_value(val).map_err(|e| errno_io(Errno::EIO, &e.to_string()))
    }
}

/// Split a subvolume path argument like `"/mnt/@home"` into `("/mnt", "@home")`.
/// Handles `"@home"` (parent `"."`), `"/mnt/@"` (`("/mnt", "@")`), and trailing slashes cleanly.
pub fn split_subvol_path(raw: &str) -> Result<(String, String), String> {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(format!("invalid subvolume path '{raw}'"));
    }
    let p = Path::new(trimmed);
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && !s.contains(['/', '\0']))
        .ok_or_else(|| format!("invalid subvolume name in '{raw}'"))?
        .to_string();
    let parent = match p.parent().and_then(|par| par.to_str()) {
        Some("") | None => ".".to_string(),
        Some(par) => par.to_string(),
    };
    Ok((parent, name))
}

fn format_subvol_line(entry: &CowfsSubvolEntry, show_flags: bool) -> String {
    let mut line = format!(
        "ID {} gen {} top level {} path {}",
        entry.id, entry.generation, entry.parent_id, entry.name
    );
    if show_flags {
        if entry.read_only {
            line.push_str(" [ro]");
        }
        if entry.is_default {
            line.push_str(" [default]");
        }
        if let Some(ref src) = entry.snapshot_of {
            line.push_str(&format!(" (snapshot of {src})"));
        }
    }
    line
}

fn format_err(ctx: &str, err: &io::Error) -> String {
    if let Some(errno) = os_posix::errno_of(err) {
        format!("ERROR: {ctx}: {errno:?}: {err}")
    } else {
        format!("ERROR: {ctx}: {err}")
    }
}

pub fn run_with(args: &[String], backend: &impl BtrfsBackend) -> (String, Vec<String>, i32) {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        return (USAGE.to_string(), Vec::new(), 0);
    }

    match args[0].as_str() {
        "subvolume" | "sub" | "su" => run_subvolume(&args[1..], backend),
        "filesystem" | "fi" => run_filesystem(&args[1..], backend),
        other => (
            String::new(),
            vec![format!(
                "btrfs: unknown command group '{other}' (try 'btrfs --help')"
            )],
            2,
        ),
    }
}

fn run_subvolume(args: &[String], backend: &impl BtrfsBackend) -> (String, Vec<String>, i32) {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        return (USAGE.to_string(), Vec::new(), 0);
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    match sub {
        "create" | "c" => {
            let paths: Vec<&String> = rest.iter().filter(|a| !a.starts_with('-')).collect();
            if paths.is_empty() {
                return (
                    String::new(),
                    vec!["btrfs subvolume create: missing destination path".into()],
                    2,
                );
            }
            let mut out = String::new();
            for raw in paths {
                let (parent, name) = match split_subvol_path(raw) {
                    Ok(pair) => pair,
                    Err(e) => return (out, vec![format!("btrfs subvolume create: {e}")], 2),
                };
                if name == "@" {
                    // `@` already exists as the initial subvolume on formatted CowFS volumes;
                    // allow `btrfs subvolume create /mnt/@` to succeed idempotently if `@` is
                    // already present, matching Arch bootstrap ergonomics!
                    if let Ok(list) = backend.cowfs_subvol(&parent, &CowfsSubvolReq::List {})
                        && list.subvols.iter().any(|e| e.name == "@")
                    {
                        out.push_str(&format!("Create subvolume '{parent}/{name}' (already exists)\n"));
                        continue;
                    }
                }
                match backend.cowfs_subvol(&parent, &CowfsSubvolReq::Create { name: name.clone() }) {
                    Ok(_) => out.push_str(&format!("Create subvolume '{parent}/{name}'\n")),
                    Err(e) => return (out, vec![format_err(&format!("cannot create subvolume '{raw}'"), &e)], 1),
                }
            }
            (out, Vec::new(), 0)
        }
        "delete" | "d" => {
            let paths: Vec<&String> = rest.iter().filter(|a| !a.starts_with('-')).collect();
            if paths.is_empty() {
                return (
                    String::new(),
                    vec!["btrfs subvolume delete: missing subvolume path".into()],
                    2,
                );
            }
            let mut out = String::new();
            for raw in paths {
                let (parent, name) = match split_subvol_path(raw) {
                    Ok(pair) => pair,
                    Err(e) => return (out, vec![format!("btrfs subvolume delete: {e}")], 2),
                };
                match backend.cowfs_subvol(&parent, &CowfsSubvolReq::Delete { name: name.clone() }) {
                    Ok(_) => out.push_str(&format!("Delete subvolume '{parent}/{name}'\n")),
                    Err(e) => return (out, vec![format_err(&format!("cannot delete subvolume '{raw}'"), &e)], 1),
                }
            }
            (out, Vec::new(), 0)
        }
        "list" | "l" => {
            let mut json = false;
            let mut ro_only = false;
            let mut snap_only = false;
            let mut target = None;
            for arg in rest {
                match arg.as_str() {
                    "--json" | "-J" => json = true,
                    "-r" => ro_only = true,
                    "-s" => snap_only = true,
                    "-p" | "-g" | "-o" | "-a" | "-u" | "-q" | "-R" | "-t" => {}
                    s if s.starts_with('-') => {
                        return (
                            String::new(),
                            vec![format!("btrfs subvolume list: unsupported option '{s}'")],
                            2,
                        );
                    }
                    p => target = Some(p.to_string()),
                }
            }
            let path = target.unwrap_or_else(|| ".".into());
            let resp = match backend.cowfs_subvol(&path, &CowfsSubvolReq::List {}) {
                Ok(r) => r,
                Err(e) => return (String::new(), vec![format_err(&path, &e)], 1),
            };
            let filtered: Vec<&CowfsSubvolEntry> = resp
                .subvols
                .iter()
                .filter(|e| (!ro_only || e.read_only) && (!snap_only || e.snapshot_of.is_some()))
                .collect();
            if json {
                let s = serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".into()) + "\n";
                return (s, Vec::new(), 0);
            }
            let mut out = String::new();
            for entry in filtered {
                out.push_str(&format_subvol_line(entry, true));
                out.push('\n');
            }
            (out, Vec::new(), 0)
        }
        "snapshot" | "snap" => {
            let mut read_only = false;
            let mut pos = Vec::new();
            for arg in rest {
                match arg.as_str() {
                    "-r" | "--readonly" => read_only = true,
                    s if s.starts_with('-') => {
                        return (
                            String::new(),
                            vec![format!("btrfs subvolume snapshot: unsupported option '{s}'")],
                            2,
                        );
                    }
                    p => pos.push(p),
                }
            }
            if pos.len() != 2 {
                return (
                    String::new(),
                    vec!["btrfs subvolume snapshot: expected <SOURCE> <DEST>".into()],
                    2,
                );
            }
            let src_raw = &pos[0];
            let dst_raw = &pos[1];
            let (dst_parent, dst_name) = match split_subvol_path(dst_raw) {
                Ok(pair) => pair,
                Err(e) => return (String::new(), vec![format!("btrfs subvolume snapshot: {e}")], 2),
            };

            // Determine source subvolume name and enforce same-volume (EXDEV across volumes).
            let dst_info = match backend.cowfs_info(&dst_parent) {
                Ok(i) => i,
                Err(e) => return (String::new(), vec![format_err(&dst_parent, &e)], 1),
            };
            let (src_mount, src_name) = if let Ok(src_info) = backend.cowfs_info(src_raw) {
                // `<SRC>` is directly a mounted subvolume directory (e.g., `/mnt` or `/mnt/home`).
                if src_info.volume != dst_info.volume {
                    let err = errno_io(Errno::EXDEV, "cross-volume snapshot not permitted");
                    return (String::new(), vec![format_err(src_raw, &err)], 1);
                }
                let list = match backend.cowfs_subvol(src_raw, &CowfsSubvolReq::List {}) {
                    Ok(l) => l,
                    Err(e) => return (String::new(), vec![format_err(src_raw, &e)], 1),
                };
                // Prefer authoritative kernel `active_subvol` reported for this mountpoint rather
                // than guessing from the directory basename!
                let resolved_name = if let Some(active) = list.active_subvol {
                    active
                } else {
                    let (_, maybe_name) =
                        split_subvol_path(src_raw).unwrap_or((".".into(), String::new()));
                    if list.subvols.iter().any(|e| e.name == maybe_name) {
                        maybe_name
                    } else {
                        return (
                            String::new(),
                            vec![format!(
                                "ERROR: cannot determine active subvolume for mount '{src_raw}'"
                            )],
                            1,
                        );
                    }
                };
                (src_raw.to_string(), resolved_name)
            } else {
                // `<SRC>` is `<MOUNT>/<SUBVOL_NAME>` (e.g. `/mnt/@` or `/mnt/@home`).
                let (src_parent, sname) = match split_subvol_path(src_raw) {
                    Ok(pair) => pair,
                    Err(e) => {
                        return (String::new(), vec![format!("btrfs subvolume snapshot: {e}")], 2);
                    }
                };
                match backend.cowfs_info(&src_parent) {
                    Ok(src_info) => {
                        if src_info.volume != dst_info.volume {
                            let err = errno_io(Errno::EXDEV, "cross-volume snapshot not permitted");
                            return (String::new(), vec![format_err(src_raw, &err)], 1);
                        }
                    }
                    Err(e) => return (String::new(), vec![format_err(&src_parent, &e)], 1),
                }
                (src_parent, sname)
            };

            let _ = src_mount;
            let req = CowfsSubvolReq::Snapshot {
                source: src_name.clone(),
                dest: dst_name.clone(),
                ro: read_only,
            };
            match backend.cowfs_subvol(&dst_parent, &req) {
                Ok(_) => {
                    let ro_tag = if read_only { "readonly " } else { "" };
                    let out = format!(
                        "Create a {ro_tag}snapshot of '{src_raw}' in '{dst_parent}/{dst_name}'\n"
                    );
                    (out, Vec::new(), 0)
                }
                Err(e) => (
                    String::new(),
                    vec![format_err(&format!("cannot snapshot '{src_raw}' -> '{dst_raw}'"), &e)],
                    1,
                ),
            }
        }
        "set-default" => {
            if rest.len() != 2 {
                return (
                    String::new(),
                    vec!["btrfs subvolume set-default: expected <SUBVOLID|NAME> <PATH>".into()],
                    2,
                );
            }
            let sel = &rest[0];
            let path = &rest[1];
            let req = if let Ok(id) = sel.parse::<u64>() {
                CowfsSubvolReq::SetDefault {
                    name: None,
                    id: Some(id),
                }
            } else {
                CowfsSubvolReq::SetDefault {
                    name: Some(sel.clone()),
                    id: None,
                }
            };
            match backend.cowfs_subvol(path, &req) {
                Ok(resp) => {
                    let def_name = resp.default_subvol.unwrap_or_else(|| sel.clone());
                    let def_id = resp.default_subvol_id.unwrap_or(0);
                    let out = format!("Default subvolume set to ID {def_id} ({def_name})\n");
                    (out, Vec::new(), 0)
                }
                Err(e) => (String::new(), vec![format_err(path, &e)], 1),
            }
        }
        "get-default" => {
            let path = rest.first().map(String::as_str).unwrap_or(".");
            match backend.cowfs_subvol(path, &CowfsSubvolReq::GetDefault {}) {
                Ok(resp) => {
                    let matched = resp.subvols.iter().find(|e| {
                        e.is_default
                            || resp.default_subvol_id == Some(e.id)
                            || resp.default_subvol.as_deref() == Some(e.name.as_str())
                    });
                    if let Some(entry) = matched {
                        (format!("{}\n", format_subvol_line(entry, false)), Vec::new(), 0)
                    } else {
                        let id = resp.default_subvol_id.unwrap_or(256);
                        let name = resp.default_subvol.unwrap_or_else(|| "@".into());
                        (
                            format!("ID {id} gen 1 top level 5 path {name}\n"),
                            Vec::new(),
                            0,
                        )
                    }
                }
                Err(e) => (String::new(), vec![format_err(path, &e)], 1),
            }
        }
        "show" => {
            let raw = rest.first().map(String::as_str).unwrap_or(".");
            let (mount_path, name) = if backend.cowfs_info(raw).is_ok() {
                let list = backend.cowfs_subvol(raw, &CowfsSubvolReq::List {}).ok();
                let target = list
                    .as_ref()
                    .and_then(|r| r.active_subvol.clone().or_else(|| r.default_subvol.clone()))
                    .unwrap_or_else(|| "@".to_string());
                (raw.to_string(), target)
            } else {
                match split_subvol_path(raw) {
                    Ok((par, name)) => (par, name),
                    Err(e) => return (String::new(), vec![format!("btrfs subvolume show: {e}")], 2),
                }
            };
            let resp = match backend.cowfs_subvol(&mount_path, &CowfsSubvolReq::Show { name }) {
                Ok(r) => r,
                Err(e) => return (String::new(), vec![format_err(raw, &e)], 1),
            };
            let mut out = String::new();
            if let Some(entry) = resp.subvols.first() {
                out.push_str(&format!("{}\n", entry.name));
                out.push_str(&format!("\tName: \t\t\t{}\n", entry.name));
                out.push_str(&format!("\tUUID: \t\t\t{}\n", resp.volume));
                out.push_str(&format!("\tSubvolume ID: \t\t{}\n", entry.id));
                out.push_str(&format!("\tParent ID: \t\t{}\n", entry.parent_id));
                out.push_str(&format!("\tGeneration: \t\t{}\n", entry.generation));
                out.push_str(&format!(
                    "\tFlags: \t\t\t{}\n",
                    if entry.read_only { "readonly" } else { "-" }
                ));
                if let Some(ref src) = entry.snapshot_of {
                    out.push_str(&format!("\tSnapshot of: \t\t{src}\n"));
                }
                if entry.is_default {
                    out.push_str("\tDefault: \t\tyes\n");
                }
            }
            (out, Vec::new(), 0)
        }
        other => (
            String::new(),
            vec![format!(
                "btrfs subvolume: unknown subcommand '{other}' (expected create|list|delete|snapshot|set-default|get-default|show)"
            )],
            2,
        ),
    }
}

fn run_filesystem(args: &[String], backend: &impl BtrfsBackend) -> (String, Vec<String>, i32) {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        return (USAGE.to_string(), Vec::new(), 0);
    }
    match args[0].as_str() {
        "show" => {
            let path = args.get(1).map(String::as_str).unwrap_or("/");
            let info = match backend.cowfs_info(path) {
                Ok(i) => i,
                Err(e) => return (String::new(), vec![format_err(path, &e)], 1),
            };
            let out = format!(
                "Label: none  uuid: {}\n\tFormat: os-cowfs v{}  incarnation {}  epoch {}\n\tRoot digest: {}\n",
                info.volume,
                info.format_version,
                info.incarnation,
                info.epoch,
                &info.root[..info.root.len().min(16)]
            );
            (out, Vec::new(), 0)
        }
        "df" => {
            let path = args.get(1).map(String::as_str).unwrap_or("/");
            let info = match backend.cowfs_info(path) {
                Ok(i) => i,
                Err(e) => return (String::new(), vec![format_err(path, &e)], 1),
            };
            let out = format!(
                "Data, os-cowfs: volume={}, epoch={}, format=v{}\n",
                info.volume, info.epoch, info.format_version
            );
            (out, Vec::new(), 0)
        }
        other => (
            String::new(),
            vec![format!("btrfs filesystem: unknown subcommand '{other}'")],
            2,
        ),
    }
}

pub fn run(args: &[String]) -> i32 {
    let (out, errs, code) = run_with(args, &OsBtrfsBackend);
    if !out.is_empty() {
        print!("{out}");
    }
    for err in errs {
        eprintln!("{err}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::contract::{Durability, WriterModel};
    use std::cell::RefCell;

    struct MockBtrfs {
        volume: String,
        entries: RefCell<Vec<CowfsSubvolEntry>>,
        default_id: RefCell<u64>,
        next_id: RefCell<u64>,
    }

    impl MockBtrfs {
        fn new() -> Self {
            Self {
                volume: "vol-mock-btrfs".into(),
                entries: RefCell::new(vec![CowfsSubvolEntry {
                    name: "@".into(),
                    root: "aa".repeat(48),
                    id: 256,
                    parent_id: 5,
                    generation: 1,
                    read_only: false,
                    snapshot_of: None,
                    is_default: true,
                }]),
                default_id: RefCell::new(256),
                next_id: RefCell::new(257),
            }
        }
    }

    impl BtrfsBackend for MockBtrfs {
        fn cowfs_info(&self, path: &str) -> io::Result<CowfsInfoResp> {
            if path == "/other" {
                return Ok(CowfsInfoResp {
                    snapshot: None,
                    format_version: 2,
                    volume: "vol-other".into(),
                    root: "bb".repeat(48),
                    incarnation: 1,
                    fence: 1,
                    epoch: 1,
                    writer_model: WriterModel::Local,
                    durability: Durability::TreeCommit,
                    read_only: false,
                    parent_volume: None,
                });
            }
            if path != "/mnt" && path != "/mnt/home" {
                return Err(errno_io(Errno::ENOENT, "not mount"));
            }
            Ok(CowfsInfoResp {
                snapshot: None,
                format_version: 2,
                volume: self.volume.clone(),
                root: "aa".repeat(48),
                incarnation: 1,
                fence: 1,
                epoch: 2,
                writer_model: WriterModel::Local,
                durability: Durability::TreeCommit,
                read_only: false,
                parent_volume: None,
            })
        }

        fn cowfs_subvol(&self, path: &str, req: &CowfsSubvolReq) -> io::Result<CowfsSubvolResp> {
            let active_for_path = if path == "/mnt/home" { "@home" } else { "@" };
            let mut entries = self.entries.borrow_mut();
            let mut def_id = self.default_id.borrow_mut();
            let mut next = self.next_id.borrow_mut();
            match req {
                CowfsSubvolReq::List {} => {}
                CowfsSubvolReq::Create { name } => {
                    if entries.iter().any(|e| e.name == *name) {
                        return Err(errno_io(Errno::EEXIST, "exists"));
                    }
                    let id = *next;
                    *next += 1;
                    entries.push(CowfsSubvolEntry {
                        name: name.clone(),
                        root: "cc".repeat(48),
                        id,
                        parent_id: 5,
                        generation: 2,
                        read_only: false,
                        snapshot_of: None,
                        is_default: false,
                    });
                }
                CowfsSubvolReq::Delete { name } => {
                    if name == "@" {
                        return Err(errno_io(Errno::EBUSY, "cannot delete @"));
                    }
                    let pos = entries
                        .iter()
                        .position(|e| e.name == *name)
                        .ok_or_else(|| errno_io(Errno::ENOENT, "missing"))?;
                    if entries[pos].id == *def_id {
                        return Err(errno_io(Errno::EBUSY, "default"));
                    }
                    entries.remove(pos);
                }
                CowfsSubvolReq::Snapshot { source, dest, ro } => {
                    if !entries.iter().any(|e| e.name == *source) {
                        return Err(errno_io(Errno::ENOENT, "missing source"));
                    }
                    let id = *next;
                    *next += 1;
                    entries.push(CowfsSubvolEntry {
                        name: dest.clone(),
                        root: "dd".repeat(48),
                        id,
                        parent_id: 5,
                        generation: 3,
                        read_only: *ro,
                        snapshot_of: Some(source.clone()),
                        is_default: false,
                    });
                }
                CowfsSubvolReq::SetDefault { name, id } => {
                    let target = if let Some(n) = name {
                        entries.iter().find(|e| e.name == *n).map(|e| e.id)
                    } else if let Some(i) = id {
                        entries.iter().find(|e| e.id == *i).map(|e| e.id)
                    } else {
                        None
                    }
                    .ok_or_else(|| errno_io(Errno::ENOENT, "missing"))?;
                    *def_id = target;
                    for e in entries.iter_mut() {
                        e.is_default = e.id == target;
                    }
                }
                CowfsSubvolReq::GetDefault {} => {
                    // Return the FULL catalog (matching production kernel `cowfs_ioctl_mounted`!)
                    // so `get-default` is verified to pick `is_default` rather than `subvols[0]`!
                    let def_name = entries.iter().find(|e| e.id == *def_id).map(|e| e.name.clone());
                    return Ok(CowfsSubvolResp {
                        volume: self.volume.clone(),
                        active_subvol: Some(active_for_path.to_string()),
                        default_subvol: def_name,
                        default_subvol_id: Some(*def_id),
                        subvols: entries.clone(),
                    });
                }
                CowfsSubvolReq::Show { name } => {
                    let found = entries
                        .iter()
                        .find(|e| e.name == *name)
                        .cloned()
                        .ok_or_else(|| errno_io(Errno::ENOENT, "missing"))?;
                    return Ok(CowfsSubvolResp {
                        volume: self.volume.clone(),
                        active_subvol: Some(active_for_path.to_string()),
                        default_subvol: None,
                        default_subvol_id: Some(*def_id),
                        subvols: vec![found],
                    });
                }
            }
            let def_name = entries
                .iter()
                .find(|e| e.id == *def_id)
                .map(|e| e.name.clone());
            Ok(CowfsSubvolResp {
                volume: self.volume.clone(),
                active_subvol: Some(active_for_path.to_string()),
                default_subvol: def_name,
                default_subvol_id: Some(*def_id),
                subvols: entries.clone(),
            })
        }
    }

    #[test]
    fn btrfs_subvolume_cli_workflow_and_exdev_guard() {
        let mock = MockBtrfs::new();

        let (out, errs, code) = run_with(
            &[
                "subvolume".into(),
                "create".into(),
                "/mnt/@home".into(),
                "/mnt/@var".into(),
            ],
            &mock,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("@home") && out.contains("@var"));

        let (out, errs, code) = run_with(
            &[
                "subvolume".into(),
                "snapshot".into(),
                "-r".into(),
                "/mnt/@".into(),
                "/mnt/@snap-1".into(),
            ],
            &mock,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("readonly snapshot"));

        // Cross-volume snapshot must fail with EXDEV!
        let (_, errs, code) = run_with(
            &[
                "subvolume".into(),
                "snapshot".into(),
                "/other".into(),
                "/mnt/@xdev".into(),
            ],
            &mock,
        );
        assert_eq!(code, 1);
        assert!(errs[0].contains("EXDEV"));

        let (out, errs, code) = run_with(
            &[
                "subvolume".into(),
                "set-default".into(),
                "257".into(),
                "/mnt".into(),
            ],
            &mock,
        );
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("@home"));

        let (out, _, code) = run_with(&["subvolume".into(), "get-default".into(), "/mnt".into()], &mock);
        assert_eq!(code, 0);
        assert!(out.contains("ID 257") && out.contains("path @home"));

        let (out, _, code) = run_with(&["subvolume".into(), "list".into(), "/mnt".into()], &mock);
        assert_eq!(code, 0);
        assert!(out.contains("@snap-1") && out.contains("[ro]"));

        // Snapshotting mounted `/mnt/home` (which is `@home`) MUST snapshot `@home`, NOT `@`!
        let (hsnap_out, hsnap_errs, hsnap_code) = run_with(
            &[
                "subvolume".into(),
                "snapshot".into(),
                "-r".into(),
                "/mnt/home".into(),
                "/mnt/@home-snap".into(),
            ],
            &mock,
        );
        assert_eq!(hsnap_code, 0, "errs={hsnap_errs:?}");
        assert!(hsnap_out.contains("@home-snap"));
        let list_after = mock.entries.borrow();
        let hsnap = list_after.iter().find(|e| e.name == "@home-snap").unwrap();
        assert_eq!(hsnap.snapshot_of.as_deref(), Some("@home"));
    }
}
