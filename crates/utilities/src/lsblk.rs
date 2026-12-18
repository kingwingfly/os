//! `lsblk` — list block devices, GPT partitions (`/dev/vdNpM`), and `dm-crypt` mappings in
//! Arch/util-linux tree or JSON format.
//!
//! Reads live topology from `/sys/block`, mountpoints from `/proc/self/mountinfo`, and superblock
//! metadata (`FSTYPE`, `LABEL`, `UUID`, `PARTUUID`, `PARTLABEL`) via `BLK_PROBE` ioctls on
//! `/dev/vdN`, `/dev/vdNpM`, and `/dev/mapper/<name>`.

use abi::contract::cowfs_ioctl;
use abi::volume::BlkProbeResp;
use crate::partition_editor::format_human_size;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;

const USAGE: &str = "\
Usage: lsblk [options] [device...]

List information about all available or specified block devices.

Options:
  -f, --fs             Output info about filesystems (NAME,FSTYPE,LABEL,UUID,PARTUUID,MOUNTPOINTS)
  -J, --json           Use JSON output format
  -o, --output LIST    Comma-separated output columns
  -p, --paths          Print complete device paths in NAME
  -b, --bytes          Print SIZE in bytes rather than human-readable format
  -l, --list           Use flat list output format (no tree drawing)
  -n, --noheadings     Don't print headings
  -r, --raw            Use raw space-separated output format
  -h, --help           Show this help

Columns: NAME, KNAME, PATH, MAJ:MIN, RM, SIZE, RO, TYPE, FSTYPE, LABEL, UUID, PARTUUID, PARTLABEL, MOUNTPOINT, MOUNTPOINTS, PKNAME
";

/// Abstraction over sysfs, procfs mountinfo, and `BLK_PROBE` ioctls so `lsblk` can run both in
/// real WASI/native userland and in deterministic integration tests.
pub trait LsblkBackend {
    fn list_dir(&self, path: &str) -> io::Result<Vec<String>>;
    fn read_text(&self, path: &str) -> io::Result<String>;
    fn read_mountinfo(&self) -> io::Result<String>;
    fn probe_device(&self, dev_path: &str) -> Option<BlkProbeResp>;
}

pub struct OsLsblkBackend;

impl LsblkBackend for OsLsblkBackend {
    fn list_dir(&self, path: &str) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn read_text(&self, path: &str) -> io::Result<String> {
        fs::read_to_string(path)
    }

    fn read_mountinfo(&self) -> io::Result<String> {
        fs::read_to_string("/proc/self/mountinfo")
    }

    fn probe_device(&self, dev_path: &str) -> Option<BlkProbeResp> {
        let mut open_rep = os_posix::batch(&[abi::Call::Open {
            path: dev_path.to_string(),
            flags: abi::O_RDONLY | abi::O_NOFOLLOW,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }])
        .ok()?;
        let val = open_rep.results.remove(0).into_result().ok()?;
        let fd = val["fd"].as_u64().and_then(|n| u32::try_from(n).ok())?;
        let probe_res = os_posix::batch(&[
            abi::Call::Ioctl {
                fd: fd.into(),
                request: cowfs_ioctl::BLK_PROBE,
                arg: Value::Null,
            },
            abi::Call::Close { fd: fd.into() },
        ]);
        let mut rep = probe_res.ok()?;
        let probe_val = rep.results.remove(0).into_result().ok()?;
        serde_json::from_value(probe_val).ok()
    }
}

/// Tree node representing one block device, partition, or dm-crypt mapping.
#[derive(Clone, Debug, Serialize)]
pub struct BlockDeviceNode {
    pub name: String,
    pub kname: String,
    pub path: String,
    #[serde(rename = "maj:min")]
    pub maj_min: String,
    pub rm: bool,
    pub size_bytes: u64,
    pub size: String,
    pub ro: bool,
    #[serde(rename = "type")]
    pub dev_type: String,
    pub fstype: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub partuuid: Option<String>,
    pub partlabel: Option<String>,
    pub pkname: Option<String>,
    pub mountpoint: Option<String>,
    pub mountpoints: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<BlockDeviceNode>,
}

#[derive(Serialize)]
struct JsonOutput {
    blockdevices: Vec<BlockDeviceNode>,
}

#[derive(Default)]
struct ParsedArgs {
    help: bool,
    fs_mode: bool,
    json: bool,
    paths: bool,
    bytes: bool,
    list: bool,
    noheadings: bool,
    raw: bool,
    columns: Option<Vec<String>>,
    devices: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                parsed.help = true;
                return Ok(parsed);
            }
            "-f" | "--fs" => parsed.fs_mode = true,
            "-J" | "--json" => parsed.json = true,
            "-p" | "--paths" => parsed.paths = true,
            "-b" | "--bytes" => parsed.bytes = true,
            "-l" | "--list" => parsed.list = true,
            "-n" | "--noheadings" => parsed.noheadings = true,
            "-r" | "--raw" => parsed.raw = true,
            "-o" | "--output" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "lsblk: -o/--output requires a column list".to_string())?;
                parsed.columns = Some(parse_columns(raw)?);
            }
            s if s.starts_with("--output=") => {
                parsed.columns = Some(parse_columns(&s["--output=".len()..])?);
            }
            s if s.starts_with('-') && s.len() > 2 && !s.starts_with("--") => {
                // Combined short flags like `-fp`, `-fJ`, `-nr`.
                for ch in s[1..].chars() {
                    match ch {
                        'f' => parsed.fs_mode = true,
                        'J' => parsed.json = true,
                        'p' => parsed.paths = true,
                        'b' => parsed.bytes = true,
                        'l' => parsed.list = true,
                        'n' => parsed.noheadings = true,
                        'r' => parsed.raw = true,
                        other => return Err(format!("lsblk: unsupported option '-{other}'")),
                    }
                }
            }
            s if s.starts_with('-') => {
                return Err(format!("lsblk: unsupported option '{s}'"));
            }
            dev => parsed.devices.push(dev.to_string()),
        }
    }
    Ok(parsed)
}

const VALID_COLUMNS: &[&str] = &[
    "NAME",
    "KNAME",
    "PATH",
    "MAJ:MIN",
    "RM",
    "SIZE",
    "RO",
    "TYPE",
    "FSTYPE",
    "LABEL",
    "UUID",
    "PARTUUID",
    "PARTLABEL",
    "MOUNTPOINT",
    "MOUNTPOINTS",
    "PKNAME",
];

fn parse_columns(raw: &str) -> Result<Vec<String>, String> {
    let mut cols = Vec::new();
    for part in raw.split(',') {
        let col = part.trim().to_ascii_uppercase();
        if col.is_empty() {
            continue;
        }
        if !VALID_COLUMNS.contains(&col.as_str()) {
            return Err(format!("lsblk: unknown column '{col}'"));
        }
        cols.push(col);
    }
    if cols.is_empty() {
        return Err("lsblk: empty column list".into());
    }
    Ok(cols)
}

fn read_trimmed(backend: &impl LsblkBackend, path: &str) -> Option<String> {
    backend
        .read_text(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Parse `/proc/self/mountinfo` into maps from source path (e.g. `/dev/vd0p1`,
/// `/dev/mapper/cryptroot`, `volume:<uuid>`, `cowfs:<uuid>`) to ordered mountpoint paths.
fn collect_mountpoints(mountinfo: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in mountinfo.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = cols.iter().position(|c| *c == "-") else {
            continue;
        };
        if cols.len() < sep + 4 || sep < 5 {
            continue;
        }
        let target = abi::mount_ctl::unescape_mountinfo(cols[4]);
        let source = abi::mount_ctl::unescape_mountinfo(cols[sep + 2]);
        let entry = map.entry(source).or_default();
        if !entry.contains(&target) {
            entry.push(target);
        }
    }
    map
}

fn lookup_mounts(
    mounts: &BTreeMap<String, Vec<String>>,
    dev_path: &str,
    uuid: Option<&str>,
) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(list) = mounts.get(dev_path) {
        for m in list {
            if !found.contains(m) {
                found.push(m.clone());
            }
        }
    }
    if let Some(u) = uuid {
        for key in [format!("volume:{u}"), format!("cowfs:{u}"), format!("UUID={u}")] {
            if let Some(list) = mounts.get(&key) {
                for m in list {
                    if !found.contains(m) {
                        found.push(m.clone());
                    }
                }
            }
        }
        for (src, list) in mounts {
            if let Some(rest) = src.strip_prefix("cowfs:")
                && rest.split(':').next() == Some(u)
            {
                for m in list {
                    if !found.contains(m) {
                        found.push(m.clone());
                    }
                }
            }
        }
    }
    found
}

/// Build the full hierarchical block device tree from `backend`.
pub fn build_tree(
    backend: &impl LsblkBackend,
    bytes_mode: bool,
    filter_devices: &[String],
) -> io::Result<Vec<BlockDeviceNode>> {
    let mountinfo = backend.read_mountinfo().unwrap_or_default();
    let mounts = collect_mountpoints(&mountinfo);

    let block_entries = backend.list_dir("/sys/block").unwrap_or_default();

    // First gather all `dm-*` nodes and their slave parent kname(s) so we can attach them under
    // their backing partition or disk!
    let mut dm_nodes: Vec<(BlockDeviceNode, Vec<String>)> = Vec::new();
    let mut top_nodes: Vec<BlockDeviceNode> = Vec::new();

    for kname in &block_entries {
        let base = format!("/sys/block/{kname}");
        let maj_min = read_trimmed(backend, &format!("{base}/dev")).unwrap_or_else(|| "0:0".into());
        let ro = read_trimmed(backend, &format!("{base}/ro")).as_deref() == Some("1");
        let sectors = read_trimmed(backend, &format!("{base}/size"))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let size_bytes = sectors.saturating_mul(512);
        let size = if bytes_mode {
            size_bytes.to_string()
        } else {
            format_human_size(size_bytes)
        };

        if kname.starts_with("dm-") {
            let dm_name = read_trimmed(backend, &format!("{base}/dm/name"))
                .unwrap_or_else(|| kname.clone());
            let dm_uuid = read_trimmed(backend, &format!("{base}/dm/uuid"));
            let dev_path = format!("/dev/mapper/{dm_name}");
            let probe = backend.probe_device(&dev_path);
            let fstype = probe.as_ref().and_then(|p| p.fstype.clone());
            let label = probe.as_ref().and_then(|p| p.label.clone());
            let uuid = probe
                .as_ref()
                .and_then(|p| p.uuid.clone())
                .or(dm_uuid);
            let mps = lookup_mounts(&mounts, &dev_path, uuid.as_deref());
            let slaves = backend
                .list_dir(&format!("{base}/slaves"))
                .unwrap_or_default();
            let node = BlockDeviceNode {
                name: dm_name,
                kname: kname.clone(),
                path: dev_path,
                maj_min,
                rm: false,
                size_bytes,
                size,
                ro,
                dev_type: "crypt".to_string(),
                fstype,
                label,
                uuid,
                partuuid: None,
                partlabel: None,
                pkname: slaves.first().cloned(),
                mountpoint: mps.first().cloned(),
                mountpoints: mps,
                children: Vec::new(),
            };
            dm_nodes.push((node, slaves));
            continue;
        }

        let dev_type = if kname.starts_with("loop") {
            "loop"
        } else {
            "disk"
        };
        let dev_path = format!("/dev/{kname}");
        let probe = backend.probe_device(&dev_path);
        let fstype = probe.as_ref().and_then(|p| p.fstype.clone());
        let label = probe.as_ref().and_then(|p| p.label.clone());
        let uuid = probe.as_ref().and_then(|p| p.uuid.clone());
        let mps = lookup_mounts(&mounts, &dev_path, uuid.as_deref());

        // Inspect partition subdirectories `/sys/block/<kname>/<kname>pM`.
        let mut children = Vec::new();
        if let Ok(sub_entries) = backend.list_dir(&base) {
            let mut part_names: Vec<String> = sub_entries
                .into_iter()
                .filter(|sub| {
                    sub.starts_with(&format!("{kname}p"))
                        && read_trimmed(backend, &format!("{base}/{sub}/partition")).is_some()
                })
                .collect();
            part_names.sort_by_key(|p| {
                p.strip_prefix(&format!("{kname}p"))
                    .and_then(|n| n.parse::<u32>().ok())
                    .unwrap_or(u32::MAX)
            });

            for pname in part_names {
                let pbase = format!("{base}/{pname}");
                let pmaj_min = read_trimmed(backend, &format!("{pbase}/dev"))
                    .unwrap_or_else(|| "0:0".into());
                let pro = read_trimmed(backend, &format!("{pbase}/ro")).as_deref() == Some("1");
                let psectors = read_trimmed(backend, &format!("{pbase}/size"))
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let psize_bytes = psectors.saturating_mul(512);
                let psize = if bytes_mode {
                    psize_bytes.to_string()
                } else {
                    format_human_size(psize_bytes)
                };
                let ppath = format!("/dev/{pname}");
                let pprobe = backend.probe_device(&ppath);
                let pfstype = pprobe.as_ref().and_then(|p| p.fstype.clone());
                let plabel = pprobe.as_ref().and_then(|p| p.label.clone());
                let puuid = pprobe.as_ref().and_then(|p| p.uuid.clone());
                let ppartuuid = pprobe.as_ref().and_then(|p| p.partuuid.clone());
                let ppartlabel = pprobe.as_ref().and_then(|p| p.partlabel.clone());
                let pmps = lookup_mounts(&mounts, &ppath, puuid.as_deref());
                children.push(BlockDeviceNode {
                    name: pname.clone(),
                    kname: pname,
                    path: ppath,
                    maj_min: pmaj_min,
                    rm: false,
                    size_bytes: psize_bytes,
                    size: psize,
                    ro: pro,
                    dev_type: "part".to_string(),
                    fstype: pfstype,
                    label: plabel,
                    uuid: puuid,
                    partuuid: ppartuuid,
                    partlabel: ppartlabel,
                    pkname: Some(kname.clone()),
                    mountpoint: pmps.first().cloned(),
                    mountpoints: pmps,
                    children: Vec::new(),
                });
            }
        }

        top_nodes.push(BlockDeviceNode {
            name: kname.clone(),
            kname: kname.clone(),
            path: dev_path,
            maj_min,
            rm: false,
            size_bytes,
            size,
            ro,
            dev_type: dev_type.to_string(),
            fstype,
            label,
            uuid,
            partuuid: None,
            partlabel: None,
            pkname: None,
            mountpoint: mps.first().cloned(),
            mountpoints: mps,
            children,
        });
    }

    // Attach dm-crypt nodes under their backing slave (partition or whole disk); keep orphaned
    // file-backed dm-crypt devices at top level.
    let mut attached_dms = BTreeSet::new();
    for (idx, (dm, slaves)) in dm_nodes.iter().enumerate() {
        let mut placed = false;
        for slave in slaves {
            for disk in &mut top_nodes {
                if disk.kname == *slave {
                    disk.children.push(dm.clone());
                    placed = true;
                    break;
                }
                for part in &mut disk.children {
                    if part.kname == *slave {
                        part.children.push(dm.clone());
                        placed = true;
                        break;
                    }
                }
                if placed {
                    break;
                }
            }
            if placed {
                break;
            }
        }
        if placed {
            attached_dms.insert(idx);
        }
    }
    for (idx, (dm, _)) in dm_nodes.into_iter().enumerate() {
        if !attached_dms.contains(&idx) {
            top_nodes.push(dm);
        }
    }

    if filter_devices.is_empty() {
        return Ok(top_nodes);
    }

    let mut matched = Vec::new();
    for wanted in filter_devices {
        if let Some(node) = find_node(&top_nodes, wanted) {
            matched.push(node);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{wanted}: not a block device"),
            ));
        }
    }
    Ok(matched)
}

fn find_node(nodes: &[BlockDeviceNode], wanted: &str) -> Option<BlockDeviceNode> {
    let bare = wanted.strip_prefix("/dev/").unwrap_or(wanted);
    for n in nodes {
        if n.path == wanted || n.name == wanted || n.kname == wanted || n.name == bare || n.kname == bare {
            return Some(n.clone());
        }
        if let Some(found) = find_node(&n.children, wanted) {
            return Some(found);
        }
    }
    None
}

fn column_value(node: &BlockDeviceNode, col: &str, name_cell: &str) -> String {
    match col {
        "NAME" => name_cell.to_string(),
        "KNAME" => node.kname.clone(),
        "PATH" => node.path.clone(),
        "MAJ:MIN" => node.maj_min.clone(),
        "RM" => if node.rm { "1" } else { "0" }.to_string(),
        "SIZE" => node.size.clone(),
        "RO" => if node.ro { "1" } else { "0" }.to_string(),
        "TYPE" => node.dev_type.clone(),
        "FSTYPE" => node.fstype.clone().unwrap_or_default(),
        "LABEL" => node.label.clone().unwrap_or_default(),
        "UUID" => node.uuid.clone().unwrap_or_default(),
        "PARTUUID" => node.partuuid.clone().unwrap_or_default(),
        "PARTLABEL" => node.partlabel.clone().unwrap_or_default(),
        "PKNAME" => node.pkname.clone().unwrap_or_default(),
        "MOUNTPOINT" => node.mountpoint.clone().unwrap_or_default(),
        "MOUNTPOINTS" => node.mountpoints.join(","),
        _ => String::new(),
    }
}

fn flatten_rows(
    nodes: &[BlockDeviceNode],
    prefix: &str,
    tree_mode: bool,
    paths_mode: bool,
    columns: &[String],
    out: &mut Vec<Vec<String>>,
) {
    let len = nodes.len();
    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx + 1 == len;
        let display_name = if paths_mode {
            node.path.as_str()
        } else {
            node.name.as_str()
        };
        let name_cell = if !tree_mode || prefix.is_empty() {
            if !tree_mode {
                display_name.to_string()
            } else {
                display_name.to_string()
            }
        } else {
            let branch = if is_last { "└─" } else { "├─" };
            format!("{prefix}{branch}{display_name}")
        };

        let row: Vec<String> = columns
            .iter()
            .map(|c| column_value(node, c, &name_cell))
            .collect();
        out.push(row);

        if !node.children.is_empty() {
            let child_prefix = if !tree_mode {
                String::new()
            } else if prefix.is_empty() {
                " ".to_string()
            } else if is_last {
                format!("{prefix}  ")
            } else {
                format!("{prefix}│ ")
            };
            flatten_rows_children(
                &node.children,
                &child_prefix,
                tree_mode,
                paths_mode,
                columns,
                out,
            );
        }
    }
}

fn flatten_rows_children(
    nodes: &[BlockDeviceNode],
    prefix: &str,
    tree_mode: bool,
    paths_mode: bool,
    columns: &[String],
    out: &mut Vec<Vec<String>>,
) {
    let len = nodes.len();
    for (idx, node) in nodes.iter().enumerate() {
        let is_last = idx + 1 == len;
        let display_name = if paths_mode {
            node.path.as_str()
        } else {
            node.name.as_str()
        };
        let name_cell = if !tree_mode {
            display_name.to_string()
        } else {
            let branch = if is_last { "└─" } else { "├─" };
            let trimmed_prefix = prefix.strip_prefix(' ').unwrap_or(prefix);
            format!("{trimmed_prefix}{branch}{display_name}")
        };
        let row: Vec<String> = columns
            .iter()
            .map(|c| column_value(node, c, &name_cell))
            .collect();
        out.push(row);

        if !node.children.is_empty() {
            let trimmed_prefix = prefix.strip_prefix(' ').unwrap_or(prefix);
            let next_prefix = if !tree_mode {
                String::new()
            } else if is_last {
                format!("{trimmed_prefix}  ")
            } else {
                format!("{trimmed_prefix}│ ")
            };
            flatten_rows_children(
                &node.children,
                &next_prefix,
                tree_mode,
                paths_mode,
                columns,
                out,
            );
        }
    }
}

fn render_table(columns: &[String], rows: &[Vec<String>], noheadings: bool, raw: bool) -> String {
    let mut out = String::new();
    if raw {
        if !noheadings {
            out.push_str(&columns.join(" "));
            out.push('\n');
        }
        for row in rows {
            out.push_str(&row.join(" "));
            out.push('\n');
        }
        return out;
    }

    let mut widths: Vec<usize> = columns.iter().map(|c| c.len()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            let w = cell.chars().count();
            if w > widths[i] {
                widths[i] = w;
            }
        }
    }

    let format_line = |cells: &[String]| -> String {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                line.push(' ');
            }
            let right_align = matches!(columns[i].as_str(), "SIZE" | "RM" | "RO");
            let pad = widths[i].saturating_sub(cell.chars().count());
            if i + 1 == cells.len() && !right_align {
                line.push_str(cell);
            } else if right_align {
                for _ in 0..pad {
                    line.push(' ');
                }
                line.push_str(cell);
            } else {
                line.push_str(cell);
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        line.trim_end().to_string()
    };

    if !noheadings {
        out.push_str(&format_line(columns));
        out.push('\n');
    }
    for row in rows {
        out.push_str(&format_line(row));
        out.push('\n');
    }
    out
}

pub fn run_with(args: &[String], backend: &impl LsblkBackend) -> (String, Vec<String>, i32) {
    let parsed = match parse_args(args) {
        Ok(p) => p,
        Err(e) => return (String::new(), vec![e], 2),
    };
    if parsed.help {
        return (USAGE.to_string(), Vec::new(), 0);
    }

    let tree = match build_tree(backend, parsed.bytes, &parsed.devices) {
        Ok(t) => t,
        Err(e) => return (String::new(), vec![format!("lsblk: {e}")], 32),
    };

    if parsed.json {
        let mut json_nodes = tree;
        if parsed.paths {
            fn rewrite_paths(nodes: &mut [BlockDeviceNode]) {
                for n in nodes {
                    n.name = n.path.clone();
                    rewrite_paths(&mut n.children);
                }
            }
            rewrite_paths(&mut json_nodes);
        }
        let payload = JsonOutput {
            blockdevices: json_nodes,
        };
        let s = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()) + "\n";
        return (s, Vec::new(), 0);
    }

    let columns = parsed.columns.unwrap_or_else(|| {
        if parsed.fs_mode {
            vec![
                "NAME".into(),
                "FSTYPE".into(),
                "LABEL".into(),
                "UUID".into(),
                "PARTUUID".into(),
                "MOUNTPOINTS".into(),
            ]
        } else {
            vec![
                "NAME".into(),
                "MAJ:MIN".into(),
                "RM".into(),
                "SIZE".into(),
                "RO".into(),
                "TYPE".into(),
                "MOUNTPOINTS".into(),
            ]
        }
    });

    let tree_mode = !parsed.list && !parsed.raw;
    let mut rows = Vec::new();
    flatten_rows(&tree, "", tree_mode, parsed.paths, &columns, &mut rows);
    let rendered = render_table(&columns, &rows, parsed.noheadings, parsed.raw);
    (rendered, Vec::new(), 0)
}

pub fn run(args: &[String]) -> i32 {
    let (out, errs, code) = run_with(args, &OsLsblkBackend);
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

    struct FakeLsblk {
        dirs: BTreeMap<String, Vec<String>>,
        files: BTreeMap<String, String>,
        probes: BTreeMap<String, BlkProbeResp>,
        mountinfo: String,
    }

    impl LsblkBackend for FakeLsblk {
        fn list_dir(&self, path: &str) -> io::Result<Vec<String>> {
            self.dirs
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path))
        }
        fn read_text(&self, path: &str) -> io::Result<String> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path))
        }
        fn read_mountinfo(&self) -> io::Result<String> {
            Ok(self.mountinfo.clone())
        }
        fn probe_device(&self, dev_path: &str) -> Option<BlkProbeResp> {
            self.probes.get(dev_path).cloned()
        }
    }

    #[test]
    fn lsblk_renders_disk_partition_crypt_tree_and_json() {
        let mut fake = FakeLsblk {
            dirs: BTreeMap::new(),
            files: BTreeMap::new(),
            probes: BTreeMap::new(),
            mountinfo: "10 1 253:0 /@ /mnt rw - cowfs /dev/mapper/cryptroot rw,subvol=@\n\
                        11 10 254:1 / /mnt/boot rw - vfat /dev/vd0p1 rw\n"
                .into(),
        };
        fake.dirs
            .insert("/sys/block".into(), vec!["dm-0".into(), "vd0".into()]);
        fake.dirs.insert(
            "/sys/block/vd0".into(),
            vec!["vd0p1".into(), "vd0p2".into()],
        );
        fake.dirs
            .insert("/sys/block/dm-0/slaves".into(), vec!["vd0p2".into()]);

        fake.files.insert("/sys/block/vd0/dev".into(), "254:0\n".into());
        fake.files.insert("/sys/block/vd0/ro".into(), "0\n".into());
        fake.files
            .insert("/sys/block/vd0/size".into(), "262144\n".into());

        fake.files
            .insert("/sys/block/vd0/vd0p1/dev".into(), "254:1\n".into());
        fake.files
            .insert("/sys/block/vd0/vd0p1/ro".into(), "0\n".into());
        fake.files
            .insert("/sys/block/vd0/vd0p1/size".into(), "81920\n".into());
        fake.files
            .insert("/sys/block/vd0/vd0p1/partition".into(), "1\n".into());

        fake.files
            .insert("/sys/block/vd0/vd0p2/dev".into(), "254:2\n".into());
        fake.files
            .insert("/sys/block/vd0/vd0p2/ro".into(), "0\n".into());
        fake.files
            .insert("/sys/block/vd0/vd0p2/size".into(), "176128\n".into());
        fake.files
            .insert("/sys/block/vd0/vd0p2/partition".into(), "2\n".into());

        fake.files
            .insert("/sys/block/dm-0/dev".into(), "253:0\n".into());
        fake.files
            .insert("/sys/block/dm-0/ro".into(), "0\n".into());
        fake.files
            .insert("/sys/block/dm-0/size".into(), "172032\n".into());
        fake.files
            .insert("/sys/block/dm-0/dm/name".into(), "cryptroot\n".into());

        fake.probes.insert(
            "/dev/vd0p1".into(),
            BlkProbeResp {
                device: "/dev/vd0p1".into(),
                fstype: Some("vfat".into()),
                label: Some("EFI".into()),
                uuid: Some("1234-ABCD".into()),
                partuuid: Some("11111111-1111-4111-8111-111111111111".into()),
                ..Default::default()
            },
        );
        fake.probes.insert(
            "/dev/vd0p2".into(),
            BlkProbeResp {
                device: "/dev/vd0p2".into(),
                fstype: Some("crypto_LUKS".into()),
                uuid: Some("22222222-2222-4222-8222-222222222222".into()),
                luks_uuid: Some("22222222-2222-4222-8222-222222222222".into()),
                partuuid: Some("33333333-3333-4333-8333-333333333333".into()),
                ..Default::default()
            },
        );
        fake.probes.insert(
            "/dev/mapper/cryptroot".into(),
            BlkProbeResp {
                device: "/dev/mapper/cryptroot".into(),
                fstype: Some("cowfs".into()),
                label: Some("os-root".into()),
                uuid: Some("44444444-4444-4444-8444-444444444444".into()),
                ..Default::default()
            },
        );

        let (out, errs, code) = run_with(&["-f".into()], &fake);
        assert_eq!(code, 0, "errs={errs:?}");
        assert!(out.contains("├─vd0p1"));
        assert!(out.contains("vfat"));
        assert!(out.contains("1234-ABCD"));
        assert!(out.contains("/mnt/boot"));
        assert!(out.contains("└─vd0p2"));
        assert!(out.contains("crypto_LUKS"));
        assert!(out.contains("└─cryptroot"));
        assert!(out.contains("cowfs"));
        assert!(out.contains("/mnt"));

        let (json_out, _, json_code) = run_with(&["-J".into()], &fake);
        assert_eq!(json_code, 0);
        let parsed: Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(parsed["blockdevices"][0]["name"], "vd0");
        assert_eq!(parsed["blockdevices"][0]["children"][0]["name"], "vd0p1");
        assert_eq!(
            parsed["blockdevices"][0]["children"][1]["children"][0]["name"],
            "cryptroot"
        );
    }
}
