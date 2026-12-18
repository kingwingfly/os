//! `genfstab` — Linux `fstab(5)` and `crypttab(5)` generator from active mountinfo snapshots and
//! live block/dm-crypt device probes.
//!
//! Inspects `/proc/self/mountinfo` (or an explicit `-f <MOUNTINFO>` file) for mounts rooted at
//! `<TARGET_DIR>` and emits standard 6-column `fstab(5)` entries (or 4-column `crypttab(5)`
//! entries with `--crypttab`).

use abi::boot::{
    CryptMappingStatus, CrypttabEntry, DEV_MAPPER_CONTROL, FstabEntry, OS_USR_IMAGE_CURRENT,
    format_crypttab, format_fstab,
};
use abi::contract::{cowfs_ioctl, dm_ioctl};
use abi::volume::BlkProbeResp;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;

const GENFSTAB_USAGE: &str = "\
Usage:
  genfstab [-U|-L] [--crypttab] [-f <MOUNTINFO>] <TARGET_DIR>

Generate Linux /etc/fstab (or /etc/crypttab with --crypttab) entries from active mounts rooted under <TARGET_DIR>.

Options:
  -U                     Prefer UUID=<id> specs for block devices and cowfs volumes when available
  -L                     Prefer LABEL=<label> specs when available
  --crypttab             Emit /etc/crypttab entries for active dm-crypt mappings mounted under <TARGET_DIR>
  -f <MOUNTINFO>         Alternate mountinfo source (default: /proc/self/mountinfo)
  -h, --help             Show this help";

/// Specifier style requested by `genfstab` flags (`-U` vs `-L` vs raw device path).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecMode {
    Device,
    Uuid,
    Label,
}

/// Optional live block & dm-crypt probe hook so `genfstab -U` / `-L` / `--crypttab` resolves
/// authoritative UUIDs, labels, and LUKS backing mappings on `/dev/vdNpM` and `/dev/mapper/*`.
pub trait GenfstabProbe {
    fn probe_block(&self, dev_path: &str) -> Option<BlkProbeResp>;
    fn dm_status(&self, dm_name: &str) -> Option<CryptMappingStatus>;
}

/// Offline no-op probe (used by pure mountinfo callers and backward-compatible helpers).
pub struct NoopGenfstabProbe;

impl GenfstabProbe for NoopGenfstabProbe {
    fn probe_block(&self, _dev_path: &str) -> Option<BlkProbeResp> {
        None
    }

    fn dm_status(&self, _dm_name: &str) -> Option<CryptMappingStatus> {
        None
    }
}

/// Real OS probe invoking `BLK_PROBE` and `DM_DEV_STATUS` ioctls via `os_posix::batch`.
pub struct OsGenfstabProbe;

impl GenfstabProbe for OsGenfstabProbe {
    fn probe_block(&self, dev_path: &str) -> Option<BlkProbeResp> {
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

    fn dm_status(&self, dm_name: &str) -> Option<CryptMappingStatus> {
        let mut open_rep = os_posix::batch(&[abi::Call::Open {
            path: DEV_MAPPER_CONTROL.to_string(),
            flags: abi::O_RDONLY | abi::O_NOFOLLOW,
            mode: 0,
            size: None,
            sha256: None,
            version: None,
        }])
        .ok()?;
        let val = open_rep.results.remove(0).into_result().ok()?;
        let fd = val["fd"].as_u64().and_then(|n| u32::try_from(n).ok())?;
        let arg = serde_json::to_value(dm_ioctl::DmStatusRequest {
            name: dm_name.to_string(),
        })
        .ok()?;
        let res = os_posix::batch(&[
            abi::Call::Ioctl {
                fd: fd.into(),
                request: dm_ioctl::DM_DEV_STATUS,
                arg,
            },
            abi::Call::Close { fd: fd.into() },
        ]);
        let mut rep = res.ok()?;
        let st_val = rep.results.remove(0).into_result().ok()?;
        serde_json::from_value(st_val).ok()
    }
}

fn normalize_abs_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn strip_mount_root_prefix<'a>(path: &'a str, base: &str) -> Option<&'a str> {
    if base == "/" {
        return Some(path.trim_start_matches('/'));
    }
    if path == base {
        return Some("");
    }
    path.strip_prefix(base)
        .and_then(|rest| rest.strip_prefix('/'))
}

fn join_abs_path(base: &str, suffix: &str) -> String {
    let suffix = suffix.trim_start_matches('/');
    if suffix.is_empty() {
        normalize_abs_path(base)
    } else if base == "/" {
        format!("/{suffix}")
    } else {
        format!("{}/{suffix}", base.trim_end_matches('/'))
    }
}

fn option_key(opt: &str) -> &str {
    opt.split_once('=').map(|(k, _)| k).unwrap_or(opt)
}

fn merge_mount_and_super_opts(mount_opts: &str, super_opts: &str) -> Vec<String> {
    let mount_toks: Vec<&str> = mount_opts
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let super_toks: Vec<&str> = super_opts
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let is_ro = mount_toks.contains(&"ro") || super_toks.contains(&"ro");
    let is_rw = !is_ro && (mount_toks.contains(&"rw") || super_toks.contains(&"rw"));

    let mut merged = Vec::new();
    if is_ro {
        merged.push("ro".to_string());
    } else if is_rw {
        merged.push("rw".to_string());
    }

    for tok in mount_toks.into_iter().chain(super_toks) {
        if tok == "ro" || tok == "rw" {
            continue;
        }
        let key = option_key(tok);
        let duplicate = if tok.contains('=') {
            merged.iter().any(|existing| option_key(existing) == key)
        } else {
            merged.iter().any(|existing| existing == tok)
        };
        if !duplicate {
            merged.push(tok.to_string());
        }
    }
    merged
}

struct ParsedMountinfo {
    dev: String,
    mount_root: String,
    target: String,
    mount_opts: String,
    fstype: String,
    source: String,
    super_opts: String,
    rel_target: Option<String>,
}

fn is_pseudo_fstype(fstype: &str) -> bool {
    matches!(
        fstype,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup2"
            | "securityfs"
            | "debugfs"
            | "mqueue"
    )
}

fn parse_all_mountinfo(mountinfo: &str, target_root: &str) -> Vec<ParsedMountinfo> {
    let norm_root = normalize_abs_path(target_root);
    let mut all_mounts = Vec::new();
    for line in mountinfo.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = cols.iter().position(|c| *c == "-") else {
            continue;
        };
        if cols.len() < sep + 4 || sep < 6 {
            continue;
        }
        let dev = cols[2].to_string();
        let mount_root = normalize_abs_path(&abi::mount_ctl::unescape_mountinfo(cols[3]));
        let target = normalize_abs_path(&abi::mount_ctl::unescape_mountinfo(cols[4]));
        let mount_opts = cols[5].to_string();
        let fstype = cols[sep + 1].to_string();
        let source = abi::mount_ctl::unescape_mountinfo(cols[sep + 2]);
        let super_opts = cols[sep + 3].to_string();

        let rel_target = if norm_root == "/" {
            Some(target.clone())
        } else if target == norm_root {
            Some("/".to_string())
        } else {
            target
                .strip_prefix(&format!("{norm_root}/"))
                .map(|rest| format!("/{rest}"))
        };

        all_mounts.push(ParsedMountinfo {
            dev,
            mount_root,
            target,
            mount_opts,
            fstype,
            source,
            super_opts,
            rel_target,
        });
    }
    all_mounts
}

fn resolve_spec(source: &str, mode: SpecMode, probe: &impl GenfstabProbe) -> String {
    match mode {
        SpecMode::Device => source.to_string(),
        SpecMode::Uuid => {
            if let Some(rest) = source
                .strip_prefix("cowfs:")
                .or_else(|| source.strip_prefix("volume:"))
            {
                if rest.starts_with("sr:") {
                    return rest.to_string();
                }
                let base_uuid = rest.split(':').next().unwrap_or(rest);
                return format!("UUID={base_uuid}");
            }
            if source.starts_with("/dev/")
                && let Some(info) = probe.probe_block(source)
            {
                if let Some(uuid) = info.uuid.filter(|u| !u.is_empty()) {
                    return format!("UUID={uuid}");
                }
                if let Some(partuuid) = info.partuuid.filter(|u| !u.is_empty()) {
                    return format!("PARTUUID={partuuid}");
                }
            }
            source.to_string()
        }
        SpecMode::Label => {
            if source.starts_with("/dev/")
                && let Some(info) = probe.probe_block(source)
            {
                if let Some(label) = info
                    .label
                    .filter(|l| !l.is_empty() && !l.contains(char::is_whitespace))
                {
                    return format!("LABEL={label}");
                }
                if let Some(partlabel) = info
                    .partlabel
                    .filter(|l| !l.is_empty() && !l.contains(char::is_whitespace))
                {
                    return format!("PARTLABEL={partlabel}");
                }
            }
            source.to_string()
        }
    }
}

/// Generate Linux `fstab(5)` text from a `mountinfo` snapshot rooted at `target_root` (offline).
pub fn generate_fstab_from_mountinfo(
    mountinfo: &str,
    target_root: &str,
    prefer_uuid: bool,
) -> String {
    let mode = if prefer_uuid {
        SpecMode::Uuid
    } else {
        SpecMode::Device
    };
    generate_fstab_with_probe(mountinfo, target_root, mode, &NoopGenfstabProbe)
}

/// Generate Linux `fstab(5)` text from a `mountinfo` snapshot using live block probes when
/// resolving `-U` (`UUID=`) or `-L` (`LABEL=`) specs.
pub fn generate_fstab_with_probe(
    mountinfo: &str,
    target_root: &str,
    mode: SpecMode,
    probe: &impl GenfstabProbe,
) -> String {
    let all_mounts = parse_all_mountinfo(mountinfo, target_root);
    let mut entries = Vec::new();
    let mut notes = Vec::new();

    for (idx, m) in all_mounts.iter().enumerate() {
        let Some(ref rel_target) = m.rel_target else {
            continue;
        };
        if is_pseudo_fstype(&m.fstype) {
            continue;
        }

        let super_subvol = m
            .super_opts
            .split(',')
            .find_map(|tok| tok.trim().strip_prefix("subvol="))
            .map(|sv| sv.trim_start_matches('/'))
            .filter(|sv| !sv.is_empty());

        let is_cowfs_subvol_root = if m.fstype == "cowfs" && m.mount_root != "/" {
            let trimmed = m.mount_root.trim_start_matches('/');
            if let Some(sv) = super_subvol {
                trimmed == sv
            } else {
                !trimmed.contains('/') && trimmed.starts_with('@')
            }
        } else {
            false
        };

        let is_bind = m.mount_root != "/" && !is_cowfs_subvol_root;
        if is_bind {
            let mut best: Option<(usize, bool, String, String)> = None;
            for (bidx, base) in all_mounts.iter().enumerate() {
                if bidx == idx
                    || base.dev != m.dev
                    || base.fstype != m.fstype
                    || base.target == m.target
                {
                    continue;
                }
                let Some(ref base_rel) = base.rel_target else {
                    continue;
                };
                if let Some(suffix) = strip_mount_root_prefix(&m.mount_root, &base.mount_root) {
                    let score = base.mount_root.len();
                    let same_src = base.source == m.source;
                    let replace = match &best {
                        None => true,
                        Some((best_score, best_same, _, _)) => {
                            (same_src, score) > (*best_same, *best_score)
                        }
                    };
                    if replace {
                        best = Some((score, same_src, base_rel.clone(), suffix.to_string()));
                    }
                }
            }

            if let Some((_, _, base_rel, suffix)) = best {
                let bind_spec = join_abs_path(&base_rel, &suffix);
                let super_ro = m
                    .super_opts
                    .split(',')
                    .map(str::trim)
                    .any(|tok| tok == "ro");
                let mut bind_opts =
                    merge_mount_and_super_opts(&m.mount_opts, if super_ro { "ro" } else { "" });
                if !bind_opts.iter().any(|o| o == "bind" || o == "rbind") {
                    bind_opts.push("bind".into());
                }
                entries.push(FstabEntry {
                    spec: bind_spec,
                    file: rel_target.clone(),
                    vfstype: "none".into(),
                    options: bind_opts.join(","),
                    freq: 0,
                    passno: 0,
                });
            } else {
                notes.push(format!(
                    "# genfstab: skipped unresolvable bind mount {rel_target} (root={}, source={}, type={})\n",
                    m.mount_root, m.source, m.fstype
                ));
            }
            continue;
        }

        let spec = resolve_spec(&m.source, mode, probe);

        let passno = if rel_target == "/" {
            1
        } else if rel_target == "/boot" {
            2
        } else {
            0
        };

        let mut opts_list = merge_mount_and_super_opts(&m.mount_opts, &m.super_opts);

        if m.fstype == "cowfs" && !opts_list.iter().any(|o| o.starts_with("subvol=")) {
            if is_cowfs_subvol_root {
                opts_list.push(format!("subvol={}", m.mount_root.trim_start_matches('/')));
            } else if let Some(rest) = m.source.strip_prefix("cowfs:")
                && !rest.starts_with("sr:")
                && let Some((_, sv)) = rest.split_once(':')
                && !sv.is_empty()
            {
                opts_list.push(format!("subvol={}", sv.trim_start_matches('/')));
            }
        }

        if (m.fstype == "cloud"
            || m.fstype == "cloudfs"
            || m.source.starts_with("cloud")
            || m.source.starts_with("cowfs:sr:")
            || m.source.starts_with("sr:"))
            && !opts_list.iter().any(|o| o == "_netdev")
        {
            opts_list.push("_netdev".into());
        }
        if m.fstype == "image"
            && rel_target == "/usr"
            && !opts_list.iter().any(|o| o.starts_with("os.usr="))
        {
            opts_list.push(format!("os.usr={OS_USR_IMAGE_CURRENT}"));
        }

        entries.push(FstabEntry {
            spec,
            file: rel_target.clone(),
            vfstype: if m.fstype == "cloud" {
                "cloudfs".into()
            } else {
                m.fstype.clone()
            },
            options: opts_list.join(","),
            freq: 0,
            passno,
        });
    }

    let mut out = format_fstab(&entries);
    for note in notes {
        out.push_str(&note);
    }
    out
}

/// Generate Linux `crypttab(5)` entries for active `/dev/mapper/<name>` devices mounted under
/// `target_root`, using `DM_DEV_STATUS` + `BLK_PROBE` to resolve LUKS UUIDs safely with ZERO
/// secret material emitted.
pub fn generate_crypttab_with_probe(
    mountinfo: &str,
    target_root: &str,
    mode: SpecMode,
    probe: &impl GenfstabProbe,
) -> String {
    let all_mounts = parse_all_mountinfo(mountinfo, target_root);
    let mut seen = BTreeSet::new();
    let mut entries = Vec::new();
    let mut notes = Vec::new();

    for m in all_mounts {
        if m.rel_target.is_none() || is_pseudo_fstype(&m.fstype) {
            continue;
        }
        let Some(dm_name) = m.source.strip_prefix("/dev/mapper/") else {
            continue;
        };
        if !abi::boot::valid_mapper_name(dm_name) || !seen.insert(dm_name.to_string()) {
            continue;
        }
        let Some(status) = probe.dm_status(dm_name) else {
            notes.push(format!(
                "# genfstab: unable to query dm-crypt status for /dev/mapper/{dm_name}\n"
            ));
            continue;
        };
        let device = match mode {
            SpecMode::Uuid => {
                let probed_uuid = probe
                    .probe_block(&status.backing_path)
                    .and_then(|p| p.luks_uuid.or(p.uuid))
                    .filter(|u| !u.is_empty());
                if let Some(u) = probed_uuid {
                    format!("UUID={u}")
                } else if !status.uuid.is_empty() {
                    format!("UUID={}", status.uuid)
                } else {
                    status.backing_path.clone()
                }
            }
            SpecMode::Label => {
                if !status.label.is_empty() && !status.label.contains(char::is_whitespace) {
                    format!("LABEL={}", status.label)
                } else {
                    status.backing_path.clone()
                }
            }
            SpecMode::Device => status.backing_path.clone(),
        };
        let mut options = vec!["luks".to_string()];
        if status.read_only {
            options.push("readonly".to_string());
        }
        entries.push(CrypttabEntry {
            name: status.name,
            device,
            key_file: None,
            options,
        });
    }

    let mut out = format_crypttab(&entries);
    for note in notes {
        out.push_str(&note);
    }
    out
}

pub fn run_genfstab_with_probe(
    args: &[String],
    read_mountinfo: impl FnOnce(&str) -> std::io::Result<String>,
    probe: &impl GenfstabProbe,
) -> (String, Vec<String>, i32) {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        return (format!("{GENFSTAB_USAGE}\n"), Vec::new(), 0);
    }
    let mut mode = SpecMode::Device;
    let mut crypttab = false;
    let mut mountinfo_path = "/proc/self/mountinfo".to_string();
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-U" => mode = SpecMode::Uuid,
            "-L" => mode = SpecMode::Label,
            "--crypttab" => crypttab = true,
            "-f" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    return (
                        String::new(),
                        vec!["genfstab: -f requires a path".into()],
                        2,
                    );
                };
                mountinfo_path = p.clone();
            }
            other if other.starts_with('-') => {
                return (
                    String::new(),
                    vec![format!("genfstab: unknown option '{other}'")],
                    2,
                );
            }
            pos => {
                if target.is_none() {
                    target = Some(pos.to_string());
                } else {
                    return (
                        String::new(),
                        vec![format!("genfstab: unexpected argument '{pos}'")],
                        2,
                    );
                }
            }
        }
        i += 1;
    }
    let Some(target) = target else {
        return (
            String::new(),
            vec![format!("genfstab: missing <TARGET_DIR>\n{GENFSTAB_USAGE}")],
            2,
        );
    };
    let raw = match read_mountinfo(&mountinfo_path) {
        Ok(s) => s,
        Err(e) => {
            return (
                String::new(),
                vec![format!("genfstab: read {mountinfo_path}: {e}")],
                1,
            );
        }
    };
    let out = if crypttab {
        generate_crypttab_with_probe(&raw, &target, mode, probe)
    } else {
        generate_fstab_with_probe(&raw, &target, mode, probe)
    };
    (out, Vec::new(), 0)
}

pub fn run_genfstab(args: &[String]) -> i32 {
    let (out, errs, code) = run_genfstab_with_probe(
        args,
        |path| fs::read_to_string(path),
        &OsGenfstabProbe,
    );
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
    use std::collections::BTreeMap;

    struct FakeProbe {
        blocks: BTreeMap<String, BlkProbeResp>,
        dms: BTreeMap<String, CryptMappingStatus>,
    }

    impl GenfstabProbe for FakeProbe {
        fn probe_block(&self, dev_path: &str) -> Option<BlkProbeResp> {
            self.blocks.get(dev_path).cloned()
        }
        fn dm_status(&self, dm_name: &str) -> Option<CryptMappingStatus> {
            self.dms.get(dm_name).cloned()
        }
    }

    #[test]
    fn genfstab_filters_pseudo_fs_and_rebases_mountpoints() {
        let mi = "\
1 1 0:1 / / rw - cowfs cowfs:vol-main rw
2 1 0:2 / /proc rw,nosuid,nodev,noexec - proc proc rw
3 1 0:3 / /mnt/newroot rw,relatime - cowfs cowfs:vol-alt rw
4 3 0:4 / /mnt/newroot/boot rw,relatime - cowfs cowfs:os-esp-boot-v1 rw
5 3 0:5 / /mnt/newroot/usr ro,nodev - image usr ro
6 3 0:6 / /mnt/newroot/proc rw - proc proc rw
";
        let out = generate_fstab_from_mountinfo(mi, "/mnt/newroot", true);
        let parsed = abi::boot::parse_fstab(&out);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].spec, "UUID=vol-alt");
        assert_eq!(parsed[0].file, "/");
        assert_eq!(parsed[0].passno, 1);
        assert_eq!(parsed[1].spec, "UUID=os-esp-boot-v1");
        assert_eq!(parsed[1].file, "/boot");
        assert_eq!(parsed[1].passno, 2);
        assert_eq!(parsed[2].file, "/usr");
        assert_eq!(parsed[2].vfstype, "image");
        assert!(parsed[2].options.contains("os.usr=current"));
    }

    #[test]
    fn genfstab_preserves_mount_root_super_options_and_bind_mounts() {
        let mi = "\
1 1 0:1 / / rw,relatime - cowfs cowfs:vol-host rw,subvol=@
2 1 0:9 / /outside rw - tmpfs tmpfs rw
3 1 0:3 /@alt /mnt/newroot rw,relatime - cowfs cowfs:vol-alt rw,subvol=@alt
4 3 0:4 / /mnt/newroot/boot rw,relatime - cowfs cowfs:os-esp-boot-v1:@boot ro
5 3 0:5 / /mnt/newroot/usr ro,nodev - image os-base ro,os.usr=release:2.1
6 3 0:6 / /mnt/newroot/tmp rw,nosuid,nodev - tmpfs tmpfs rw,mode=1777
7 3 0:3 /@alt/srv/data /mnt/newroot/var/data ro,nosuid - cowfs cowfs:vol-alt rw,subvol=@alt
8 3 0:9 /secret /mnt/newroot/var/unresolvable rw - tmpfs tmpfs rw
";
        let out = generate_fstab_from_mountinfo(mi, "/mnt/newroot", true);
        let parsed = abi::boot::parse_fstab(&out);
        assert_eq!(parsed.len(), 5, "out=\n{out}");

        assert_eq!(parsed[0].spec, "UUID=vol-alt");
        assert_eq!(parsed[0].file, "/");
        assert_eq!(parsed[0].vfstype, "cowfs");
        assert!(parsed[0].options.contains("subvol=@alt"));

        assert_eq!(parsed[1].spec, "UUID=os-esp-boot-v1");
        assert_eq!(parsed[1].file, "/boot");
        assert!(parsed[1].options.split(',').any(|o| o == "ro"));
        assert!(!parsed[1].options.split(',').any(|o| o == "rw"));
        assert!(parsed[1].options.contains("subvol=@boot"));

        assert_eq!(parsed[2].file, "/usr");
        assert!(parsed[2].options.contains("os.usr=release:2.1"));
        assert!(!parsed[2].options.contains("os.usr=current"));

        assert_eq!(parsed[3].file, "/tmp");
        assert!(parsed[3].options.contains("mode=1777"));
        assert_eq!(
            parsed[3].options.split(',').filter(|o| *o == "rw").count(),
            1
        );

        assert_eq!(parsed[4].spec, "/srv/data");
        assert_eq!(parsed[4].file, "/var/data");
        assert_eq!(parsed[4].vfstype, "none");
        assert!(parsed[4].options.split(',').any(|o| o == "bind"));
        assert!(parsed[4].options.split(',').any(|o| o == "ro"));
        assert!(!parsed[4].options.split(',').any(|o| o == "rw"));
        assert!(out.contains("skipped unresolvable bind mount /var/unresolvable"));
    }

    #[test]
    fn genfstab_emits_luks_subvol_esp_fstab_and_strict_crypttab() {
        let mi = "\
10 1 253:0 /@ /mnt rw - cowfs /dev/mapper/cryptroot rw,subvol=@
11 10 253:0 /@home /mnt/home rw - cowfs /dev/mapper/cryptroot rw,subvol=@home
12 10 253:0 /@var /mnt/var rw - cowfs /dev/mapper/cryptroot rw,subvol=@var
13 10 254:1 / /mnt/boot rw - vfat /dev/vd0p1 rw
";
        let mut probe = FakeProbe {
            blocks: BTreeMap::new(),
            dms: BTreeMap::new(),
        };
        probe.blocks.insert(
            "/dev/mapper/cryptroot".into(),
            BlkProbeResp {
                device: "/dev/mapper/cryptroot".into(),
                fstype: Some("cowfs".into()),
                uuid: Some("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into()),
                label: Some("os-root".into()),
                ..Default::default()
            },
        );
        probe.blocks.insert(
            "/dev/vd0p1".into(),
            BlkProbeResp {
                device: "/dev/vd0p1".into(),
                fstype: Some("vfat".into()),
                uuid: Some("1234-ABCD".into()),
                label: Some("EFI".into()),
                ..Default::default()
            },
        );
        probe.blocks.insert(
            "/dev/vd0p2".into(),
            BlkProbeResp {
                device: "/dev/vd0p2".into(),
                fstype: Some("crypto_LUKS".into()),
                uuid: Some("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into()),
                luks_uuid: Some("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into()),
                ..Default::default()
            },
        );
        probe.dms.insert(
            "cryptroot".into(),
            CryptMappingStatus {
                name: "cryptroot".into(),
                type_name: "LUKS2".into(),
                device_path: "/dev/mapper/cryptroot".into(),
                backing_path: "/dev/vd0p2".into(),
                cipher: "aes-xts-plain64".into(),
                key_bits: 512,
                kdf: "argon2id".into(),
                sector_size: 512,
                data_offset: 16 * 1024 * 1024,
                data_size: 64 * 1024 * 1024,
                read_only: false,
                uuid: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into(),
                label: "luksroot".into(),
                dm_minor: 0,
            },
        );

        let fstab = generate_fstab_with_probe(mi, "/mnt", SpecMode::Uuid, &probe);
        let parsed = abi::boot::parse_fstab(&fstab);
        assert_eq!(parsed.len(), 4, "fstab=\n{fstab}");
        assert_eq!(parsed[0].spec, "UUID=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        assert_eq!(parsed[0].file, "/");
        assert!(parsed[0].options.contains("subvol=@"));
        assert_eq!(parsed[1].file, "/home");
        assert!(parsed[1].options.contains("subvol=@home"));
        assert_eq!(parsed[2].file, "/var");
        assert!(parsed[2].options.contains("subvol=@var"));
        assert_eq!(parsed[3].spec, "UUID=1234-ABCD");
        assert_eq!(parsed[3].file, "/boot");
        assert_eq!(parsed[3].vfstype, "vfat");
        assert_eq!(parsed[3].passno, 2);

        let crypttab = generate_crypttab_with_probe(mi, "/mnt", SpecMode::Uuid, &probe);
        let ct_entries = abi::boot::parse_crypttab_strict(&crypttab).unwrap();
        assert_eq!(ct_entries.len(), 1, "crypttab=\n{crypttab}");
        assert_eq!(ct_entries[0].name, "cryptroot");
        assert_eq!(
            ct_entries[0].device,
            "UUID=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        );
        assert_eq!(ct_entries[0].key_file, None);
        assert_eq!(ct_entries[0].options, vec!["luks"]);
    }
}
