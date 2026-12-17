//! `genfstab` — Linux `fstab(5)` generator from active mountinfo snapshots.
//!
//! Inspects `/proc/self/mountinfo` (or an explicit `-f <MOUNTINFO>` file) for mounts rooted at
//! `<TARGET_DIR>` and emits standard 6-column `fstab(5)` entries.

use abi::boot::{FstabEntry, OS_USR_IMAGE_CURRENT, format_fstab};
use std::fs;

const GENFSTAB_USAGE: &str = "\
Usage:
  genfstab [-U] [-f <MOUNTINFO>] <TARGET_DIR>

Generate Linux /etc/fstab entries from active mounts rooted under <TARGET_DIR>.

Options:
  -U                     Prefer UUID=<id> specs for cowfs volumes when available
  -f <MOUNTINFO>         Alternate mountinfo source (default: /proc/self/mountinfo)
  -h, --help             Show this help";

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

/// Generate Linux `fstab(5)` text from a `mountinfo` snapshot rooted at `target_root`.
pub fn generate_fstab_from_mountinfo(
    mountinfo: &str,
    target_root: &str,
    prefer_uuid: bool,
) -> String {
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

        let spec = if prefer_uuid {
            if let Some(rest) = m
                .source
                .strip_prefix("cowfs:")
                .or_else(|| m.source.strip_prefix("volume:"))
            {
                if rest.starts_with("sr:") {
                    rest.to_string()
                } else {
                    let base_uuid = rest.split(':').next().unwrap_or(rest);
                    format!("UUID={base_uuid}")
                }
            } else {
                m.source.clone()
            }
        } else {
            m.source.clone()
        };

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

pub fn run_genfstab(args: &[String]) -> i32 {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{GENFSTAB_USAGE}");
        return 0;
    }
    let mut prefer_uuid = false;
    let mut mountinfo_path = "/proc/self/mountinfo".to_string();
    let mut target: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-U" => prefer_uuid = true,
            "-f" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("genfstab: -f requires a path");
                    return 2;
                };
                mountinfo_path = p.clone();
            }
            other if other.starts_with('-') => {
                eprintln!("genfstab: unknown option '{other}'");
                return 2;
            }
            pos => {
                if target.is_none() {
                    target = Some(pos.to_string());
                } else {
                    eprintln!("genfstab: unexpected argument '{pos}'");
                    return 2;
                }
            }
        }
        i += 1;
    }
    let Some(target) = target else {
        eprintln!("genfstab: missing <TARGET_DIR>\n{GENFSTAB_USAGE}");
        return 2;
    };
    let raw = match fs::read_to_string(&mountinfo_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("genfstab: read {mountinfo_path}: {e}");
            return 1;
        }
    };
    print!("{}", generate_fstab_from_mountinfo(&raw, &target, prefer_uuid));
    0
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Root preserves subvol=@alt from mount_root/super_opts.
        assert_eq!(parsed[0].spec, "UUID=vol-alt");
        assert_eq!(parsed[0].file, "/");
        assert_eq!(parsed[0].vfstype, "cowfs");
        assert!(parsed[0].options.contains("subvol=@alt"));

        // /boot respects superblock `ro` ceiling AND preserves subvol=@boot from source!
        assert_eq!(parsed[1].spec, "UUID=os-esp-boot-v1");
        assert_eq!(parsed[1].file, "/boot");
        assert!(parsed[1].options.split(',').any(|o| o == "ro"));
        assert!(!parsed[1].options.split(',').any(|o| o == "rw"));
        assert!(parsed[1].options.contains("subvol=@boot"));

        // /usr preserves os.usr=release:2.1 from super_opts (never overwritten with current).
        assert_eq!(parsed[2].file, "/usr");
        assert!(parsed[2].options.contains("os.usr=release:2.1"));
        assert!(!parsed[2].options.contains("os.usr=current"));

        // /tmp preserves mode=1777 from super_opts without duplicating rw.
        assert_eq!(parsed[3].file, "/tmp");
        assert!(parsed[3].options.contains("mode=1777"));
        assert_eq!(
            parsed[3].options.split(',').filter(|o| *o == "rw").count(),
            1
        );

        // Bind mount /@alt/srv/data -> /var/data reconstructed as none + bind from /srv/data!
        assert_eq!(parsed[4].spec, "/srv/data");
        assert_eq!(parsed[4].file, "/var/data");
        assert_eq!(parsed[4].vfstype, "none");
        assert!(parsed[4].options.split(',').any(|o| o == "bind"));
        assert!(parsed[4].options.split(',').any(|o| o == "ro"));
        assert!(!parsed[4].options.split(',').any(|o| o == "rw"));

        // Unresolvable cross-root bind mount is commented instead of emitted as bogus whole-fs mount.
        assert!(out.contains("skipped unresolvable bind mount /var/unresolvable"));
    }
}
