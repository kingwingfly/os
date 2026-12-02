//! `os-strap` & `genfstab` — Linux-style explicit sysroot bootstrapper and fstab generator (`#128`).
//!
//! Mirrors Arch Linux's `pacstrap` + `genfstab` workflow for an immutable `/usr` DDI OS:
//! - A freshly formatted local `os-cowfs` volume/subvolume or Cloud sysroot is a plain data disk
//!   until explicitly bootstrapped with an OS layout (`/etc/*`, `/bin -> usr/bin`, `/etc/fstab`
//!   declaring `/boot` ESP + immutable `/usr` DDI) or a native `/usr/bin/init`.
//! - `os-strap <target-dir> ...` initializes `<target-dir>` cleanly and non-destructively (unless
//!   `--force`), and can optionally write a BLS Type #1 entry into `/boot/loader/entries/`.
//! - `genfstab [-U] <target-dir>` inspects `/proc/self/mountinfo` for mounts rooted at
//!   `<target-dir>` and emits standard 6-column `fstab(5)` lines.

use abi::boot::{
    BOOT_DEFAULT_INITRD_PATH, BOOT_DEFAULT_KERNEL_PATH, BOOT_ENTRIES_DIR, BOOT_LOADER_CONF,
    BlsEntry, ESP_VOLUME_ID, FstabEntry, OS_USR_IMAGE_CURRENT, default_crypttab, format_bls_entry,
    format_fstab, format_loader_conf, parse_loader_conf, valid_bls_entry_id,
};
use std::fs;
use std::path::{Path, PathBuf};

const OS_STRAP_USAGE: &str = "\
Usage:
  os-strap <TARGET_DIR> [OPTIONS]

Initialize a mounted local volume/subvolume or Cloud sysroot as a bootable OS root.

Options:
  --root <SPEC>          Root spec for /etc/fstab and optional BLS entry
                         (e.g. cowfs:UUID=..., cloudfs:sr:org:ns:slug, cowfs:sr:org:ns:slug)
  --fstype <TYPE>        Root filesystem type in /etc/fstab (auto-detected from --root; default cowfs)
  --subvol <NAME>        Subvolume name for cowfs root (default: @)
  --usr <SPEC|none>      Immutable /usr DDI selector (default: current; 'none' omits /usr fstab entry)
  --hostname <NAME>      Hostname written to /etc/hostname (default: os)
  --user <NAME>          Initial local user in /etc/passwd & wheel (default: user)
  --boot-entry <ID>      Also create /boot/loader/entries/<ID> (e.g. os-alt.conf)
  --title <TITLE>        BLS title for --boot-entry
  --set-default          Set --boot-entry as default in /boot/loader/loader.conf
  --esp-path <PATH>      ESP mountpoint for --boot-entry (default: /boot)
  --ro                   Mark root as read-only in /etc/fstab & BLS options
  --force                Overwrite existing /etc/fstab and /etc/os-release
  -h, --help             Show this help";

const GENFSTAB_USAGE: &str = "\
Usage:
  genfstab [-U] [-f <MOUNTINFO>] <TARGET_DIR>

Generate Linux /etc/fstab entries from active mounts rooted under <TARGET_DIR>.

Options:
  -U                     Prefer UUID=<id> specs for cowfs volumes when available
  -f <MOUNTINFO>         Alternate mountinfo source (default: /proc/self/mountinfo)
  -h, --help             Show this help";

#[derive(Clone, Debug)]
pub struct StrapOptions {
    pub target_dir: PathBuf,
    pub root_spec: Option<String>,
    pub fstype: Option<String>,
    pub subvol: String,
    pub usr_spec: Option<String>,
    pub hostname: String,
    pub user: String,
    pub boot_entry: Option<String>,
    pub title: Option<String>,
    pub set_default: bool,
    pub esp_path: PathBuf,
    pub read_only: bool,
    pub force: bool,
}

impl Default for StrapOptions {
    fn default() -> Self {
        Self {
            target_dir: PathBuf::new(),
            root_spec: None,
            fstype: None,
            subvol: "@".into(),
            usr_spec: Some(OS_USR_IMAGE_CURRENT.into()),
            hostname: "os".into(),
            user: "user".into(),
            boot_entry: None,
            title: None,
            set_default: false,
            esp_path: PathBuf::from("/boot"),
            read_only: false,
            force: false,
        }
    }
}

fn chmod_best_effort(path: &Path, mode: u32) {
    if os_posix::chmod(path, mode).is_err() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
    }
}

fn chown_best_effort(path: &Path, uid: u32, gid: u32) {
    let _ = os_posix::batch(&[abi::Call::Chown {
        path: path.to_string_lossy().into_owned(),
        uid: Some(uid),
        gid: Some(gid),
        nofollow: false,
    }]);
}

fn ensure_dir_mode(path: &Path, mode: u32) -> Result<(), String> {
    if !path.exists() {
        fs::create_dir_all(path)
            .map_err(|e| format!("mkdir {}: {e}", path.display()))?;
    }
    chmod_best_effort(path, mode);
    Ok(())
}

fn ensure_symlink(link_path: &Path, target: &str) -> Result<(), String> {
    if fs::symlink_metadata(link_path).is_ok() {
        return Ok(());
    }
    if os_posix::symlinkat(Path::new(target), None, link_path).is_ok() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        return std::os::unix::fs::symlink(target, link_path)
            .map_err(|e| format!("symlink {} -> {target}: {e}", link_path.display()));
    }
    #[cfg(not(unix))]
    {
        Err(format!("symlink {} -> {target} failed", link_path.display()))
    }
}

fn write_if_needed(path: &Path, content: &str, mode: u32, force: bool) -> Result<(), String> {
    if !force && path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
    chmod_best_effort(path, mode);
    Ok(())
}

fn infer_fstype_and_fstab_spec(opts: &StrapOptions) -> (String, String, bool) {
    let raw = opts
        .root_spec
        .as_deref()
        .unwrap_or("cowfs:UUID=auto");
    if let Some(uuid) = raw
        .strip_prefix("cowfs:UUID=")
        .or_else(|| raw.strip_prefix("UUID="))
    {
        let fs = opts.fstype.clone().unwrap_or_else(|| "cowfs".into());
        return (format!("UUID={uuid}"), fs, false);
    }
    if let Some(rest) = raw.strip_prefix("cloudfs:") {
        let fs = opts.fstype.clone().unwrap_or_else(|| "cloudfs".into());
        return (rest.to_string(), fs, true);
    }
    if let Some(rest) = raw.strip_prefix("cowfs:sr:") {
        let fs = opts.fstype.clone().unwrap_or_else(|| "cowfs".into());
        return (format!("sr:{rest}"), fs, true);
    }
    if let Some(rest) = raw.strip_prefix("oci:sr:") {
        let fs = opts.fstype.clone().unwrap_or_else(|| "cowfs".into());
        return (format!("sr:{rest}"), fs, true);
    }
    let fs = opts.fstype.clone().unwrap_or_else(|| "cowfs".into());
    let is_net = fs == "cloudfs";
    (raw.to_string(), fs, is_net)
}

/// Core reusable `os-strap` routine (also called by `sysrootctl bootstrap`).
pub fn bootstrap_sysroot(opts: &StrapOptions) -> Result<Vec<String>, String> {
    let root = &opts.target_dir;
    if !root.exists() {
        return Err(format!("target directory does not exist: {}", root.display()));
    }
    if !root.is_dir() {
        return Err(format!("target is not a directory: {}", root.display()));
    }

    let mut summary = Vec::new();

    // 1. Standard Linux FHS directory hierarchy.
    for (rel, mode) in [
        ("etc", 0o755),
        ("etc/cryptsetup-keys.d", 0o700),
        ("boot", 0o755),
        ("usr", 0o755),
        ("proc", 0o555),
        ("sys", 0o555),
        ("dev", 0o755),
        ("run", 0o755),
        ("tmp", 0o1777),
        ("var", 0o755),
        ("var/lib", 0o755),
        ("var/log", 0o755),
        ("var/tmp", 0o1777),
        ("srv", 0o755),
        ("home", 0o755),
        ("root", 0o700),
        ("mnt", 0o755),
        ("mnt/local", 0o755),
        ("mnt/shared", 0o755),
        ("mnt/public", 0o755),
        ("mnt/sysroots", 0o755),
        ("opt", 0o755),
        ("opt/private", 0o755),
    ] {
        ensure_dir_mode(&root.join(rel), mode)?;
    }

    // 2. Usr-merge compatibility symlinks.
    for (name, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/bin"),
        ("lib", "usr/lib"),
        ("lib64", "usr/lib"),
    ] {
        ensure_symlink(&root.join(name), target)?;
    }

    // 3. Base `/etc` files (accounts, sudoers, os-release, hostname, fuse.conf, crypttab).
    let user = opts.user.trim();
    let user_home = format!("/home/{user}");
    let user_home_host = root.join("home").join(user);
    ensure_dir_mode(&user_home_host, 0o750)?;
    chown_best_effort(&user_home_host, 1000, 1000);

    let passwd_text = format!(
        "root:x:0:0:root:/root:/bin/sh\n{user}:x:1000:1000:{user}:{user_home}:/bin/sh\nexportd:x:998:998:Export service:/nonexistent:/sbin/nologin\nnobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin\n"
    );
    let group_text = format!(
        "root:x:0:\nwheel:x:10:root,{user}\nusers:x:100:{user}\n{user}:x:1000:\nexportd:x:998:\nnogroup:x:65534:\n"
    );
    let shadow_text = format!(
        "root:!:19000:0:99999:7:::\n{user}:!:19000:0:99999:7:::\nexportd:*:19000:0:99999:7:::\nnobody:!:19000:0:99999:7:::\n"
    );
    let sudoers_text = "root ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) NOPASSWD: ALL\n";
    let os_release_text = "NAME=\"OS\"\nID=os\nVERSION=\"2.0\"\nPRETTY_NAME=\"OS 2.0 (Bootstrapped Sysroot)\"\n";
    let hostname_text = format!("{}\n", opts.hostname.trim());
    let fuse_conf_text = "# Allow non-root shared FUSE mounts when explicitly configured.\n# user_allow_other\n";

    write_if_needed(&root.join("etc/os-release"), os_release_text, 0o644, opts.force)?;
    write_if_needed(&root.join("etc/hostname"), &hostname_text, 0o644, opts.force)?;
    write_if_needed(&root.join("etc/passwd"), &passwd_text, 0o644, false)?;
    write_if_needed(&root.join("etc/group"), &group_text, 0o644, false)?;
    write_if_needed(&root.join("etc/shadow"), &shadow_text, 0o600, false)?;
    write_if_needed(&root.join("etc/sudoers"), sudoers_text, 0o440, false)?;
    write_if_needed(&root.join("etc/fuse.conf"), fuse_conf_text, 0o644, false)?;
    write_if_needed(&root.join("etc/crypttab"), &default_crypttab(), 0o600, false)?;

    // 4. Generate `/etc/fstab` referencing `/`, independent `/boot` ESP, and optional immutable `/usr` DDI.
    let (fstab_spec, vfstype, is_net) = infer_fstype_and_fstab_spec(opts);
    let mut root_opts = vec![if opts.read_only { "ro" } else { "rw" }.to_string()];
    if vfstype == "cowfs" {
        root_opts.push("relatime".into());
        root_opts.push(format!("subvol={}", opts.subvol));
    }
    if is_net {
        root_opts.push("_netdev".into());
    }
    let mut fstab_entries = vec![
        FstabEntry {
            spec: fstab_spec,
            file: "/".into(),
            vfstype,
            options: root_opts.join(","),
            freq: 0,
            passno: 1,
        },
        FstabEntry {
            spec: format!("UUID={ESP_VOLUME_ID}"),
            file: "/boot".into(),
            vfstype: "cowfs".into(),
            options: "rw,relatime,subvol=@".into(),
            freq: 0,
            passno: 2,
        },
    ];
    if let Some(ref usr_spec) = opts.usr_spec {
        fstab_entries.push(FstabEntry {
            spec: "os-base".into(),
            file: "/usr".into(),
            vfstype: "image".into(),
            options: format!("ro,os.usr={usr_spec}"),
            freq: 0,
            passno: 0,
        });
    }
    fstab_entries.push(FstabEntry {
        spec: "tmpfs".into(),
        file: "/tmp".into(),
        vfstype: "tmpfs".into(),
        options: "rw,nosuid,nodev,mode=1777".into(),
        freq: 0,
        passno: 0,
    });
    fstab_entries.push(FstabEntry {
        spec: "cloud-public".into(),
        file: "/mnt/public".into(),
        vfstype: "sharefs".into(),
        options: "ro,nosuid,nodev,nofail,_netdev".into(),
        freq: 0,
        passno: 0,
    });
    write_if_needed(
        &root.join("etc/fstab"),
        &format_fstab(&fstab_entries),
        0o644,
        opts.force,
    )?;
    summary.push(format!("bootstrapped OS layout in {}", root.display()));

    // 5. Optionally write a BLS entry into the shared `/boot` ESP.
    if let Some(ref raw_id) = opts.boot_entry {
        let id = if raw_id.ends_with(".conf") {
            raw_id.clone()
        } else {
            format!("{raw_id}.conf")
        };
        if !valid_bls_entry_id(&id) {
            return Err(format!("invalid BLS entry id '{id}'"));
        }
        let root_arg = opts
            .root_spec
            .as_deref()
            .ok_or("--boot-entry requires --root <SPEC>")?;
        let mut cmd_parts = vec![
            format!("root={root_arg}"),
            if opts.read_only { "ro" } else { "rw" }.to_string(),
        ];
        if (root_arg.starts_with("cowfs:") || root_arg.starts_with("UUID="))
            && !root_arg.starts_with("cloudfs:")
        {
            cmd_parts.push(format!("rootflags=subvol={}", opts.subvol));
        }
        if let Some(ref usr_spec) = opts.usr_spec {
            cmd_parts.push(format!("os.usr={usr_spec}"));
        }
        cmd_parts.push("init=/usr/bin/init".into());

        let entry = BlsEntry {
            id: id.clone(),
            title: opts
                .title
                .clone()
                .unwrap_or_else(|| format!("OS ({})", id.trim_end_matches(".conf"))),
            version: Some("2.0.0-os".into()),
            machine_id: None,
            sort_key: Some(
                if root_arg.starts_with("cloudfs:")
                    || root_arg.starts_with("cowfs:sr:")
                    || root_arg.starts_with("oci:sr:")
                {
                    "os-cloud".into()
                } else {
                    "os".into()
                },
            ),
            linux: BOOT_DEFAULT_KERNEL_PATH
                .strip_prefix("/boot")
                .unwrap_or(BOOT_DEFAULT_KERNEL_PATH)
                .into(),
            initrd: vec![
                BOOT_DEFAULT_INITRD_PATH
                    .strip_prefix("/boot")
                    .unwrap_or(BOOT_DEFAULT_INITRD_PATH)
                    .into(),
            ],
            options: vec![cmd_parts.join(" ")],
            architecture: Some("wasm32".into()),
        };

        let entries_dir = opts.esp_path.join("loader/entries");
        fs::create_dir_all(&entries_dir)
            .map_err(|e| format!("mkdir {}: {e}", entries_dir.display()))?;
        let entry_path = entries_dir.join(&id);
        fs::write(&entry_path, format_bls_entry(&entry))
            .map_err(|e| format!("write {}: {e}", entry_path.display()))?;
        summary.push(format!("wrote BLS entry {}", entry_path.display()));

        if opts.set_default {
            let loader_path = opts.esp_path.join(
                BOOT_LOADER_CONF
                    .strip_prefix("/boot/")
                    .unwrap_or("loader/loader.conf"),
            );
            let mut cfg = fs::read_to_string(&loader_path)
                .map(|s| parse_loader_conf(&s))
                .unwrap_or_default();
            cfg.default = Some(id.clone());
            fs::write(&loader_path, format_loader_conf(&cfg))
                .map_err(|e| format!("write {}: {e}", loader_path.display()))?;
            summary.push(format!("set default boot entry to {id}"));
        }
        let _ = BOOT_ENTRIES_DIR;
    }

    Ok(summary)
}

pub fn run_os_strap(args: &[String]) -> i32 {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{OS_STRAP_USAGE}");
        return 0;
    }
    let mut opts = StrapOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --root requires a value");
                    return 2;
                };
                opts.root_spec = Some(v.clone());
            }
            "--fstype" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --fstype requires a value");
                    return 2;
                };
                opts.fstype = Some(v.clone());
            }
            "--subvol" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --subvol requires a value");
                    return 2;
                };
                opts.subvol = v.trim_start_matches('/').to_string();
            }
            "--usr" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --usr requires a value");
                    return 2;
                };
                opts.usr_spec = if v == "none" { None } else { Some(v.clone()) };
            }
            "--hostname" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --hostname requires a value");
                    return 2;
                };
                opts.hostname = v.clone();
            }
            "--user" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --user requires a value");
                    return 2;
                };
                opts.user = v.clone();
            }
            "--boot-entry" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --boot-entry requires a value");
                    return 2;
                };
                opts.boot_entry = Some(v.clone());
            }
            "--title" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --title requires a value");
                    return 2;
                };
                opts.title = Some(v.clone());
            }
            "--esp-path" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("os-strap: --esp-path requires a value");
                    return 2;
                };
                opts.esp_path = PathBuf::from(v);
            }
            "--set-default" => opts.set_default = true,
            "--ro" => opts.read_only = true,
            "--force" => opts.force = true,
            other if other.starts_with('-') => {
                eprintln!("os-strap: unknown option '{other}'");
                return 2;
            }
            pos => {
                if opts.target_dir.as_os_str().is_empty() {
                    opts.target_dir = PathBuf::from(pos);
                } else {
                    eprintln!("os-strap: unexpected positional argument '{pos}'");
                    return 2;
                }
            }
        }
        i += 1;
    }
    if opts.target_dir.as_os_str().is_empty() {
        eprintln!("os-strap: missing <TARGET_DIR>\n{OS_STRAP_USAGE}");
        return 2;
    }
    match bootstrap_sysroot(&opts) {
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            0
        }
        Err(err) => {
            eprintln!("os-strap: {err}");
            1
        }
    }
}

/// Generate Linux `fstab(5)` text from a `mountinfo` snapshot rooted at `target_root`.
pub fn generate_fstab_from_mountinfo(
    mountinfo: &str,
    target_root: &str,
    prefer_uuid: bool,
) -> String {
    let norm_root = {
        let trimmed = target_root.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    };
    let mut entries = Vec::new();
    for line in mountinfo.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(sep) = cols.iter().position(|c| *c == "-") else {
            continue;
        };
        if cols.len() < sep + 4 || sep < 6 {
            continue;
        }
        let target = abi::mount_ctl::unescape_mountinfo(cols[4]);
        let fstype = cols[sep + 1];
        let source = abi::mount_ctl::unescape_mountinfo(cols[sep + 2]);
        let mount_opts = cols[5];

        if matches!(
            fstype,
            "proc"
                | "sysfs"
                | "devtmpfs"
                | "devpts"
                | "cgroup2"
                | "securityfs"
                | "debugfs"
                | "mqueue"
        ) {
            continue;
        }

        let rel_target = if norm_root == "/" {
            target.clone()
        } else if target == norm_root {
            "/".to_string()
        } else if let Some(rest) = target.strip_prefix(&format!("{norm_root}/")) {
            format!("/{rest}")
        } else {
            continue;
        };

        let spec = if prefer_uuid {
            if let Some(uuid) = source
                .strip_prefix("cowfs:")
                .or_else(|| source.strip_prefix("volume:"))
            {
                let base_uuid = uuid.split(':').next().unwrap_or(uuid);
                format!("UUID={base_uuid}")
            } else {
                source.clone()
            }
        } else {
            source.clone()
        };

        let passno = if rel_target == "/" {
            1
        } else if rel_target == "/boot" {
            2
        } else {
            0
        };

        let mut opts_list: Vec<String> = mount_opts
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if fstype == "cloud" || fstype == "cloudfs" || source.starts_with("cloud") {
            if !opts_list.iter().any(|o| o == "_netdev") {
                opts_list.push("_netdev".into());
            }
        }
        if fstype == "image" && rel_target == "/usr" && !opts_list.iter().any(|o| o.starts_with("os.usr=")) {
            opts_list.push(format!("os.usr={OS_USR_IMAGE_CURRENT}"));
        }

        entries.push(FstabEntry {
            spec,
            file: rel_target,
            vfstype: if fstype == "cloud" {
                "cloudfs".into()
            } else {
                fstype.to_string()
            },
            options: opts_list.join(","),
            freq: 0,
            passno,
        });
    }
    format_fstab(&entries)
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
    fn os_strap_creates_bootable_fhs_fstab_and_bls_entry() {
        let base = std::env::temp_dir().join(format!("os-strap-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let target = base.join("mnt-root");
        let esp = base.join("esp");
        fs::create_dir_all(&target).unwrap();
        fs::create_dir_all(&esp).unwrap();

        let opts = StrapOptions {
            target_dir: target.clone(),
            root_spec: Some("cloudfs:sr:acme:prod:app".into()),
            fstype: None,
            subvol: "@".into(),
            usr_spec: Some("current".into()),
            hostname: "acme-app".into(),
            user: "alice".into(),
            boot_entry: Some("os-cloud-acme-prod-app.conf".into()),
            title: Some("Acme Prod App".into()),
            set_default: true,
            esp_path: esp.clone(),
            read_only: false,
            force: true,
        };
        let lines = bootstrap_sysroot(&opts).unwrap();
        assert!(lines.len() >= 3);

        assert!(target.join("etc/os-release").is_file());
        assert_eq!(fs::read_to_string(target.join("etc/hostname")).unwrap(), "acme-app\n");
        let fstab = fs::read_to_string(target.join("etc/fstab")).unwrap();
        assert!(fstab.contains("sr:acme:prod:app"));
        assert!(fstab.contains("UUID=os-esp-boot-v1"));
        assert!(fstab.contains("/usr"));
        assert_eq!(
            abi::boot::parse_usr_image_spec("root=cloudfs:sr:acme:prod:app rw", Some(&fstab))
                .as_deref(),
            Some("current")
        );
        assert_eq!(
            fs::read_link(target.join("bin")).unwrap().to_str(),
            Some("usr/bin")
        );

        let bls_text = fs::read_to_string(esp.join("loader/entries/os-cloud-acme-prod-app.conf")).unwrap();
        let bls = abi::boot::parse_bls_entry("os-cloud-acme-prod-app.conf", &bls_text).unwrap();
        assert_eq!(bls.title, "Acme Prod App");
        assert!(bls.cmdline().contains("root=cloudfs:sr:acme:prod:app"));
        assert!(bls.cmdline().contains("os.usr=current"));

        let loader = parse_loader_conf(&fs::read_to_string(esp.join("loader/loader.conf")).unwrap());
        assert_eq!(loader.default.as_deref(), Some("os-cloud-acme-prod-app.conf"));

        let _ = fs::remove_dir_all(&base);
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
}
