#![forbid(unsafe_code)]
//! Transactional, root-only, DDI-backed `pacstrap` bootstrapper.
//!
//! Bootstraps a prepared target root (`/mnt`) + `/mnt/boot` ESP (and `@`/`@home`/`@var` subvolumes
//! plus optional LUKS2 `crypttab`) strictly from dual-PQC-verified (`ML-DSA-87 + SLH-DSA-SHA2-256s`,
//! SHA-384) immutable DDIs and signed UKI/kernel bundles:
//! - Verifies every signature against a pinned trust anchor BEFORE writing a single byte.
//! - Seeds clean root-only `/etc/{passwd,group,shadow,sudoers}` (zero UID 1000 `user`, zero `NOPASSWD`).
//! - Never unpacks unsigned mutable tarballs into `/usr`.
//! - Writes signed UKI/kernel, initramfs, and BLS Type #1 entry + `loader.conf` matching Stage 0/1.
//! - Validates a shared `VerifiedBootPlan` proving the target root + ESP + optional crypttab form a
//!   genuinely cold-bootable Amutable system!

use crate::bless_boot::{BootCtlBackend, JsonMode, OsBootCtlBackend};
use crate::deployment::{
    ExpectedPackageIdentity, LocalPublisherPin, VerifiedDdiArtifact, parse_publisher_pins,
    publish_staged_ddi_slot, read_esp_security_state, set_path_mode, stage_ddi_in_journal,
    target_relative_posix_path, verify_ddi_artifact_strict, verify_dual_initramfs_descriptor_bytes,
    verify_dual_kernel_descriptor_bytes,
};
use crate::genfstab::GenfstabProbe;
use abi::boot::{
    BOOT_DEFAULT_INITRD_PATH, BOOT_DEFAULT_KERNEL_PATH, BlsEntry, BlsEntrySource, ESP_VOLUME_ID,
    FstabEntry, OS_USR_IMAGE_CURRENT, VERIFIED_BOOT_PLAN_ESP_REL, VERIFIED_BOOT_PLAN_VERSION,
    VerifiedBootPlan, WasmKernelDescriptor, default_crypttab, format_bls_entry, format_fstab,
    format_loader_conf, format_qualified_bls_id, parse_bls_entry_with_source,
    parse_crypttab_strict, parse_loader_conf, parse_root_target_from_cmdline,
    resolve_effective_cmdline_with_kernel, valid_bls_entry_id,
};
use abi::boot_ctl::SecurityStateRecord;
use cowfs::oci_client::{DdiKind, Trust};
use os_core::bootstrap::{
    DEFAULT_FUSE_CONF, DEFAULT_PACMAN_CONF, FHS_BOOTSTRAP_DIRS, ROOT_ONLY_GROUP, ROOT_ONLY_PASSWD,
    ROOT_ONLY_SHADOW, ROOT_ONLY_SUDOERS, USR_MERGE_SYMLINKS, verify_root_only_accounts,
};
use os_package::PublisherPin;
use os_package::app_launch::{APP_LAUNCH_DESCRIPTOR_VERSION, AppLaunchDescriptor, AppMountPolicy};
use os_package::deployment::{DeploymentJournalEntry, DeploymentJournalStore, DeploymentState};
use os_package::index::{
    IndexFreshnessPolicy, PackageTargetRole, verify_repo_index, verify_trust_anchor_bytes,
};
use os_package::resolver::{
    InstallScope, InstalledPackageRecord, ResolveLimits, resolve_install,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const FORBIDDEN_BYPASS_FLAGS: &[&str] = &[
    "--no-verify",
    "--skip-verify",
    "--allow-unsigned",
    "--unsigned",
    "--ignore-ttl",
    "--skip-ttl",
    "--allow-expired",
    "--allow-downgrade",
    "--force-downgrade",
    "--insecure",
    "--unsafe",
    "--no-check",
    "--bypass-verify",
    "--bypass-signature",
    "--force",
];

pub const USAGE: &str = "\
Usage: pacstrap [OPTIONS] <TARGET_ROOT> [PACKAGES...]

Transactionally bootstrap a prepared target root and ESP from dual-PQC-verified
(ML-DSA-87 + SLH-DSA-SHA2-256s, SHA-384) immutable DDIs and signed UKI/kernel bundles.

Options:
  -K                     initialize and pin /etc/os-trust & /boot/trust.json in target
  --source DIR           verified repository/bundle directory containing signed repo.index.json + DDIs
  --trust FILE           pinned os.trust JSON anchor (default /etc/os-trust/os.trust.json)
  --pin FILE             optional pinned publisher-pins JSON for org/private packages
  --esp DIR              target ESP mountpoint (default <TARGET_ROOT>/boot)
  --root SPEC            explicit root= spec (e.g. cowfs:UUID=<uuid>; auto-detected from mountinfo)
  --subvol NAME          root subvolume name (default @)
  --esp-uuid UUID        explicit ESP volume/filesystem UUID (auto-detected when mounted)
  --cryptroot MAP:UUID   LUKS2 root mapping <mapper_name>:<luks_uuid> (auto-detected from crypttab/mountinfo)
  --hostname NAME        initial /etc/hostname (default os)
  --boot-entry ID        BLS entry filename (default os-local.conf)
  --title TITLE          BLS entry title (default OS)
  --seal                 recompute & stamp trusted.cowfs.{role,layout_version,etc_sha384} on <TARGET_ROOT>
  --json[=pretty|short]  emit structured JSON including VerifiedBootPlan
  -h, --help             display this help and exit

Security:
  - Verifies dual ML-DSA-87 + SLH-DSA-SHA2-256s signatures BEFORE writing anything to target.
  - Seeds clean root-only /etc/{passwd,group,shadow,sudoers} (zero UID 1000 user, zero NOPASSWD).
  - Never extracts mutable tarballs into /usr; validates a cold-bootable VerifiedBootPlan.";

#[derive(Clone, Debug)]
pub struct PacstrapOptions {
    pub target_root: PathBuf,
    pub packages: Vec<String>,
    pub init_trust_keyring: bool,
    pub source_dir: Option<PathBuf>,
    pub trust_path: Option<PathBuf>,
    pub pins_path: Option<PathBuf>,
    pub esp_dir: Option<PathBuf>,
    pub root_spec: Option<String>,
    pub subvol: String,
    pub esp_uuid: Option<String>,
    pub cryptroot: Option<(String, String)>,
    pub hostname: String,
    pub boot_entry_id: String,
    pub title: String,
    pub json: JsonMode,
}

#[derive(Clone, Debug)]
pub enum PacstrapAction {
    Help(String),
    Run(Box<PacstrapOptions>),
    Seal {
        target_root: PathBuf,
        json: JsonMode,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacstrapReport {
    pub target_root: String,
    pub esp_dir: String,
    pub installed_packages: Vec<String>,
    pub bls_entry_path: String,
    pub verified_boot_plan: VerifiedBootPlan,
    pub root_only_etc_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etc_sha384: Option<String>,
}

/// Optional host environment hooks allowing deterministic tests without real `/proc/self/mountinfo`.
pub struct PacstrapHostEnv<'a> {
    pub mountinfo: Option<String>,
    pub probe: Option<&'a dyn GenfstabProbe>,
    pub security_state: SecurityStateRecord,
    /// Optional deterministic test clock (never exposed as a CLI flag).
    pub now_override: Option<u64>,
}

impl Default for PacstrapHostEnv<'_> {
    fn default() -> Self {
        Self {
            mountinfo: None,
            probe: None,
            security_state: SecurityStateRecord::new(),
            now_override: None,
        }
    }
}

fn is_forbidden_flag(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    FORBIDDEN_BYPASS_FLAGS.contains(&key)
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn parse_args(args: &[String]) -> Result<PacstrapAction, (String, i32)> {
    const PROG: &str = "pacstrap";
    let mut init_trust_keyring = false;
    let mut source_dir: Option<PathBuf> = None;
    let mut trust_path: Option<PathBuf> = None;
    let mut pins_path: Option<PathBuf> = None;
    let mut esp_dir: Option<PathBuf> = None;
    let mut root_spec: Option<String> = None;
    let mut subvol = "@".to_string();
    let mut esp_uuid: Option<String> = None;
    let mut cryptroot: Option<(String, String)> = None;
    let mut hostname = "os".to_string();
    let mut boot_entry_id = abi::boot::BOOT_DEFAULT_ENTRY_ID.to_string();
    let mut title = "OS".to_string();
    let mut seal_only = false;
    let mut json = JsonMode::Off;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if matches!(arg.as_str(), "-h" | "--help" | "help") {
            return Ok(PacstrapAction::Help(USAGE.to_string()));
        }
        if is_forbidden_flag(arg) {
            return Err((
                format!(
                    "{PROG}: option '{arg}' is forbidden (dual PQC verification and anti-rollback cannot be bypassed)"
                ),
                2,
            ));
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };
        let take_val = |idx: &mut usize, inline: Option<&str>, name: &str| -> Result<String, (String, i32)> {
            if let Some(v) = inline {
                return Ok(v.to_string());
            }
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| (format!("{PROG}: {name} requires a value"), 2))
        };

        match flag {
            "-K" => init_trust_keyring = true,
            "--source" | "--bundle" | "--repo" => {
                source_dir = Some(PathBuf::from(take_val(&mut i, inline, flag)?));
            }
            "--trust" => {
                trust_path = Some(PathBuf::from(take_val(&mut i, inline, flag)?));
            }
            "--pin" | "--pins" => {
                pins_path = Some(PathBuf::from(take_val(&mut i, inline, flag)?));
            }
            "--esp" | "--esp-path" => {
                esp_dir = Some(PathBuf::from(take_val(&mut i, inline, flag)?));
            }
            "--root" => {
                root_spec = Some(take_val(&mut i, inline, flag)?);
            }
            "--subvol" => {
                subvol = take_val(&mut i, inline, flag)?;
            }
            "--esp-uuid" => {
                esp_uuid = Some(take_val(&mut i, inline, flag)?);
            }
            "--cryptroot" => {
                let raw = take_val(&mut i, inline, flag)?;
                let Some((mapper, uuid)) = raw.split_once(':') else {
                    return Err((
                        format!("{PROG}: --cryptroot expects <mapper_name>:<luks_uuid>"),
                        2,
                    ));
                };
                if !abi::boot::valid_mapper_name(mapper) || uuid.trim().is_empty() {
                    return Err((
                        format!("{PROG}: invalid --cryptroot '{raw}'"),
                        2,
                    ));
                }
                cryptroot = Some((mapper.to_string(), uuid.trim().to_string()));
            }
            "--hostname" => {
                hostname = take_val(&mut i, inline, flag)?;
                if !valid_hostname(&hostname) {
                    return Err((format!("{PROG}: invalid hostname '{hostname}'"), 2));
                }
            }
            "--boot-entry" => {
                let raw = take_val(&mut i, inline, flag)?;
                let id = if raw.ends_with(".conf") {
                    raw
                } else {
                    format!("{raw}.conf")
                };
                if !valid_bls_entry_id(&id) {
                    return Err((format!("{PROG}: invalid BLS entry id '{id}'"), 2));
                }
                boot_entry_id = id;
            }
            "--title" => {
                title = take_val(&mut i, inline, flag)?;
                if title.trim().is_empty() || title.chars().any(char::is_control) {
                    return Err((format!("{PROG}: invalid BLS title"), 2));
                }
            }
            "--seal" => {
                seal_only = true;
            }
            "--json" => {
                json = match inline.unwrap_or("pretty") {
                    "pretty" => JsonMode::Pretty,
                    "short" => JsonMode::Short,
                    "off" => JsonMode::Off,
                    other => {
                        return Err((
                            format!("{PROG}: invalid --json mode '{other}' (expected pretty|short|off)"),
                            2,
                        ));
                    }
                };
            }
            other if other.starts_with('-') => {
                return Err((format!("{PROG}: unsupported option '{other}'"), 2));
            }
            word => positional.push(word.to_string()),
        }
        i += 1;
    }

    if positional.is_empty() {
        return Err((format!("{PROG}: missing required <TARGET_ROOT>\n{USAGE}"), 2));
    }
    let target_root = PathBuf::from(positional.remove(0));
    if seal_only {
        if !positional.is_empty() {
            return Err((
                format!("{PROG}: --seal expects only <TARGET_ROOT>"),
                2,
            ));
        }
        return Ok(PacstrapAction::Seal { target_root, json });
    }
    let packages = if positional.is_empty() {
        vec!["base".to_string()]
    } else {
        positional
    };

    Ok(PacstrapAction::Run(Box::new(PacstrapOptions {
        target_root,
        packages,
        init_trust_keyring,
        source_dir,
        trust_path,
        pins_path,
        esp_dir,
        root_spec,
        subvol,
        esp_uuid,
        cryptroot,
        hostname,
        boot_entry_id,
        title,
        json,
    })))
}

struct VerifiedBootArtifacts {
    kernel_bytes: Vec<u8>,
    kernel_sig_bytes: Vec<u8>,
    kernel_desc: WasmKernelDescriptor,
    initramfs_bytes: Option<Vec<u8>>,
    initramfs_sig_bytes: Option<Vec<u8>>,
}

struct DetectedTopology {
    root_uuid: Option<String>,
    subvol: String,
    esp_uuid: Option<String>,
    esp_fstype: String,
    cryptroot: Option<(String, String)>,
    home_subvol: Option<String>,
    var_subvol: Option<String>,
}

/// Detect root UUID, subvolume, ESP UUID/fstype, companion `@home`/`@var` subvolumes, and optional
/// cryptroot mapping from `/proc/self/mountinfo` and `GenfstabProbe` when not explicitly passed.
fn autodetect_target_topology(
    opts: &PacstrapOptions,
    esp_dir: &Path,
    env: &PacstrapHostEnv<'_>,
) -> DetectedTopology {
    let mut root_uuid: Option<String> = opts
        .root_spec
        .as_deref()
        .and_then(|s| s.strip_prefix("cowfs:UUID=").or_else(|| s.strip_prefix("UUID=")))
        .filter(|u| !u.is_empty() && *u != "auto")
        .map(str::to_string);
    let mut subvol = opts.subvol.clone();
    let mut esp_uuid = opts.esp_uuid.clone();
    let mut esp_fstype = "cowfs".to_string();
    let mut cryptroot = opts.cryptroot.clone();
    let mut home_subvol: Option<String> = None;
    let mut var_subvol: Option<String> = None;

    let mountinfo_text = env
        .mountinfo
        .clone()
        .or_else(|| fs::read_to_string("/proc/self/mountinfo").ok());

    if let (Some(mi), Some(probe)) = (mountinfo_text.as_deref(), env.probe) {
        let target_norm = opts.target_root.to_string_lossy().trim_end_matches('/').to_string();
        let esp_norm = esp_dir.to_string_lossy().trim_end_matches('/').to_string();
        let home_norm = format!("{target_norm}/home");
        let var_norm = format!("{target_norm}/var");
        for line in mi.lines() {
            let Some((left, right)) = line.split_once(" - ") else {
                continue;
            };
            let lcols: Vec<&str> = left.split_whitespace().collect();
            let rcols: Vec<&str> = right.split_whitespace().collect();
            if lcols.len() < 5 || rcols.len() < 2 {
                continue;
            }
            let root_field = lcols[3];
            let mp = lcols[4].trim_end_matches('/');
            let fstype = rcols[0];
            let source = rcols[1];
            let super_opts = rcols.get(2).copied().unwrap_or("");
            let opt_subvol = super_opts
                .split(',')
                .find_map(|tok| tok.trim().strip_prefix("subvol="))
                .map(|sv| sv.trim_start_matches('/'))
                .filter(|sv| !sv.is_empty());

            if mp == target_norm {
                if let Some(sv) = opt_subvol.or_else(|| root_field.strip_prefix('/').filter(|s| !s.is_empty()))
                    && opts.subvol == "@"
                {
                    subvol = sv.to_string();
                }
                if root_uuid.is_none()
                    && let Some(p) = probe.probe_block(source)
                    && let Some(u) = p.uuid
                {
                    root_uuid = Some(u);
                }
                if cryptroot.is_none()
                    && let Some(mapper) = source.strip_prefix("/dev/mapper/")
                    && let Some(dm) = probe.dm_status(mapper)
                {
                    let luks_uuid = probe
                        .probe_block(&dm.backing_path)
                        .and_then(|p| p.luks_uuid.or(p.uuid))
                        .unwrap_or_else(|| dm.uuid.clone());
                    if !luks_uuid.is_empty() {
                        cryptroot = Some((mapper.to_string(), luks_uuid));
                    }
                }
            } else if mp == esp_norm {
                if fstype == "vfat" {
                    esp_fstype = "vfat".to_string();
                }
                if let Some(p) = probe.probe_block(source) {
                    if p.fstype.as_deref() == Some("vfat") {
                        esp_fstype = "vfat".to_string();
                    }
                    if esp_uuid.is_none()
                        && let Some(u) = p.uuid
                    {
                        esp_uuid = Some(u);
                    }
                }
            } else if mp == home_norm && fstype == "cowfs" {
                if let Some(sv) = opt_subvol.or_else(|| root_field.strip_prefix('/').filter(|s| !s.is_empty())) {
                    home_subvol = Some(sv.to_string());
                }
            } else if mp == var_norm && fstype == "cowfs" {
                if let Some(sv) = opt_subvol.or_else(|| root_field.strip_prefix('/').filter(|s| !s.is_empty())) {
                    var_subvol = Some(sv.to_string());
                }
            }
        }
    }

    // Also inspect an already-written `<TARGET_ROOT>/etc/crypttab` if cryptroot wasn't supplied.
    if cryptroot.is_none() {
        let ct_path = opts.target_root.join("etc/crypttab");
        if let Ok(ct_text) = fs::read_to_string(&ct_path)
            && let Ok(entries) = parse_crypttab_strict(&ct_text)
            && let Some(first) = entries.first()
            && let Some(uuid) = first.device.strip_prefix("UUID=")
        {
            cryptroot = Some((first.name.clone(), uuid.to_string()));
        }
    }

    DetectedTopology {
        root_uuid,
        subvol,
        esp_uuid,
        esp_fstype,
        cryptroot,
        home_subvol,
        var_subvol,
    }
}

/// Compute the deterministic `os.amutable.etc.v1` SHA-384 digest over `<target_root>/etc`,
/// matching `os-native`'s `compute_cowfs_etc_sha384` and `client-kernel`'s
/// `compute_canonical_etc_sha384` byte-for-byte.
pub fn compute_dir_etc_sha384(target_root: &Path) -> Result<String, String> {
    let etc_fs_path = target_root.join("etc");
    match fs::symlink_metadata(&etc_fs_path) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            return Err(format!(
                "{} is not a directory",
                etc_fs_path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut h = os_sha256::ResumableSha384::new();
            h.update(b"os.amutable.etc.v1\0empty\0");
            return Ok(h.finalize_hex());
        }
        Err(e) => return Err(format!("stat {}: {e}", etc_fs_path.display())),
    }

    let mut hasher = os_sha256::ResumableSha384::new();
    hasher.update(b"os.amutable.etc.v1\0");
    let mut stack: Vec<(String, PathBuf, usize)> =
        vec![("/etc".to_string(), etc_fs_path, 0)];
    let mut visited = 0usize;
    while let Some((virt_dir, real_dir, depth)) = stack.pop() {
        if depth > 64 {
            return Err(format!(
                "etc directory recursion exceeded max depth at {virt_dir}"
            ));
        }
        let rd = fs::read_dir(&real_dir)
            .map_err(|e| format!("read_dir {}: {e}", real_dir.display()))?;
        let mut names: Vec<String> = Vec::new();
        for ent in rd {
            let ent = ent.map_err(|e| format!("read_dir entry {}: {e}", real_dir.display()))?;
            let name = ent.file_name().to_string_lossy().into_owned();
            if name != "." && name != ".." {
                names.push(name);
            }
        }
        names.sort();
        let mut subdirs = Vec::new();
        for name in names {
            visited += 1;
            if visited > 65_536 {
                return Err("etc tree exceeds maximum 65536 entries".into());
            }
            let child_virt = format!("{virt_dir}/{name}");
            let child_real = real_dir.join(&name);
            let (mode_bits, uid, gid, kind_tag, size, link_target, rdev) =
                inspect_etc_entry(&child_real)?;
            hasher.update(&(child_virt.len() as u32).to_be_bytes());
            hasher.update(child_virt.as_bytes());
            hasher.update(&mode_bits.to_be_bytes());
            hasher.update(&uid.to_be_bytes());
            hasher.update(&gid.to_be_bytes());
            hasher.update(&[kind_tag]);
            match kind_tag {
                b'D' => {
                    subdirs.push((child_virt, child_real, depth + 1));
                }
                b'F' => {
                    hasher.update(&size.to_be_bytes());
                    let data = fs::read(&child_real)
                        .map_err(|e| format!("read {}: {e}", child_real.display()))?;
                    hasher.update(&data);
                }
                b'L' => {
                    let target = link_target.unwrap_or_default();
                    hasher.update(&(target.len() as u32).to_be_bytes());
                    hasher.update(target.as_bytes());
                }
                b'C' => {
                    let dev = rdev.unwrap_or_default();
                    hasher.update(&(dev.len() as u32).to_be_bytes());
                    hasher.update(dev.as_bytes());
                }
                b'S' | b'P' => {}
                _ => {}
            }
        }
        for sub in subdirs.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(hasher.finalize_hex())
}

fn inspect_etc_entry(
    path: &Path,
) -> Result<(u16, u32, u32, u8, u64, Option<String>, Option<String>), String> {
    #[cfg(target_os = "wasi")]
    {
        let st = os_posix::statat(None, path, false)
            .map_err(|e| format!("lstat {}: {e}", path.display()))?;
        let mode_bits = (st.mode & 0o7777) as u16;
        let ftype = st.mode & 0o170000;
        let kind_tag = match ftype {
            0o040000 => b'D',
            0o100000 => b'F',
            0o120000 => b'L',
            0o020000 => b'C',
            0o140000 => b'S',
            0o010000 => b'P',
            _ => b'F',
        };
        let link = if kind_tag == b'L' {
            match st.link {
                Some(l) => Some(l),
                None => Some(
                    fs::read_link(path)
                        .map_err(|e| format!("readlink {}: {e}", path.display()))?
                        .to_string_lossy()
                        .into_owned(),
                ),
            }
        } else {
            None
        };
        Ok((mode_bits, st.uid, st.gid, kind_tag, st.size, link, st.rdev))
    }
    #[cfg(all(unix, not(target_os = "wasi")))]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let m = fs::symlink_metadata(path)
            .map_err(|e| format!("lstat {}: {e}", path.display()))?;
        let ft = m.file_type();
        let kind_tag = if ft.is_dir() {
            b'D'
        } else if ft.is_file() {
            b'F'
        } else if ft.is_symlink() {
            b'L'
        } else if ft.is_char_device() {
            b'C'
        } else if ft.is_socket() {
            b'S'
        } else if ft.is_fifo() {
            b'P'
        } else {
            b'F'
        };
        let link = if kind_tag == b'L' {
            Some(
                fs::read_link(path)
                    .map_err(|e| format!("readlink {}: {e}", path.display()))?
                    .to_string_lossy()
                    .into_owned(),
            )
        } else {
            None
        };
        Ok((
            (m.mode() & 0o7777) as u16,
            m.uid(),
            m.gid(),
            kind_tag,
            m.len(),
            link,
            None,
        ))
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let m = fs::symlink_metadata(path)
            .map_err(|e| format!("lstat {}: {e}", path.display()))?;
        let kind_tag = if m.is_dir() { b'D' } else { b'F' };
        Ok((0o644, 0, 0, kind_tag, m.len(), None, None))
    }
}

/// Compute `os.amutable.etc.v1` SHA-384 over `<target_root>/etc` and stamp the Amutable root
/// xattrs (`trusted.cowfs.role=root`, `trusted.cowfs.layout_version=amutable-v1`,
/// `trusted.cowfs.etc_sha384=<hex>`) on `<target_root>` so Stage 1 verifies the sealed root.
pub fn seal_amutable_root_etc(target_root: &Path) -> Result<String, String> {
    let target_meta = fs::symlink_metadata(target_root)
        .map_err(|e| format!("target root {} unavailable: {e}", target_root.display()))?;
    if target_meta.file_type().is_symlink() || !target_meta.file_type().is_dir() {
        return Err(format!(
            "target root {} must be a real directory (not a symlink)",
            target_root.display()
        ));
    }
    let canonical_target =
        fs::canonicalize(target_root).unwrap_or_else(|_| target_root.to_path_buf());
    if canonical_target == Path::new("/") {
        return Err("refusing to seal live active '/' (EBUSY)".into());
    }

    let etc_sha384 = compute_dir_etc_sha384(target_root)?;
    let path_str = target_root.to_string_lossy().into_owned();
    let calls = [
        abi::Call::Setxattr {
            path: path_str.clone(),
            name: cowfs::XATTR_COWFS_ROLE.to_string(),
            value: abi::Bytes(b"root".to_vec()),
            flags: 0,
            nofollow: true,
        },
        abi::Call::Setxattr {
            path: path_str.clone(),
            name: cowfs::XATTR_COWFS_LAYOUT_VERSION.to_string(),
            value: abi::Bytes(cowfs::AMUTABLE_LAYOUT_VERSION.as_bytes().to_vec()),
            flags: 0,
            nofollow: true,
        },
        abi::Call::Setxattr {
            path: path_str,
            name: cowfs::XATTR_COWFS_ETC_SHA384.to_string(),
            value: abi::Bytes(etc_sha384.as_bytes().to_vec()),
            flags: 0,
            nofollow: true,
        },
    ];
    match os_posix::batch(&calls) {
        Ok(reply) => {
            for res in reply.results {
                if let Err(err) = res.into_result() {
                    #[cfg(not(target_os = "wasi"))]
                    if matches!(err.errno, abi::Errno::EOPNOTSUPP | abi::Errno::ENOSYS) {
                        continue;
                    }
                    return Err(format!(
                        "stamp Amutable root xattrs on {}: {err}",
                        target_root.display()
                    ));
                }
            }
        }
        Err(err) => {
            #[cfg(not(target_os = "wasi"))]
            if matches!(
                err.kind(),
                std::io::ErrorKind::Unsupported | std::io::ErrorKind::NotFound
            ) {
                return Ok(etc_sha384);
            }
            return Err(format!(
                "stamp Amutable root xattrs on {}: {err}",
                target_root.display()
            ));
        }
    }
    Ok(etc_sha384)
}

fn load_trust_anchor_bytes(
    opts: &PacstrapOptions,
    security_state: &SecurityStateRecord,
) -> Result<(Vec<u8>, Trust), String> {
    let candidates: Vec<PathBuf> = if let Some(ref p) = opts.trust_path {
        vec![p.clone()]
    } else {
        vec![
            PathBuf::from("/etc/os-trust/os.trust.json"),
            PathBuf::from("/etc/os-trust/trust.json"),
        ]
    };
    for cand in &candidates {
        if cand.is_file() {
            let bytes = fs::read(cand)
                .map_err(|e| format!("read trust anchor {}: {e}", cand.display()))?;
            let trust = verify_trust_anchor_bytes(&bytes, security_state)
                .map_err(|e| format!("invalid trust anchor {}: {e}", cand.display()))?;
            return Ok((bytes, trust));
        }
    }
    Err(
        "pinned trust anchor not found (pass --trust <os.trust.json> or populate /etc/os-trust/os.trust.json)"
            .into(),
    )
}

fn load_pins_if_present(opts: &PacstrapOptions) -> Result<Vec<LocalPublisherPin>, String> {
    if let Some(ref p) = opts.pins_path {
        let bytes = fs::read(p).map_err(|e| format!("read --pin {}: {e}", p.display()))?;
        return parse_publisher_pins(&bytes);
    }
    let default = Path::new("/etc/os-trust/publisher-pins.json");
    if default.is_file() {
        let bytes = fs::read(default).map_err(|e| format!("read {}: {e}", default.display()))?;
        return parse_publisher_pins(&bytes);
    }
    Ok(Vec::new())
}

fn read_source_rel_file(source_dir: &Path, rel: &str, label: &str) -> Result<Vec<u8>, String> {
    os_package::index::validate_safe_rel_artifact_path(rel, label)
        .map_err(|e| e.to_string())?;
    let path = source_dir.join(rel);
    fs::read(&path).map_err(|e| format!("read {label} {}: {e}", path.display()))
}

fn create_symlink_idempotent(link_path: &Path, target: &str) -> Result<(), String> {
    match fs::symlink_metadata(link_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let existing = fs::read_link(link_path)
                .map_err(|e| format!("readlink {}: {e}", link_path.display()))?;
            if existing == Path::new(target) {
                return Ok(());
            }
            return Err(format!(
                "existing symlink {} points to '{}', expected '{target}'",
                link_path.display(),
                existing.display()
            ));
        }
        Ok(_) => {
            return Err(format!(
                "path {} already exists and is not a symlink",
                link_path.display()
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", link_path.display())),
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path)
            .map_err(|e| format!("symlink {} -> {target}: {e}", link_path.display()))
    }
    #[cfg(target_os = "wasi")]
    {
        os_posix::symlinkat(Path::new(target), None, link_path)
            .map_err(|e| format!("symlink {} -> {target}: {e}", link_path.display()))
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = (link_path, target);
        Err("symlinks unsupported on this platform".into())
    }
}

fn journal_write_mode_file(
    journal: &DeploymentJournalStore,
    tx: &mut DeploymentJournalEntry,
    stage_name: &str,
    path: &Path,
    bytes: &[u8],
    mode: u16,
    now_sec: u64,
) -> Result<(), String> {
    let staged = journal
        .stage_file(tx, stage_name, bytes, now_sec)
        .map_err(|e| e.to_string())?;
    journal
        .publish_staged(tx, &staged, path, now_sec)
        .map_err(|e| e.to_string())?;
    set_path_mode(path, mode)
        .map_err(|e| format!("chmod {:o} {}: {e}", mode, path.display()))?;
    Ok(())
}

/// Execute transactional root-only `pacstrap` against a prepared target directory.
pub fn execute_pacstrap(
    opts: &PacstrapOptions,
    env: &PacstrapHostEnv<'_>,
) -> Result<PacstrapReport, String> {
    // 1. Refuse bootstrapping live `/` or a symlink target root!
    let target_meta = fs::symlink_metadata(&opts.target_root).map_err(|e| {
        format!(
            "target root {} is unavailable: {e}",
            opts.target_root.display()
        )
    })?;
    if target_meta.file_type().is_symlink() || !target_meta.file_type().is_dir() {
        return Err(format!(
            "target root {} must be a real directory (not a symlink)",
            opts.target_root.display()
        ));
    }
    let canonical_target = fs::canonicalize(&opts.target_root)
        .unwrap_or_else(|_| opts.target_root.clone());
    if canonical_target == Path::new("/") {
        return Err("refusing to pacstrap onto live active '/' (EBUSY)".into());
    }

    let esp_dir = opts
        .esp_dir
        .clone()
        .unwrap_or_else(|| opts.target_root.join("boot"));
    if let Ok(em) = fs::symlink_metadata(&esp_dir)
        && (em.file_type().is_symlink() || !em.file_type().is_dir())
    {
        return Err(format!(
            "target ESP {} must be a real directory (not a symlink)",
            esp_dir.display()
        ));
    }

    let source_dir = opts.source_dir.as_deref().ok_or_else(|| {
        "pacstrap requires --source <DIR> pointing to a dual-PQC-signed repository/bundle directory"
            .to_string()
    })?;
    if !source_dir.is_dir() {
        return Err(format!(
            "source directory {} does not exist",
            source_dir.display()
        ));
    }

    let now_unix_s = env.now_override.unwrap_or_else(current_unix_secs);

    // 2. Load & merge BOTH host and target-ESP anti-rollback security state BEFORE verifying!
    let mut effective_sec = env.security_state.clone();
    effective_sec
        .validate()
        .map_err(|e| format!("invalid host security state: {e}"))?;
    if let Some(esp_sec) = read_esp_security_state(&esp_dir)? {
        effective_sec.merge_monotonic(&esp_sec);
    }
    effective_sec
        .validate()
        .map_err(|e| format!("invalid merged security state: {e}"))?;

    // 3. Load & validate pinned trust anchor and optional publisher pins BEFORE writing anything!
    let (trust_raw, trust) = load_trust_anchor_bytes(opts, &effective_sec)?;
    let pins = load_pins_if_present(opts)?;

    // 4. Load & dual-PQC verify `repo.index.json` + `repo.index.sig.json` BEFORE writing anything!
    let index_path = source_dir.join("repo.index.json");
    let index_sig_path = source_dir.join("repo.index.sig.json");
    let index_del_path = source_dir.join("repo.index.delegation.json");
    let index_bytes = fs::read(&index_path)
        .map_err(|e| format!("read signed repo index {}: {e}", index_path.display()))?;
    let index_sig_bytes = fs::read(&index_sig_path)
        .map_err(|e| format!("read repo index signature {}: {e}", index_sig_path.display()))?;
    let index_del_bytes = if index_del_path.is_file() {
        Some(
            fs::read(&index_del_path)
                .map_err(|e| format!("read {}: {e}", index_del_path.display()))?,
        )
    } else {
        None
    };

    // Convert LocalPublisherPin -> os_image::PublisherPin via JSON roundtrip for os_package.
    let os_pins_json = serde_json::to_vec(&pins).map_err(|e| e.to_string())?;
    let os_pins: Vec<PublisherPin> =
        serde_json::from_slice(&os_pins_json).map_err(|e| e.to_string())?;
    let freshness_policy = IndexFreshnessPolicy {
        last_seen_unix_secs: (effective_sec.updated_at_sec > 0)
            .then_some(effective_sec.updated_at_sec),
        ..IndexFreshnessPolicy::default()
    };
    let verified_index = verify_repo_index(
        &index_bytes,
        &index_sig_bytes,
        Some(&trust),
        index_del_bytes.as_deref(),
        &os_pins,
        &effective_sec,
        now_unix_s,
        &freshness_policy,
    )
    .map_err(|e| format!("verify source repository index: {e}"))?;
    effective_sec
        .advance_repo_generation(
            &verified_index.index.repo_id,
            verified_index.index.repo_generation,
            now_unix_s,
        )
        .map_err(|e| format!("advance target anti-rollback repo generation: {e}"))?;

    // 5. Resolve full dependency closure of requested packages BEFORE writing anything!
    let plan = resolve_install(
        &opts.packages,
        std::slice::from_ref(&verified_index.index),
        &[],
        &[],
        InstallScope::System,
        ResolveLimits::default(),
    )
    .map_err(|e| format!("resolve pacstrap package closure: {e}"))?;

    // 6. Cryptographically verify EVERY planned DDI package & kernel/UKI/initramfs BEFORE any disk write!
    let mut verified_pkgs: Vec<(os_package::PlannedPackage, VerifiedDdiArtifact)> =
        Vec::with_capacity(plan.ordered.len());
    let mut verified_boot: Option<VerifiedBootArtifacts> = None;
    let mut base_usr_sha384: Option<String> = None;

    for planned in &plan.ordered {
        let d = &planned.descriptor;
        let stem = format!("{}_{}", d.name, d.version);
        let raw_rel = d
            .raw_file
            .clone()
            .unwrap_or_else(|| format!("{stem}.raw"));
        let man_rel = d
            .manifest_file
            .clone()
            .unwrap_or_else(|| format!("{stem}.manifest.json"));
        let sig_rel = d
            .sig_file
            .clone()
            .unwrap_or_else(|| format!("{stem}.sig.json"));
        let raw_bytes = read_source_rel_file(source_dir, &raw_rel, "raw_file")?;
        let man_bytes = read_source_rel_file(source_dir, &man_rel, "manifest_file")?;
        let sig_bytes = read_source_rel_file(source_dir, &sig_rel, "sig_file")?;
        let del_bytes = match &d.delegation_file {
            Some(rel) => Some(read_source_rel_file(source_dir, rel, "delegation_file")?),
            None => {
                let default_del = source_dir.join(format!("{stem}.delegation.json"));
                if default_del.is_file() {
                    Some(
                        fs::read(&default_del)
                            .map_err(|e| format!("read {}: {e}", default_del.display()))?,
                    )
                } else {
                    None
                }
            }
        };

        let expected_id = ExpectedPackageIdentity {
            name: &d.name,
            version: &d.version,
            kind: d.ddi_kind,
            scope: d.scope,
            release_seq: d.release_seq,
            manifest_sha384: &d.manifest_sha384,
            root_sha384: &d.root_sha384,
        };
        let artifact = verify_ddi_artifact_strict(
            &man_bytes,
            &sig_bytes,
            del_bytes.as_deref(),
            &raw_bytes,
            Some(expected_id),
            Some(&trust),
            &pins,
            &effective_sec,
            now_unix_s,
        )?;

        if d.role == PackageTargetRole::OsSlot {
            base_usr_sha384 = Some(artifact.archive_root_hex.clone());
        }

        if let Some(ref k_rel) = d.kernel_file {
            let k_bytes = read_source_rel_file(source_dir, k_rel, "kernel_file")?;
            let k_sig_rel = d
                .kernel_sig_file
                .clone()
                .unwrap_or_else(|| format!("{k_rel}.sig"));
            let k_sig_bytes = read_source_rel_file(source_dir, &k_sig_rel, "kernel_sig_file")?;
            let k_desc = verify_dual_kernel_descriptor_bytes(
                &k_bytes,
                &k_sig_bytes,
                &trust,
                &effective_sec,
            )?;
            let (initrd_bytes, initrd_sig_bytes) = if let Some(ref i_rel) = d.initramfs_file {
                let ib = read_source_rel_file(source_dir, i_rel, "initramfs_file")?;
                let isig_rel = d
                    .initramfs_sig_file
                    .clone()
                    .unwrap_or_else(|| format!("{i_rel}.sig"));
                let isig = read_source_rel_file(source_dir, &isig_rel, "initramfs_sig_file")?;
                let _ = verify_dual_initramfs_descriptor_bytes(
                    &ib,
                    &isig,
                    &trust,
                    &effective_sec,
                    k_desc.initramfs_sha384.as_deref(),
                )?;
                (Some(ib), Some(isig))
            } else if k_desc.initramfs_sha384.is_some() {
                return Err(format!(
                    "kernel descriptor '{}' binds initramfs_sha384 but package '{}' specifies no signed initramfs_file",
                    k_rel, d.name
                ));
            } else {
                (None, None)
            };
            verified_boot = Some(VerifiedBootArtifacts {
                kernel_bytes: k_bytes,
                kernel_sig_bytes: k_sig_bytes,
                kernel_desc: k_desc,
                initramfs_bytes: initrd_bytes,
                initramfs_sig_bytes: initrd_sig_bytes,
            });
        }

        verified_pkgs.push((planned.clone(), artifact));
    }

    // Fallback: check top-level `kernel.json` + `kernel.json.sig` in `source_dir` if not bound to a
    // package entry (e.g. `pacstrap /mnt base` where kernel accompanies the release bundle).
    if verified_boot.is_none() {
        let k_path = source_dir.join("kernel.json");
        let k_sig_path = source_dir.join("kernel.json.sig");
        if k_path.is_file() {
            let k_bytes =
                fs::read(&k_path).map_err(|e| format!("read {}: {e}", k_path.display()))?;
            let k_sig_bytes = fs::read(&k_sig_path).map_err(|e| {
                format!(
                    "kernel.json missing mandatory dual PQC signature {}: {e}",
                    k_sig_path.display()
                )
            })?;
            let k_desc = verify_dual_kernel_descriptor_bytes(
                &k_bytes,
                &k_sig_bytes,
                &trust,
                &effective_sec,
            )?;
            let initrd_path = source_dir.join("initramfs.img");
            let initrd_sig_path = source_dir.join("initramfs.img.sig");
            let (initrd_bytes, initrd_sig_bytes) = if initrd_path.is_file() {
                let ib = fs::read(&initrd_path)
                    .map_err(|e| format!("read {}: {e}", initrd_path.display()))?;
                let isig = fs::read(&initrd_sig_path).map_err(|e| {
                    format!(
                        "initramfs.img missing mandatory dual PQC signature {}: {e}",
                        initrd_sig_path.display()
                    )
                })?;
                let _ = verify_dual_initramfs_descriptor_bytes(
                    &ib,
                    &isig,
                    &trust,
                    &effective_sec,
                    k_desc.initramfs_sha384.as_deref(),
                )?;
                (Some(ib), Some(isig))
            } else if k_desc.initramfs_sha384.is_some() {
                return Err(
                    "kernel.json binds initramfs_sha384 but source bundle is missing signed initramfs.img + initramfs.img.sig"
                        .into(),
                );
            } else {
                (None, None)
            };
            verified_boot = Some(VerifiedBootArtifacts {
                kernel_bytes: k_bytes,
                kernel_sig_bytes: k_sig_bytes,
                kernel_desc: k_desc,
                initramfs_bytes: initrd_bytes,
                initramfs_sig_bytes: initrd_sig_bytes,
            });
        }
    }

    let boot_arts = verified_boot.ok_or_else(|| {
        "source bundle missing verified dual-signed kernel/UKI descriptor (kernel.json + kernel.json.sig)"
            .to_string()
    })?;

    // 7. Autodetect root UUID, subvolume, ESP UUID/fstype, and optional LUKS2 cryptroot, and verify
    //    target BLS cmdline compatibility with any signed UKI BEFORE writing a single byte!
    let DetectedTopology {
        root_uuid,
        subvol,
        esp_uuid,
        esp_fstype,
        cryptroot,
        home_subvol,
        var_subvol,
    } = autodetect_target_topology(opts, &esp_dir, env);
    let root_spec = opts.root_spec.clone().unwrap_or_else(|| match &root_uuid {
        Some(u) => format!("cowfs:UUID={u}"),
        None => "cowfs:UUID=auto".to_string(),
    });
    let usr_spec = OS_USR_IMAGE_CURRENT.to_string();
    let mut bls_opts_parts = vec![
        format!("root={root_spec}"),
        "ro".to_string(),
        format!("rootflags=subvol={subvol}"),
    ];
    if let Some((ref mapper, ref luks_uuid)) = cryptroot {
        bls_opts_parts.push(format!("rd.luks.name={luks_uuid}={mapper}"));
    }
    bls_opts_parts.push(format!("os.usr={usr_spec}"));
    bls_opts_parts.push("init=/usr/bin/init".to_string());
    let bls_options = bls_opts_parts.join(" ");
    let parsed_root = parse_root_target_from_cmdline(&bls_options)
        .map_err(|e| format!("invalid target root parameters: {e}"))?;

    let kernel_rel = BOOT_DEFAULT_KERNEL_PATH
        .strip_prefix("/boot")
        .unwrap_or("/vmlinuz-os-wasm")
        .to_string();
    let initrd_rel = BOOT_DEFAULT_INITRD_PATH
        .strip_prefix("/boot")
        .unwrap_or("/initramfs-os.img")
        .to_string();
    let bls_entry = BlsEntry {
        id: opts.boot_entry_id.clone(),
        source: BlsEntrySource::Local,
        qualified_id: format_qualified_bls_id(&BlsEntrySource::Local, &opts.boot_entry_id)
            .map_err(|e| e.to_string())?,
        title: opts.title.clone(),
        version: Some(boot_arts.kernel_desc.version.clone()),
        machine_id: None,
        sort_key: Some("os".to_string()),
        linux: kernel_rel.clone(),
        initrd: if boot_arts.initramfs_bytes.is_some() {
            vec![initrd_rel.clone()]
        } else {
            Vec::new()
        },
        options: vec![bls_options.clone()],
        architecture: None,
    };
    let effective_cmdline =
        resolve_effective_cmdline_with_kernel(&bls_entry, Some(&boot_arts.kernel_desc), None)
            .map_err(|e| format!("UKI/kernel cmdline verification failed: {e}"))?;
    if boot_arts.kernel_desc.is_uki() {
        abi::boot::check_uki_requested_root_conflict(&bls_entry, &boot_arts.kernel_desc, None, false)
            .map_err(|e| format!("root-bound UKI conflict: {e}"))?;
        abi::boot::verify_uki_cmdline_authority(&boot_arts.kernel_desc, &effective_cmdline)
            .map_err(|e| format!("UKI cmdline authority check failed: {e}"))?;
        if boot_arts.kernel_desc.expected_root_kind.is_none()
            && let (Some(desc_root), Some(base_sha)) = (
                boot_arts.kernel_desc.expected_root_sha384.as_deref(),
                base_usr_sha384.as_deref(),
            )
            && desc_root != base_sha
        {
            return Err(format!(
                "root-bound UKI expected_root_sha384 '{desc_root}' mismatches verified base root '{base_sha}'"
            ));
        }
    }

    // -------------------------------------------------------------------------
    // ALL SIGNATURES, DIGESTS, DEPENDENCIES, AND UKI BINDINGS VERIFIED!
    // Begin fully journaled transactional write phase guarded by DeploymentJournalStore.
    // -------------------------------------------------------------------------
    let journal = DeploymentJournalStore::new(opts.target_root.join("var/lib/pacman/journal"));
    let _lock = journal
        .acquire_lock("pacstrap", now_unix_s)
        .map_err(|e| e.to_string())?;
    journal
        .recover_incomplete(now_unix_s)
        .map_err(|e| format!("recover prior interrupted transaction: {e}"))?;
    let tx_id = format!("pacstrap-{now_unix_s}");
    let mut tx = journal
        .begin_tx(&tx_id, "pacstrap", InstallScope::System, now_unix_s)
        .map_err(|e| e.to_string())?;
    journal
        .advance(&mut tx, DeploymentState::Verified, now_unix_s)
        .map_err(|e| e.to_string())?;

    let commit_result: Result<PacstrapReport, String> = (|| {
        // 8. Create Amutable FHS directories (enforcing modes on Unix AND WASI) & usr-merge symlinks.
        for &(rel, mode) in FHS_BOOTSTRAP_DIRS {
            let dir = opts.target_root.join(rel);
            fs::create_dir_all(&dir)
                .map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
            set_path_mode(&dir, mode)
                .map_err(|e| format!("chmod {:o} {}: {e}", mode, dir.display()))?;
        }
        fs::create_dir_all(&esp_dir)
            .map_err(|e| format!("mkdir {}: {e}", esp_dir.display()))?;
        for &(name, target) in USR_MERGE_SYMLINKS {
            create_symlink_idempotent(&opts.target_root.join(name), target)?;
        }

        // 9. Seed clean root-only `/etc` files ONLY when absent (preserve existing accounts on rerun!),
        //    staging EVERY file through the crash-recoverable transaction journal!
        let etc_dir = opts.target_root.join("etc");
        let os_release_text = format!(
            "NAME=\"OS\"\nID=os\nVERSION_ID=\"{}\"\nPRETTY_NAME=\"OS ({})\"\nARCHITECTURE=\"wasm32\"\n",
            boot_arts.kernel_desc.version, boot_arts.kernel_desc.version
        );
        journal_write_mode_file(
            &journal,
            &mut tx,
            "etc-os-release",
            &etc_dir.join("os-release"),
            os_release_text.as_bytes(),
            0o644,
            now_unix_s,
        )?;
        journal_write_mode_file(
            &journal,
            &mut tx,
            "usr-lib-os-release",
            &opts.target_root.join("usr/lib/os-release"),
            os_release_text.as_bytes(),
            0o644,
            now_unix_s,
        )?;
        if !etc_dir.join("hostname").exists() {
            journal_write_mode_file(
                &journal,
                &mut tx,
                "etc-hostname",
                &etc_dir.join("hostname"),
                format!("{}\n", opts.hostname).as_bytes(),
                0o644,
                now_unix_s,
            )?;
        }
        let mut seeded_fresh_accounts = false;
        let account_files: [(&str, &str, &[u8], u16); 4] = [
            ("etc-passwd", "passwd", ROOT_ONLY_PASSWD.as_bytes(), 0o644),
            ("etc-group", "group", ROOT_ONLY_GROUP.as_bytes(), 0o644),
            ("etc-shadow", "shadow", ROOT_ONLY_SHADOW.as_bytes(), 0o600),
            ("etc-sudoers", "sudoers", ROOT_ONLY_SUDOERS.as_bytes(), 0o440),
        ];
        for (stage_name, fname, content, mode) in account_files {
            let p = etc_dir.join(fname);
            if !p.exists() {
                seeded_fresh_accounts = true;
                journal_write_mode_file(&journal, &mut tx, stage_name, &p, content, mode, now_unix_s)?;
            }
        }
        if !etc_dir.join("fuse.conf").exists() {
            journal_write_mode_file(
                &journal,
                &mut tx,
                "etc-fuse-conf",
                &etc_dir.join("fuse.conf"),
                DEFAULT_FUSE_CONF.as_bytes(),
                0o644,
                now_unix_s,
            )?;
        }
        if !etc_dir.join("pacman.conf").exists() {
            journal_write_mode_file(
                &journal,
                &mut tx,
                "etc-pacman-conf",
                &etc_dir.join("pacman.conf"),
                DEFAULT_PACMAN_CONF.as_bytes(),
                0o644,
                now_unix_s,
            )?;
        }

        let crypttab_path = etc_dir.join("crypttab");
        if !crypttab_path.exists() {
            let mut ct = default_crypttab();
            if let Some((ref mapper, ref luks_uuid)) = cryptroot {
                ct.push_str(&format!("{mapper} UUID={luks_uuid} none luks\n"));
            }
            journal_write_mode_file(
                &journal,
                &mut tx,
                "etc-crypttab",
                &crypttab_path,
                ct.as_bytes(),
                0o600,
                now_unix_s,
            )?;
        }

        // 10. Pin trust anchor in `/etc/os-trust/` and `<ESP>/trust.json` via journal.
        let target_trust_path = etc_dir.join("os-trust/os.trust.json");
        let esp_trust_path = esp_dir.join("trust.json");
        if opts.init_trust_keyring || !target_trust_path.exists() {
            journal_write_mode_file(
                &journal,
                &mut tx,
                "etc-os-trust-json",
                &target_trust_path,
                &trust_raw,
                0o444,
                now_unix_s,
            )?;
        }
        if opts.init_trust_keyring || !esp_trust_path.exists() {
            journal_write_mode_file(
                &journal,
                &mut tx,
                "esp-trust-json",
                &esp_trust_path,
                &trust_raw,
                0o444,
                now_unix_s,
            )?;
        }
        if !pins.is_empty() {
            let pins_bytes = serde_json::to_vec_pretty(&pins).map_err(|e| e.to_string())?;
            journal_write_mode_file(
                &journal,
                &mut tx,
                "etc-os-trust-pins",
                &etc_dir.join("os-trust/publisher-pins.json"),
                &pins_bytes,
                0o444,
                now_unix_s,
            )?;
        }

        // 11. Stage & atomically publish EVERY verified DDI into its immutable slot directory.
        let mut staged_tuples = Vec::with_capacity(verified_pkgs.len());
        for (planned, artifact) in &verified_pkgs {
            let staged = stage_ddi_in_journal(&journal, &mut tx, artifact, now_unix_s)?;
            staged_tuples.push((planned, artifact, staged));
        }
        journal
            .advance(&mut tx, DeploymentState::Staged, now_unix_s)
            .map_err(|e| e.to_string())?;

        let mut installed_names = Vec::with_capacity(verified_pkgs.len());
        let mut staged_ddis = Vec::with_capacity(verified_pkgs.len());
        let local_db_dir = opts.target_root.join("var/lib/pacman/local");

        for (planned, artifact, staged) in &staged_tuples {
            let base_dir = match planned.descriptor.ddi_kind {
                DdiKind::Rootfs | DdiKind::Boot => opts.target_root.join("var/lib/machines"),
                DdiKind::Sysext => opts.target_root.join("var/lib/extensions"),
                DdiKind::Confext => opts.target_root.join("var/lib/confexts"),
                DdiKind::App => opts.target_root.join("var/lib/apps"),
                DdiKind::Home => unreachable!(),
            };
            let dst = publish_staged_ddi_slot(
                &journal,
                &mut tx,
                &base_dir,
                artifact,
                staged,
                now_unix_s,
            )?;

            let app_entrypoints = if planned.descriptor.ddi_kind == DdiKind::App {
                if planned.descriptor.entrypoints.is_empty() {
                    crate::deployment::discover_app_entrypoints_from_raw(
                        &artifact.raw_bytes,
                        &planned.descriptor.name,
                        &planned.descriptor.name,
                    )?
                } else {
                    planned.descriptor.entrypoints.clone()
                }
            } else {
                Vec::new()
            };

            let launcher_path = if planned.descriptor.ddi_kind == DdiKind::App {
                let lp = opts
                    .target_root
                    .join("run/os/apps")
                    .join(format!("{}.json", planned.descriptor.name));
                let desc = AppLaunchDescriptor {
                    version: APP_LAUNCH_DESCRIPTOR_VERSION,
                    name: planned.descriptor.name.clone(),
                    version_str: planned.descriptor.version.clone(),
                    user_scoped: false,
                    ddi_path: format!(
                        "/var/lib/apps/{}.v/{}_{}.raw",
                        planned.descriptor.name,
                        planned.descriptor.name,
                        planned.descriptor.version
                    ),
                    manifest_sha384: artifact.manifest_sha384.clone(),
                    root_sha384: artifact.archive_root_hex.clone(),
                    mount_policy: AppMountPolicy::strict_isolated(),
                    entrypoints: app_entrypoints.clone(),
                    declared_grants: planned.descriptor.declared_grants.clone(),
                };
                desc.validate().map_err(|e| e.to_string())?;
                journal_write_mode_file(
                    &journal,
                    &mut tx,
                    &format!("launcher-{}.json", planned.descriptor.name),
                    &lp,
                    &serde_json::to_vec_pretty(&desc).map_err(|e| e.to_string())?,
                    0o644,
                    now_unix_s,
                )?;
                Some(format!("/run/os/apps/{}.json", planned.descriptor.name))
            } else {
                None
            };

            let target_rel_ddi_path = target_relative_posix_path(&opts.target_root, &dst.raw);

            let rec = InstalledPackageRecord {
                name: planned.descriptor.name.clone(),
                version: planned.descriptor.version.clone(),
                arch: planned.descriptor.arch.clone(),
                ddi_kind: planned.descriptor.ddi_kind,
                role: planned.descriptor.role,
                scope: planned.descriptor.scope,
                install_scope: InstallScope::System,
                repo_id: planned.repo_id.clone(),
                reason: planned.reason,
                manifest_sha384: artifact.manifest_sha384.clone(),
                root_sha384: artifact.archive_root_hex.clone(),
                ddi_path: target_rel_ddi_path.clone(),
                launcher_path,
                bls_entry_id: if matches!(
                    planned.descriptor.role,
                    PackageTargetRole::OsSlot | PackageTargetRole::Kernel
                ) {
                    Some(opts.boot_entry_id.clone())
                } else {
                    None
                },
                slot_volume_id: if planned.descriptor.role == PackageTargetRole::OsSlot {
                    root_uuid.clone()
                } else {
                    None
                },
                active: true,
                pending_reboot: false,
                blessed_fallback: matches!(
                    planned.descriptor.role,
                    PackageTargetRole::OsSlot | PackageTargetRole::Kernel
                ),
                installed_at: now_unix_s,
                release_seq: planned.descriptor.release_seq,
                description: planned.descriptor.description.clone(),
                depends: planned.descriptor.depends.clone(),
                provides: planned.descriptor.provides.clone(),
                conflicts: planned.descriptor.conflicts.clone(),
                files: if !artifact.files.is_empty() {
                    artifact.files.clone()
                } else {
                    planned.descriptor.files.clone()
                },
                entrypoints: app_entrypoints,
                declared_grants: planned.descriptor.declared_grants.clone(),
            };
            let rec_dir = local_db_dir.join(format!("{}-{}", rec.name, rec.version));
            journal_write_mode_file(
                &journal,
                &mut tx,
                &format!("desc-{}-{}.json", rec.name, rec.version),
                &rec_dir.join("desc.json"),
                &serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?,
                0o644,
                now_unix_s,
            )?;
            installed_names.push(format!("{}-{}", rec.name, rec.version));
            staged_ddis.push(target_rel_ddi_path);
        }

        // Persist the synced verified repo index into target `/var/lib/pacman/sync/` via journal.
        let sync_dir = opts.target_root.join("var/lib/pacman/sync");
        journal_write_mode_file(
            &journal,
            &mut tx,
            &format!("sync-{}.db.json", verified_index.index.repo_id),
            &sync_dir.join(format!("{}.db.json", verified_index.index.repo_id)),
            &index_bytes,
            0o644,
            now_unix_s,
        )?;
        journal_write_mode_file(
            &journal,
            &mut tx,
            &format!("sync-{}.db.sig.json", verified_index.index.repo_id),
            &sync_dir.join(format!("{}.db.sig.json", verified_index.index.repo_id)),
            &index_sig_bytes,
            0o644,
            now_unix_s,
        )?;
        if let Some(ref db) = index_del_bytes {
            journal_write_mode_file(
                &journal,
                &mut tx,
                &format!("sync-{}.db.delegation.json", verified_index.index.repo_id),
                &sync_dir.join(format!("{}.db.delegation.json", verified_index.index.repo_id)),
                db,
                0o644,
                now_unix_s,
            )?;
        }

        // 12. Install verified UKI/kernel + signed initramfs + BLS Type #1 entry + `loader.conf` via journal.
        let esp_kernel_path = esp_dir.join(kernel_rel.trim_start_matches('/'));
        let esp_kernel_sig_path = esp_dir.join(format!("{}.sig", kernel_rel.trim_start_matches('/')));
        journal_write_mode_file(
            &journal,
            &mut tx,
            "esp-kernel",
            &esp_kernel_path,
            &boot_arts.kernel_bytes,
            0o644,
            now_unix_s,
        )?;
        journal_write_mode_file(
            &journal,
            &mut tx,
            "esp-kernel-sig",
            &esp_kernel_sig_path,
            &boot_arts.kernel_sig_bytes,
            0o644,
            now_unix_s,
        )?;
        if let Some(ref ib) = boot_arts.initramfs_bytes {
            let esp_initrd_path = esp_dir.join(initrd_rel.trim_start_matches('/'));
            journal_write_mode_file(
                &journal,
                &mut tx,
                "esp-initrd",
                &esp_initrd_path,
                ib,
                0o644,
                now_unix_s,
            )?;
            let isig = boot_arts
                .initramfs_sig_bytes
                .as_ref()
                .ok_or_else(|| "internal error: verified initramfs missing signature bytes".to_string())?;
            let esp_initrd_sig =
                esp_dir.join(format!("{}.sig", initrd_rel.trim_start_matches('/')));
            journal_write_mode_file(
                &journal,
                &mut tx,
                "esp-initrd-sig",
                &esp_initrd_sig,
                isig,
                0o644,
                now_unix_s,
            )?;
        }

        let entries_dir = esp_dir.join("loader/entries");
        let entry_path = entries_dir.join(&opts.boot_entry_id);
        let bls_text = format_bls_entry(&bls_entry);
        journal_write_mode_file(
            &journal,
            &mut tx,
            "esp-bls-entry",
            &entry_path,
            bls_text.as_bytes(),
            0o644,
            now_unix_s,
        )?;

        let loader_conf_path = esp_dir.join("loader/loader.conf");
        let mut loader_cfg = fs::read_to_string(&loader_conf_path)
            .ok()
            .map(|s| parse_loader_conf(&s))
            .unwrap_or_default();
        loader_cfg.default = Some(opts.boot_entry_id.clone());
        journal_write_mode_file(
            &journal,
            &mut tx,
            "esp-loader-conf",
            &loader_conf_path,
            format_loader_conf(&loader_cfg).as_bytes(),
            0o644,
            now_unix_s,
        )?;

        // Write default `/etc/fstab` only if not already generated (e.g., via `genfstab -U`).
        let fstab_path = etc_dir.join("fstab");
        if !fstab_path.exists() {
            let root_fstab_spec = match &root_uuid {
                Some(u) => format!("UUID={u}"),
                None => "UUID=auto".into(),
            };
            let mut fstab_entries = vec![
                FstabEntry {
                    spec: root_fstab_spec.clone(),
                    file: "/".into(),
                    vfstype: "cowfs".into(),
                    options: format!("ro,relatime,subvol={subvol}"),
                    freq: 0,
                    passno: 1,
                },
                FstabEntry {
                    spec: format!(
                        "UUID={}",
                        esp_uuid.as_deref().unwrap_or(ESP_VOLUME_ID)
                    ),
                    file: "/boot".into(),
                    vfstype: esp_fstype.clone(),
                    options: if esp_fstype == "vfat" {
                        "rw,relatime".into()
                    } else {
                        "rw,relatime,subvol=@".into()
                    },
                    freq: 0,
                    passno: 2,
                },
            ];
            if let Some(ref hsv) = home_subvol {
                fstab_entries.push(FstabEntry {
                    spec: root_fstab_spec.clone(),
                    file: "/home".into(),
                    vfstype: "cowfs".into(),
                    options: format!("rw,relatime,nosuid,nodev,subvol={hsv}"),
                    freq: 0,
                    passno: 0,
                });
            }
            if let Some(ref vsv) = var_subvol {
                fstab_entries.push(FstabEntry {
                    spec: root_fstab_spec,
                    file: "/var".into(),
                    vfstype: "cowfs".into(),
                    options: format!("rw,relatime,nosuid,nodev,subvol={vsv}"),
                    freq: 0,
                    passno: 0,
                });
            }
            fstab_entries.push(FstabEntry {
                spec: "os-base".into(),
                file: "/usr".into(),
                vfstype: "image".into(),
                options: format!("ro,os.usr={usr_spec}"),
                freq: 0,
                passno: 0,
            });
            fstab_entries.push(FstabEntry {
                spec: "tmpfs".into(),
                file: "/tmp".into(),
                vfstype: "tmpfs".into(),
                options: "rw,nosuid,nodev,mode=1777".into(),
                freq: 0,
                passno: 0,
            });
            journal_write_mode_file(
                &journal,
                &mut tx,
                "etc-fstab",
                &fstab_path,
                format_fstab(&fstab_entries).as_bytes(),
                0o644,
                now_unix_s,
            )?;
        }

        // Persist target out-of-/var security floor on ESP via journal.
        let sec_bytes = serde_json::to_vec_pretty(&effective_sec).map_err(|e| e.to_string())?;
        journal_write_mode_file(
            &journal,
            &mut tx,
            "esp-security-state",
            &esp_dir.join("os-security-state.json"),
            &sec_bytes,
            0o644,
            now_unix_s,
        )?;

        journal
            .advance(&mut tx, DeploymentState::Published, now_unix_s)
            .map_err(|e| e.to_string())?;

        // 13. Re-read written artifacts and verify root-only `/etc` + shared `VerifiedBootPlan`!
        let written_passwd = fs::read_to_string(etc_dir.join("passwd"))
            .map_err(|e| format!("re-read target /etc/passwd: {e}"))?;
        let written_group = fs::read_to_string(etc_dir.join("group"))
            .map_err(|e| format!("re-read target /etc/group: {e}"))?;
        let written_shadow = fs::read_to_string(etc_dir.join("shadow"))
            .map_err(|e| format!("re-read target /etc/shadow: {e}"))?;
        let written_sudoers = fs::read_to_string(etc_dir.join("sudoers"))
            .map_err(|e| format!("re-read target /etc/sudoers: {e}"))?;
        if seeded_fresh_accounts {
            verify_root_only_accounts(
                &written_passwd,
                &written_group,
                &written_shadow,
                &written_sudoers,
            )?;
        }

        let written_bls_text = fs::read_to_string(&entry_path)
            .map_err(|e| format!("re-read BLS entry {}: {e}", entry_path.display()))?;
        let written_bls =
            parse_bls_entry_with_source(BlsEntrySource::Local, &opts.boot_entry_id, &written_bls_text)
                .map_err(|e| format!("re-parse BLS entry: {e}"))?;
        let written_kernel_raw = fs::read(&esp_kernel_path)
            .map_err(|e| format!("re-read kernel descriptor: {e}"))?;
        let written_kernel = abi::boot::parse_kernel_descriptor(&written_kernel_raw)
            .map_err(|e| format!("re-parse kernel descriptor: {e}"))?;
        let written_fstab = fs::read_to_string(&fstab_path)
            .map_err(|e| format!("re-read /etc/fstab: {e}"))?;
        let written_crypttab = fs::read_to_string(&crypttab_path).ok();

        let boot_plan = VerifiedBootPlan {
            version: VERIFIED_BOOT_PLAN_VERSION,
            deployment_id: tx_id.clone(),
            bls_entry_id: opts.boot_entry_id.clone(),
            qualified_id: format_qualified_bls_id(&BlsEntrySource::Local, &opts.boot_entry_id)?,
            root_target: parsed_root,
            root_volume_uuid: root_uuid,
            subvol,
            expected_root_digest: if written_kernel.expected_root_kind.is_some() {
                written_kernel.expected_root_sha384.clone()
            } else {
                base_usr_sha384.clone()
            },
            esp_uuid,
            release_manifest_sha384: Some(verified_index.index_sha384),
            base_usr_sha384,
            kernel_path: kernel_rel,
            kernel_desc_sha384: os_sha256::sha384_hex(&written_kernel_raw),
            wasm_sha384: written_kernel.sha384.clone(),
            initramfs_sha384: written_kernel.initramfs_sha384.clone(),
            effective_cmdline,
            cryptroot_name: cryptroot.as_ref().map(|(m, _)| m.clone()),
            cryptroot_luks_uuid: cryptroot.as_ref().map(|(_, u)| u.clone()),
            staged_ddis,
            init_path: "/usr/bin/init".to_string(),
        };
        boot_plan.verify_with_descriptors(
            &written_bls,
            &written_kernel,
            &written_fstab,
            written_crypttab.as_deref(),
        )?;

        journal_write_mode_file(
            &journal,
            &mut tx,
            "esp-boot-plan",
            &esp_dir.join(VERIFIED_BOOT_PLAN_ESP_REL),
            &serde_json::to_vec_pretty(&boot_plan).map_err(|e| e.to_string())?,
            0o644,
            now_unix_s,
        )?;

        // Stamp Amutable root xattrs (`trusted.cowfs.{role,layout_version,etc_sha384}`) so
        // Stage 1's fail-closed `verify_amutable_root_fs_errno` accepts the newly bootstrapped root.
        let etc_sha384 = seal_amutable_root_etc(&opts.target_root)?;

        journal
            .finalize_committed(&mut tx, DeploymentState::Activated, now_unix_s)
            .map_err(|e| e.to_string())?;

        Ok(PacstrapReport {
            target_root: opts.target_root.display().to_string(),
            esp_dir: esp_dir.display().to_string(),
            installed_packages: installed_names,
            bls_entry_path: entry_path.display().to_string(),
            verified_boot_plan: boot_plan,
            root_only_etc_verified: seeded_fresh_accounts,
            etc_sha384: Some(etc_sha384),
        })
    })();

    if let Err(err) = commit_result {
        if let Err(rb_err) = journal.rollback(&mut tx, &err, now_unix_s) {
            return Err(format!("{err} (rollback incomplete: {rb_err})"));
        }
        return Err(err);
    }

    commit_result
}

pub fn run_with(
    args: &[String],
    env: &PacstrapHostEnv<'_>,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(PacstrapAction::Help(h)) => return (Some(h), None, 0),
        Ok(PacstrapAction::Seal { target_root, json }) => {
            return match seal_amutable_root_etc(&target_root) {
                Ok(etc_sha384) => {
                    let payload = serde_json::json!({
                        "target_root": target_root.display().to_string(),
                        "layout_version": cowfs::AMUTABLE_LAYOUT_VERSION,
                        "etc_sha384": etc_sha384,
                    });
                    let text = match json {
                        JsonMode::Pretty => serde_json::to_string_pretty(&payload).unwrap_or_default(),
                        JsonMode::Short => serde_json::to_string(&payload).unwrap_or_default(),
                        JsonMode::Off => format!(
                            "pacstrap: sealed {} (layout={}, etc_sha384={})",
                            target_root.display(),
                            cowfs::AMUTABLE_LAYOUT_VERSION,
                            etc_sha384
                        ),
                    };
                    (Some(text), None, 0)
                }
                Err(err) => (None, Some(format!("pacstrap: {err}")), 1),
            };
        }
        Ok(PacstrapAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };
    match execute_pacstrap(&opts, env) {
        Ok(report) => {
            let text = match opts.json {
                JsonMode::Pretty => serde_json::to_string_pretty(&report).unwrap_or_default(),
                JsonMode::Short => serde_json::to_string(&report).unwrap_or_default(),
                JsonMode::Off => format!(
                    "pacstrap: bootstrapped {} ({} verified DDI(s), BLS={}, root-only /etc verified, cold-boot plan valid)",
                    report.target_root,
                    report.installed_packages.len(),
                    report.verified_boot_plan.bls_entry_id
                ),
            };
            (Some(text), None, 0)
        }
        Err(err) => (None, Some(format!("pacstrap: {err}")), 1),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut boot = OsBootCtlBackend::new();
    let security_state = match boot.get_security_state() {
        Ok(sec) => sec,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::Unsupported
            ) =>
        {
            SecurityStateRecord::new()
        }
        Err(e) => {
            eprintln!("pacstrap: failed to load host anti-rollback security state: {e}");
            return 1;
        }
    };
    let probe = crate::genfstab::OsGenfstabProbe;
    let env = PacstrapHostEnv {
        mountinfo: None,
        probe: Some(&probe),
        security_state,
        now_override: None,
    };
    let (out, err, code) = run_with(args, &env);
    if let Some(m) = out {
        println!("{m}");
    }
    if let Some(m) = err {
        eprintln!("{m}");
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_forbidden_bypass_flags_and_live_root() {
        for flag in ["--no-verify", "--ignore-ttl", "--allow-unsigned", "--force"] {
            let err = parse_args(&[flag.into(), "/mnt".into()]).unwrap_err();
            assert_eq!(err.1, 2);
            assert!(err.0.contains("forbidden"));
        }
        let opts = match parse_args(&["/".into(), "--source".into(), "/tmp".into()]).unwrap() {
            PacstrapAction::Run(o) => o,
            _ => panic!("expected Run"),
        };
        let err = execute_pacstrap(&opts, &PacstrapHostEnv::default()).unwrap_err();
        assert!(err.contains("EBUSY"));
    }
}
