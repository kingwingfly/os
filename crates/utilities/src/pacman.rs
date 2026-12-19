#![forbid(unsafe_code)]
//! Immutable DDI-native `pacman` package manager.
//!
//! Preserves Arch Linux CLI ergonomics (`-Sy`, `-S`, `-Syu`, `-U`, `-R`, `-Q`, `-Qi`, `-Ql`,
//! `-Ss`, `--user`) while strictly upholding Amutable invariants:
//! - Live `/usr` is NEVER mutated; every package is a dual-PQC-signed (`ML-DSA-87 +
//!   SLH-DSA-SHA2-256s`, SHA-384) Discoverable Disk Image staged transactionally into:
//!   - `/var/lib/extensions` (`DdiKind::Sysext`, refreshed via `/dev/ext-ctl` `EXT_IOC_REFRESH`),
//!   - `/var/lib/confexts` (`DdiKind::Confext`, refreshed via `/dev/ext-ctl` `EXT_IOC_REFRESH`),
//!   - `/var/lib/apps` or `--user` `~/.local/share/os/apps` (`DdiKind::App`, private RO `nodev,nosuid`),
//!   - inactive A/B `/var/lib/machines` slot + `/boot` BLS entry with `+3` boot tries (`base`/`linux`).
//! - Out-of-`/var` `min_repo_generation` prevents index rollback even across `/var` wipes.
//! - Zero `.INSTALL` shell hooks; all verification/TTL/downgrade bypass flags are refused (exit 2).

use crate::bless_boot::{BootCtlBackend, JsonMode, OsBootCtlBackend};
use crate::deployment::{
    ExpectedPackageIdentity, LocalPublisherPin, VerifiedDdiArtifact, collect_protected_slots,
    merge_and_write_security_state_file, parse_publisher_pins, publish_staged_ddi_slot,
    read_esp_security_state, read_optional_security_state_file, remove_ddi_slot_with_backup,
    resolve_under_root, stage_ddi_in_journal, target_relative_posix_path,
    verify_ddi_artifact_strict, verify_dual_initramfs_descriptor_bytes,
    verify_dual_kernel_descriptor_bytes,
};
use crate::sysext::{ExtCtlBackend, OsExtCtlBackend};
use crate::sysupdate::{OsSysupdateBackend, SysupdateBackend};
use abi::boot::{
    BlsEntry, BlsEntrySource, OS_USR_IMAGE_CURRENT, format_bls_entry, format_loader_conf,
    parse_loader_conf, parse_root_target_from_cmdline, valid_bls_entry_id,
};
use abi::boot_ctl::{
    BootAdvanceRepoGenReq, BootAttemptStatus, BootBlessReq, BootBlessResp, BootEntryAttemptRecord,
    BootFactoryResetReq, BootFactoryResetResp, BootRegisterTriesReq, BootSoftRebootCheckReq,
    BootSoftRebootCheckResp, BootSoftRebootPrepareReq, BootSoftRebootPrepareResp, BootStatusResp,
    BootSyncSecurityStateReq, DEFAULT_BOOT_TRIES, SecurityStateRecord,
};
use abi::ext_ctl::{ExtRefreshReq, ExtRefreshResp, ExtensionClass};
use cowfs::oci_client::{CatalogDdiManifestV4, DdiKind, Trust};
use os_package::PublisherPin;
use os_package::app_launch::{APP_LAUNCH_DESCRIPTOR_VERSION, AppLaunchDescriptor, AppMountPolicy};
use os_package::config::{PacmanConfig, RepoConfig, RepoServer};
use os_package::deployment::{DeploymentJournalStore, DeploymentState, write_atomic_file};
use os_package::index::{
    IndexFreshnessPolicy, PackageDescriptor, PackageTargetRole, RepoIndex, VerifiedRepoIndex,
    verify_repo_index, verify_trust_anchor_bytes,
};
use os_package::resolver::{
    InstallReason, InstallScope, InstalledPackageRecord, PlannedPackage, ResolveLimits,
    resolve_install, resolve_removal, resolve_system_upgrade,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io;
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
    "--force",
    "--overwrite",
    "--nodeps",
    "-d",
    "-dd",
    "--insecure",
    "--unsafe",
    "--no-check",
    "--bypass-verify",
    "--bypass-signature",
];

pub const USAGE: &str = "\
Usage: pacman <OPERATION> [OPTIONS] [TARGETS...]

DDI-native package manager for immutable OS (live /usr is never mutated).
Every repository index and DDI package is verified with dual ML-DSA-87 + SLH-DSA-SHA2-256s
signatures and SHA-384 digests, with out-of-/var min_repo_generation anti-rollback.

Operations:
  -Sy                    sync and verify dual-signed DDI repository indexes
  -S <PKG...>            resolve deps, verify, and transactionally install DDI packages
  -Syu                   atomic coupled A/B OS + extension/app upgrade with rollback safety
  -Ss [QUERY...]         search synced verified DDI repository indexes
  -U <FILE.raw...>       verify and transactionally install local signed DDI image(s)
  -R <PKG...>            check reverse-deps, transactionally remove DDI(s), refresh overlays
  -Q                     list installed DDI packages and active OS slot
  -Qi <PKG...>           inspect detailed installed DDI metadata and SHA-384 digests
  -Ql <PKG...>           list files contained in installed DDI package(s)
  --run <APP> [-- ARGS]  verify and execute an installed DdiKind::App in private RO nodev,nosuid ns

Options:
  --user                 operate on user-scoped App DDIs (~/.local/share/os/apps)
  --config FILE          path to pacman.conf (default /etc/pacman.conf)
  --root DIR             alternate system root prefix (default /)
  --esp DIR              boot ESP directory (default <ROOT>/boot)
  --user-home DIR        override home directory for --user mode
  --trust FILE           override pinned os.trust JSON anchor
  --pin FILE             override pinned publisher-pins JSON
  --entrypoint NAME      select a specific entrypoint when invoking --run <APP>
  --manifest FILE        companion manifest JSON for single-file -U
  --sig FILE             companion dual-signature JSON for single-file -U
  --delegation FILE      optional cold-root delegation JSON for single-file -U
  --metadata-ttl-secs N  clamp maximum repository metadata freshness age in seconds
  --json[=pretty|short]  emit structured JSON output
  -h, --help             display this help and exit";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacmanOp {
    SyncOnly,
    SyncInstall { refresh_sync: bool },
    SysUpgrade,
    Search,
    UpgradeLocal,
    Remove,
    QueryList,
    QueryInfo,
    QueryFiles,
    RunApp,
}

#[derive(Clone, Debug)]
pub struct PacmanOptions {
    pub op: PacmanOp,
    pub targets: Vec<String>,
    pub run_entrypoint: Option<String>,
    pub run_args: Vec<String>,
    pub scope: InstallScope,
    pub config_path: PathBuf,
    pub root_dir: PathBuf,
    pub esp_dir: Option<PathBuf>,
    pub user_home: Option<PathBuf>,
    pub trust_override: Option<PathBuf>,
    pub pins_override: Option<PathBuf>,
    pub local_manifest: Option<PathBuf>,
    pub local_sig: Option<PathBuf>,
    pub local_delegation: Option<PathBuf>,
    pub metadata_ttl_secs: Option<u64>,
    pub json: JsonMode,
}

#[derive(Debug)]
pub enum PacmanAction {
    Help(String),
    Run(Box<PacmanOptions>),
}

/// Host control-plane backend for `pacman` (abstracting `/dev/boot-ctl`, `/dev/ext-ctl`,
/// A/B CowFS volume materialization, clock, and optional cloud repository fetches so both live OS
/// and unit/integration tests share 100% logic).
pub trait PacmanBackend: BootCtlBackend {
    fn refresh_extensions(&mut self, class: ExtensionClass) -> Result<ExtRefreshResp, String>;

    /// Materialize a verified A/B rootfs DDI into a real local `os-cowfs` volume BEFORE writing a
    /// BLS entry or switching `loader.conf` default.
    fn materialize_rootfs_volume(
        &mut self,
        volume_id: &str,
        manifest: &CatalogDdiManifestV4,
        expected_archive_root_hex: &str,
        raw_bytes: &[u8],
    ) -> Result<(), String>;

    /// Return current Unix timestamp in seconds (overridable strictly by test backends, never CLI).
    fn now_unix_secs(&self) -> u64 {
        current_unix_secs()
    }

    /// Whether `root_dir` targets the live running OS instance (allowing live `/dev/boot-ctl` and
    /// `/dev/ext-ctl` control calls). Alternate roots (`--root /mnt`) remain strictly offline.
    fn is_live_host(&self, root_dir: &Path) -> bool {
        root_dir == Path::new("/")
    }

    fn fetch_cloud_repo(
        &mut self,
        repo_id: &str,
        _org: Option<&str>,
    ) -> Result<(Vec<u8>, Vec<u8>, Option<Vec<u8>>), String> {
        Err(format!(
            "cloud repository '{repo_id}' unavailable in offline mode (configure a file:// server or sync while online)"
        ))
    }
}

pub struct OsPacmanBackend {
    boot: OsBootCtlBackend<'static>,
    ext: OsExtCtlBackend<'static>,
}

impl Default for OsPacmanBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl OsPacmanBackend {
    pub fn new() -> Self {
        Self {
            boot: OsBootCtlBackend::new(),
            ext: OsExtCtlBackend::new(),
        }
    }
}

impl BootCtlBackend for OsPacmanBackend {
    fn status(&mut self) -> io::Result<BootStatusResp> {
        self.boot.status()
    }
    fn bless(&mut self, req: &BootBlessReq) -> io::Result<BootBlessResp> {
        self.boot.bless(req)
    }
    fn register_tries(&mut self, req: &BootRegisterTriesReq) -> io::Result<BootEntryAttemptRecord> {
        self.boot.register_tries(req)
    }
    fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
        self.boot.get_security_state()
    }
    fn sync_security_state(
        &mut self,
        req: &BootSyncSecurityStateReq,
    ) -> io::Result<SecurityStateRecord> {
        self.boot.sync_security_state(req)
    }
    fn factory_reset(&mut self, req: &BootFactoryResetReq) -> io::Result<BootFactoryResetResp> {
        self.boot.factory_reset(req)
    }
    fn soft_reboot_check(
        &mut self,
        req: &BootSoftRebootCheckReq,
    ) -> io::Result<BootSoftRebootCheckResp> {
        self.boot.soft_reboot_check(req)
    }
    fn soft_reboot_prepare(
        &mut self,
        req: &BootSoftRebootPrepareReq,
    ) -> io::Result<BootSoftRebootPrepareResp> {
        self.boot.soft_reboot_prepare(req)
    }
    fn advance_repo_generation(
        &mut self,
        req: &BootAdvanceRepoGenReq,
    ) -> io::Result<SecurityStateRecord> {
        self.boot.advance_repo_generation(req)
    }
}

impl PacmanBackend for OsPacmanBackend {
    fn refresh_extensions(&mut self, class: ExtensionClass) -> Result<ExtRefreshResp, String> {
        self.ext
            .refresh(&ExtRefreshReq {
                class,
                selector: None,
            })
            .map_err(|e| format!("EXT_IOC_REFRESH({class}) failed: {e}"))
    }

    fn materialize_rootfs_volume(
        &mut self,
        volume_id: &str,
        manifest: &CatalogDdiManifestV4,
        expected_archive_root_hex: &str,
        raw_bytes: &[u8],
    ) -> Result<(), String> {
        let mut sys = OsSysupdateBackend::new();
        sys.materialize_rootfs_volume(volume_id, manifest, expected_archive_root_hex, raw_bytes)
    }
}

fn is_forbidden_flag(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    FORBIDDEN_BYPASS_FLAGS.contains(&key)
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn parse_args(args: &[String]) -> Result<PacmanAction, (String, i32)> {
    const PROG: &str = "pacman";
    let mut targets: Vec<String> = Vec::new();
    let mut run_entrypoint: Option<String> = None;
    let mut run_args: Vec<String> = Vec::new();
    let mut after_double_dash = false;
    let mut scope = InstallScope::System;
    let mut config_path: Option<PathBuf> = None;
    let mut root_dir = PathBuf::from("/");
    let mut esp_dir: Option<PathBuf> = None;
    let mut user_home: Option<PathBuf> = None;
    let mut trust_override: Option<PathBuf> = None;
    let mut pins_override: Option<PathBuf> = None;
    let mut local_manifest: Option<PathBuf> = None;
    let mut local_sig: Option<PathBuf> = None;
    let mut local_delegation: Option<PathBuf> = None;
    let mut metadata_ttl_secs: Option<u64> = None;
    let mut json = JsonMode::Off;

    let mut op_mode: Option<char> = None;
    let mut flag_y = false;
    let mut flag_u = false;
    let mut flag_s = false;
    let mut flag_i = false;
    let mut flag_l = false;

    let mut idx = 0;
    while idx < args.len() {
        let arg = &args[idx];
        if after_double_dash {
            run_args.push(arg.clone());
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        if op_mode == Some('X') && !targets.is_empty() {
            run_args.push(arg.clone());
            idx += 1;
            continue;
        }
        if matches!(arg.as_str(), "-h" | "--help" | "help") {
            return Ok(PacmanAction::Help(USAGE.to_string()));
        }
        if is_forbidden_flag(arg) {
            return Err((
                format!(
                    "{PROG}: option '{arg}' is forbidden (dual PQC verification, TTL freshness, dependency safety, and anti-rollback cannot be bypassed)"
                ),
                2,
            ));
        }

        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };
        let take_val = |i: &mut usize, inline: Option<&str>, name: &str| -> Result<String, (String, i32)> {
            if let Some(v) = inline {
                return Ok(v.to_string());
            }
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| (format!("{PROG}: {name} requires a value"), 2))
        };

        if flag.starts_with("--") {
            match flag {
                "--user" => scope = InstallScope::User,
                "--config" => config_path = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--root" => root_dir = PathBuf::from(take_val(&mut idx, inline, flag)?),
                "--esp" | "--esp-path" => esp_dir = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--user-home" => user_home = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--trust" => trust_override = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--pin" | "--pins" => pins_override = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--manifest" => local_manifest = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--sig" => local_sig = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--delegation" => local_delegation = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
                "--metadata-ttl-secs" => {
                    let raw = take_val(&mut idx, inline, flag)?;
                    let v: u64 = raw
                        .parse()
                        .map_err(|_| (format!("{PROG}: invalid --metadata-ttl-secs '{raw}'"), 2))?;
                    if v == 0 {
                        return Err((format!("{PROG}: --metadata-ttl-secs must be >= 1"), 2));
                    }
                    metadata_ttl_secs = Some(v);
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
                "--noconfirm" => {}
                "--sync" => {
                    if op_mode.is_some() && op_mode != Some('S') {
                        return Err((format!("{PROG}: only one primary operation may be specified"), 2));
                    }
                    op_mode = Some('S');
                }
                "--refresh" => flag_y = true,
                "--sysupgrade" => flag_u = true,
                "--search" => flag_s = true,
                "--upgrade" => {
                    if op_mode.is_some() && op_mode != Some('U') {
                        return Err((format!("{PROG}: only one primary operation may be specified"), 2));
                    }
                    op_mode = Some('U');
                }
                "--remove" => {
                    if op_mode.is_some() && op_mode != Some('R') {
                        return Err((format!("{PROG}: only one primary operation may be specified"), 2));
                    }
                    op_mode = Some('R');
                }
                "--query" => {
                    if op_mode.is_some() && op_mode != Some('Q') {
                        return Err((format!("{PROG}: only one primary operation may be specified"), 2));
                    }
                    op_mode = Some('Q');
                }
                "--info" => flag_i = true,
                "--list" => flag_l = true,
                "--entrypoint" => run_entrypoint = Some(take_val(&mut idx, inline, flag)?),
                "--run" => {
                    if op_mode.is_some() && op_mode != Some('X') {
                        return Err((format!("{PROG}: only one primary operation may be specified"), 2));
                    }
                    op_mode = Some('X');
                    if let Some(v) = inline {
                        targets.push(v.to_string());
                    }
                }
                other => return Err((format!("{PROG}: unsupported option '{other}'"), 2)),
            }
        } else if flag.starts_with('-') && flag.len() > 1 {
            for ch in flag[1..].chars() {
                match ch {
                    'S' | 'U' | 'R' | 'Q' => {
                        if op_mode.is_some() && op_mode != Some(ch) {
                            return Err((
                                format!("{PROG}: conflicting operations '-{}' and '-{ch}'", op_mode.unwrap()),
                                2,
                            ));
                        }
                        op_mode = Some(ch);
                    }
                    'y' => flag_y = true,
                    'u' => flag_u = true,
                    's' => flag_s = true,
                    'i' => flag_i = true,
                    'l' => flag_l = true,
                    'd' => {
                        return Err((
                            format!("{PROG}: option '-d' is forbidden (dependency checks cannot be bypassed)"),
                            2,
                        ));
                    }
                    other => {
                        return Err((format!("{PROG}: unsupported short flag '-{other}'"), 2));
                    }
                }
            }
        } else {
            targets.push(arg.clone());
        }
        idx += 1;
    }

    let op = match op_mode {
        Some('S') => {
            if flag_s {
                PacmanOp::Search
            } else if flag_u {
                PacmanOp::SysUpgrade
            } else if flag_y && targets.is_empty() {
                PacmanOp::SyncOnly
            } else {
                PacmanOp::SyncInstall {
                    refresh_sync: flag_y,
                }
            }
        }
        Some('U') => PacmanOp::UpgradeLocal,
        Some('R') => PacmanOp::Remove,
        Some('Q') => {
            if flag_i {
                PacmanOp::QueryInfo
            } else if flag_l {
                PacmanOp::QueryFiles
            } else {
                PacmanOp::QueryList
            }
        }
        Some('X') => PacmanOp::RunApp,
        _ => {
            return Err((format!("{PROG}: no operation specified\n{USAGE}"), 2));
        }
    };

    let config_path = config_path.unwrap_or_else(|| root_dir.join("etc/pacman.conf"));
    Ok(PacmanAction::Run(Box::new(PacmanOptions {
        op,
        targets,
        run_entrypoint,
        run_args,
        scope,
        config_path,
        root_dir,
        esp_dir,
        user_home,
        trust_override,
        pins_override,
        local_manifest,
        local_sig,
        local_delegation,
        metadata_ttl_secs,
        json,
    })))
}

struct PacmanPaths {
    root_dir: PathBuf,
    user_home: Option<PathBuf>,
    system_local_db: PathBuf,
    system_sync_db: PathBuf,
    system_journal: PathBuf,
    user_local_db: Option<PathBuf>,
    user_sync_db: Option<PathBuf>,
    user_journal: Option<PathBuf>,
    user_security_state: Option<PathBuf>,
    extensions_dir: PathBuf,
    confexts_dir: PathBuf,
    apps_dir: PathBuf,
    user_apps_dir: Option<PathBuf>,
    machines_dir: PathBuf,
    system_launchers_dir: PathBuf,
    user_launchers_dir: Option<PathBuf>,
    esp_dir: PathBuf,
}

impl PacmanPaths {
    fn from_opts(opts: &PacmanOptions) -> Result<Self, String> {
        let root = &opts.root_dir;
        let esp_dir = opts
            .esp_dir
            .clone()
            .unwrap_or_else(|| root.join("boot"));
        let user_home = if opts.scope == InstallScope::User || opts.user_home.is_some() {
            let h = opts
                .user_home
                .clone()
                .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
                .ok_or_else(|| "cannot resolve user home directory for --user mode".to_string())?;
            Some(h)
        } else {
            None
        };
        let (user_local_db, user_sync_db, user_journal, user_apps_dir, user_launchers_dir, user_security_state) =
            if let Some(ref home) = user_home {
                let pac = home.join(".local/share/os/pacman");
                let apps = home.join(abi::ext_ctl::APPS_USER_REL_DIR);
                (
                    Some(pac.join("local")),
                    Some(pac.join("sync")),
                    Some(pac.join("journal")),
                    Some(apps.clone()),
                    Some(apps.join("launchers")),
                    Some(home.join(".config/os/pacman-security-state.json")),
                )
            } else {
                (None, None, None, None, None, None)
            };

        Ok(Self {
            root_dir: root.clone(),
            user_home,
            system_local_db: root.join("var/lib/pacman/local"),
            system_sync_db: root.join("var/lib/pacman/sync"),
            system_journal: root.join("var/lib/pacman/journal"),
            user_local_db,
            user_sync_db,
            user_journal,
            user_security_state,
            extensions_dir: root.join("var/lib/extensions"),
            confexts_dir: root.join("var/lib/confexts"),
            apps_dir: root.join("var/lib/apps"),
            user_apps_dir,
            machines_dir: root.join("var/lib/machines"),
            system_launchers_dir: root.join("run/os/apps"),
            user_launchers_dir,
            esp_dir,
        })
    }

    fn active_local_db(&self, scope: InstallScope) -> Result<&Path, String> {
        match scope {
            InstallScope::System => Ok(&self.system_local_db),
            InstallScope::User => self
                .user_local_db
                .as_deref()
                .ok_or_else(|| "user local DB unavailable".to_string()),
        }
    }

    fn active_sync_db(&self, scope: InstallScope) -> Result<&Path, String> {
        match scope {
            InstallScope::System => Ok(&self.system_sync_db),
            InstallScope::User => self
                .user_sync_db
                .as_deref()
                .ok_or_else(|| "user sync DB unavailable".to_string()),
        }
    }

    fn active_journal(&self, scope: InstallScope) -> Result<&Path, String> {
        match scope {
            InstallScope::System => Ok(&self.system_journal),
            InstallScope::User => self
                .user_journal
                .as_deref()
                .ok_or_else(|| "user journal unavailable".to_string()),
        }
    }

    fn slot_dir_for(&self, kind: DdiKind, scope: InstallScope) -> Result<&Path, String> {
        match (kind, scope) {
            (DdiKind::App, InstallScope::User) => self
                .user_apps_dir
                .as_deref()
                .ok_or_else(|| "user apps dir unavailable".to_string()),
            (_, InstallScope::User) => Err(format!(
                "DDI kind '{kind}' cannot be installed with --user (only DdiKind::App is permitted)"
            )),
            (DdiKind::Sysext, InstallScope::System) => Ok(&self.extensions_dir),
            (DdiKind::Confext, InstallScope::System) => Ok(&self.confexts_dir),
            (DdiKind::App, InstallScope::System) => Ok(&self.apps_dir),
            (DdiKind::Rootfs | DdiKind::Boot, InstallScope::System) => Ok(&self.machines_dir),
            (DdiKind::Home, _) => {
                Err("portable home DDIs are managed exclusively by homectl".into())
            }
        }
    }

    fn scope_base_dir(&self, scope: InstallScope) -> Result<&Path, String> {
        match scope {
            InstallScope::System => Ok(&self.root_dir),
            InstallScope::User => self
                .user_home
                .as_deref()
                .ok_or_else(|| "user home dir unavailable".to_string()),
        }
    }

    fn launchers_dir(&self, scope: InstallScope) -> Result<&Path, String> {
        match scope {
            InstallScope::System => Ok(&self.system_launchers_dir),
            InstallScope::User => self
                .user_launchers_dir
                .as_deref()
                .ok_or_else(|| "user launchers dir unavailable".to_string()),
        }
    }
}

fn load_pacman_config(opts: &PacmanOptions) -> Result<PacmanConfig, String> {
    if opts.config_path.is_file() {
        let text = fs::read_to_string(&opts.config_path)
            .map_err(|e| format!("read {}: {e}", opts.config_path.display()))?;
        PacmanConfig::parse(&text).map_err(|e| e.to_string())
    } else {
        Ok(PacmanConfig::default())
    }
}

fn load_trust_and_pins(
    opts: &PacmanOptions,
    cfg: &PacmanConfig,
    security_state: &SecurityStateRecord,
) -> Result<(Option<Trust>, Vec<LocalPublisherPin>), String> {
    let trust_path = opts.trust_override.as_ref().unwrap_or(&cfg.trust_file);
    let trust = if trust_path.is_file() {
        let bytes = fs::read(trust_path)
            .map_err(|e| format!("read trust anchor {}: {e}", trust_path.display()))?;
        Some(
            verify_trust_anchor_bytes(&bytes, security_state)
                .map_err(|e| format!("verify trust anchor {}: {e}", trust_path.display()))?,
        )
    } else {
        None
    };

    let pins_path = opts.pins_override.as_ref().unwrap_or(&cfg.pins_file);
    let pins = if pins_path.is_file() {
        let bytes = fs::read(pins_path)
            .map_err(|e| format!("read publisher pins {}: {e}", pins_path.display()))?;
        parse_publisher_pins(&bytes)?
    } else {
        Vec::new()
    };

    Ok((trust, pins))
}

/// Fail-closed out-of-`/var` anti-rollback security state loader.
///
/// - On live host (`backend.is_live_host`), `/dev/boot-ctl` retrieval failures fail closed unless
///   user-scoped with no live controller.
/// - Target ESP `/boot/os-security-state.json` and user `~/.config/os/pacman-security-state.json`
///   return `Ok(None)` ONLY when genuinely absent (`NotFound`), failing closed on any read,
///   parse, or validation corruption so floors and revocations can never be silently dropped!
fn load_effective_security_state(
    opts: &PacmanOptions,
    paths: &PacmanPaths,
    backend: &mut impl PacmanBackend,
) -> Result<SecurityStateRecord, String> {
    let live = backend.is_live_host(&opts.root_dir);
    let mut sec = if live {
        match backend.get_security_state() {
            Ok(s) => {
                s.validate()
                    .map_err(|e| format!("invalid host security state: {e}"))?;
                s
            }
            Err(e) if opts.scope == InstallScope::User && e.kind() == io::ErrorKind::NotFound => {
                SecurityStateRecord::new()
            }
            Err(e) => {
                return Err(format!(
                    "failed to read host out-of-/var security state (refusing fail-open): {e}"
                ));
            }
        }
    } else {
        SecurityStateRecord::new()
    };

    if let Some(esp_sec) = read_esp_security_state(&paths.esp_dir)? {
        sec.merge_monotonic(&esp_sec);
    }
    if opts.scope == InstallScope::User
        && let Some(ref user_sec_path) = paths.user_security_state
        && let Some(user_sec) = read_optional_security_state_file(user_sec_path)?
    {
        sec.merge_monotonic(&user_sec);
    }
    sec.validate()
        .map_err(|e| format!("invalid merged security state: {e}"))?;
    Ok(sec)
}

fn persist_repo_generation_floor(
    opts: &PacmanOptions,
    paths: &PacmanPaths,
    repo_id: &str,
    repo_generation: u64,
    index_sha384: &str,
    now_sec: u64,
    backend: &mut impl PacmanBackend,
) -> Result<(), String> {
    let live = backend.is_live_host(&opts.root_dir);
    match opts.scope {
        InstallScope::System => {
            let mut updated = if live {
                let req = BootAdvanceRepoGenReq {
                    repo_id: repo_id.to_string(),
                    repo_generation,
                    index_sha384: Some(index_sha384.to_string()),
                };
                backend
                    .advance_repo_generation(&req)
                    .map_err(|e| format!("advance out-of-/var min_repo_generation: {e}"))?
            } else {
                load_effective_security_state(opts, paths, backend)?
            };
            updated
                .advance_repo_generation(repo_id, repo_generation, now_sec)
                .map_err(|e| format!("advance security floor: {e}"))?;
            if paths.esp_dir.is_dir() {
                merge_and_write_security_state_file(
                    &paths.esp_dir.join("os-security-state.json"),
                    &updated,
                )?;
            } else if !live {
                return Err(format!(
                    "offline --root target ESP '{}' does not exist (cannot persist anti-rollback floor)",
                    paths.esp_dir.display()
                ));
            }
            Ok(())
        }
        InstallScope::User => {
            if let Some(ref user_sec_path) = paths.user_security_state {
                let mut inc = SecurityStateRecord::new();
                inc.advance_repo_generation(repo_id, repo_generation, now_sec)?;
                merge_and_write_security_state_file(user_sec_path, &inc)?;
            }
            Ok(())
        }
    }
}

fn load_installed_db(dir: &Path) -> Result<Vec<InstalledPackageRecord>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let rd = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd.flatten() {
        let desc_path = entry.path().join("desc.json");
        if !desc_path.is_file() {
            continue;
        }
        let bytes =
            fs::read(&desc_path).map_err(|e| format!("read {}: {e}", desc_path.display()))?;
        let rec: InstalledPackageRecord = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse {}: {e}", desc_path.display()))?;
        out.push(rec);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    Ok(out)
}

fn local_db_desc_path(db_dir: &Path, name: &str, version: &str) -> PathBuf {
    db_dir.join(format!("{name}-{version}")).join("desc.json")
}

fn sync_repositories(
    opts: &PacmanOptions,
    cfg: &PacmanConfig,
    paths: &PacmanPaths,
    trust: Option<&Trust>,
    pins: &[LocalPublisherPin],
    now_sec: u64,
    backend: &mut impl PacmanBackend,
) -> Result<Vec<VerifiedRepoIndex>, String> {
    if cfg.repos.is_empty() {
        return Err("no repositories configured in pacman.conf".into());
    }
    let sync_dir = paths.active_sync_db(opts.scope)?;
    fs::create_dir_all(sync_dir)
        .map_err(|e| format!("mkdir {}: {e}", sync_dir.display()))?;
    let sec = load_effective_security_state(opts, paths, backend)?;
    let os_pins_json = serde_json::to_vec(pins).map_err(|e| e.to_string())?;
    let os_pins: Vec<PublisherPin> =
        serde_json::from_slice(&os_pins_json).map_err(|e| e.to_string())?;
    let freshness_policy = IndexFreshnessPolicy {
        local_ttl_ceiling_secs: cfg.metadata_ttl_secs,
        cli_ttl_secs: opts.metadata_ttl_secs,
        last_seen_unix_secs: (sec.updated_at_sec > 0).then_some(sec.updated_at_sec),
        allow_expired_for_query: false,
    };

    let mut synced = Vec::with_capacity(cfg.repos.len());
    for repo in &cfg.repos {
        let (idx_bytes, sig_bytes, del_bytes) = fetch_repo_index_bytes(repo, backend)?;
        let verified = verify_repo_index(
            &idx_bytes,
            &sig_bytes,
            trust,
            del_bytes.as_deref(),
            &os_pins,
            &sec,
            now_sec,
            &freshness_policy,
        )
        .map_err(|e| format!("sync repository '{}': {e}", repo.repo_id))?;

        if verified.index.repo_id != repo.repo_id {
            return Err(format!(
                "repository '{}' served index with mismatched repo_id '{}'",
                repo.repo_id, verified.index.repo_id
            ));
        }
        if verified.index.scope != repo.scope {
            return Err(format!(
                "repository '{}' served index with mismatched trust scope '{:?}' (expected '{:?}')",
                repo.repo_id, verified.index.scope, repo.scope
            ));
        }

        // Advance out-of-/var anti-rollback floor BEFORE publishing synced DB!
        persist_repo_generation_floor(
            opts,
            paths,
            &verified.index.repo_id,
            verified.index.repo_generation,
            &verified.index_sha384,
            now_sec,
            backend,
        )?;

        write_atomic_file(&sync_dir.join(format!("{}.db.json", repo.repo_id)), &idx_bytes)
            .map_err(|e| e.to_string())?;
        write_atomic_file(
            &sync_dir.join(format!("{}.db.sig.json", repo.repo_id)),
            &sig_bytes,
        )
        .map_err(|e| e.to_string())?;
        if let Some(ref db) = del_bytes {
            write_atomic_file(
                &sync_dir.join(format!("{}.db.delegation.json", repo.repo_id)),
                db,
            )
            .map_err(|e| e.to_string())?;
        }
        synced.push(verified);
    }

    Ok(synced)
}

fn fetch_repo_index_bytes(
    repo: &RepoConfig,
    backend: &mut impl PacmanBackend,
) -> Result<(Vec<u8>, Vec<u8>, Option<Vec<u8>>), String> {
    match &repo.server {
        RepoServer::FileDir(dir) => {
            let idx_path = dir.join("repo.index.json");
            let sig_path = dir.join("repo.index.sig.json");
            let del_path = dir.join("repo.index.delegation.json");
            let idx = fs::read(&idx_path)
                .map_err(|e| format!("read {}: {e}", idx_path.display()))?;
            let sig = fs::read(&sig_path)
                .map_err(|e| format!("read {}: {e}", sig_path.display()))?;
            let del = if del_path.is_file() {
                Some(
                    fs::read(&del_path)
                        .map_err(|e| format!("read {}: {e}", del_path.display()))?,
                )
            } else {
                None
            };
            Ok((idx, sig, del))
        }
        RepoServer::CloudOfficial => backend.fetch_cloud_repo(&repo.repo_id, None),
        RepoServer::CloudOrg(slug) => backend.fetch_cloud_repo(&repo.repo_id, Some(slug)),
    }
}

fn load_synced_verified_repos(
    opts: &PacmanOptions,
    cfg: &PacmanConfig,
    paths: &PacmanPaths,
    trust: Option<&Trust>,
    pins: &[LocalPublisherPin],
    now_sec: u64,
    allow_expired_for_query: bool,
    backend: &mut impl PacmanBackend,
) -> Result<Vec<VerifiedRepoIndex>, String> {
    let primary_sync = paths.active_sync_db(opts.scope)?;
    let fallback_sync = &paths.system_sync_db;
    let sec = load_effective_security_state(opts, paths, backend)?;
    let os_pins_json = serde_json::to_vec(pins).map_err(|e| e.to_string())?;
    let os_pins: Vec<PublisherPin> =
        serde_json::from_slice(&os_pins_json).map_err(|e| e.to_string())?;
    let policy = IndexFreshnessPolicy {
        local_ttl_ceiling_secs: cfg.metadata_ttl_secs,
        cli_ttl_secs: opts.metadata_ttl_secs,
        last_seen_unix_secs: (sec.updated_at_sec > 0).then_some(sec.updated_at_sec),
        allow_expired_for_query,
    };

    let mut out = Vec::new();
    let repo_ids: Vec<String> = if !cfg.repos.is_empty() {
        cfg.repos.iter().map(|r| r.repo_id.clone()).collect()
    } else {
        let mut ids = Vec::new();
        for dir in [primary_sync, fallback_sync.as_path()] {
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if let Some(id) = name.strip_suffix(".db.json")
                        && !ids.iter().any(|x| x == id)
                    {
                        ids.push(id.to_string());
                    }
                }
            }
        }
        ids.sort();
        ids
    };

    for repo_id in repo_ids {
        let dir = if primary_sync.join(format!("{repo_id}.db.json")).is_file() {
            primary_sync
        } else if opts.scope == InstallScope::User
            && fallback_sync.join(format!("{repo_id}.db.json")).is_file()
        {
            fallback_sync.as_path()
        } else {
            continue;
        };
        let idx = fs::read(dir.join(format!("{repo_id}.db.json")))
            .map_err(|e| format!("read synced db '{repo_id}': {e}"))?;
        let sig = fs::read(dir.join(format!("{repo_id}.db.sig.json")))
            .map_err(|e| format!("read synced sig '{repo_id}': {e}"))?;
        let del_path = dir.join(format!("{repo_id}.db.delegation.json"));
        let del = if del_path.is_file() {
            Some(fs::read(&del_path).map_err(|e| format!("read {}: {e}", del_path.display()))?)
        } else {
            None
        };
        let verified = verify_repo_index(
            &idx,
            &sig,
            trust,
            del.as_deref(),
            &os_pins,
            &sec,
            now_sec,
            &policy,
        )
        .map_err(|e| format!("verify cached repository '{repo_id}': {e}"))?;
        if verified.index.repo_id != repo_id {
            return Err(format!(
                "cached repository '{repo_id}' contains mismatched repo_id '{}'",
                verified.index.repo_id
            ));
        }
        if let Some(repo_cfg) = cfg.repos.iter().find(|r| r.repo_id == repo_id)
            && verified.index.scope != repo_cfg.scope
        {
            return Err(format!(
                "cached repository '{repo_id}' has mismatched scope '{:?}' (configured '{:?}')",
                verified.index.scope, repo_cfg.scope
            ));
        }
        out.push(verified);
    }

    if out.is_empty() {
        return Err("no synced verified repository databases found (run `pacman -Sy` first)".into());
    }
    Ok(out)
}

struct RawKernelBundle {
    kernel_bytes: Vec<u8>,
    kernel_sig_bytes: Vec<u8>,
    initramfs: Option<(Vec<u8>, Vec<u8>)>,
}

struct VerifiedKernelBundle {
    kernel_bytes: Vec<u8>,
    kernel_sig_bytes: Vec<u8>,
    kernel_desc: abi::boot::WasmKernelDescriptor,
    initramfs: Option<(Vec<u8>, Vec<u8>)>,
}

#[allow(clippy::type_complexity)]
fn fetch_package_files_from_repo(
    repo: &RepoConfig,
    desc: &PackageDescriptor,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>, Option<RawKernelBundle>), String> {
    let RepoServer::FileDir(dir) = &repo.server else {
        return Err(format!(
            "package '{}' requires a local/airgapped file:// repository directory in offline mode",
            desc.name
        ));
    };
    let stem = format!("{}_{}", desc.name, desc.version);
    let read_rel = |opt: Option<&str>, fallback: String, label: &str| -> Result<Vec<u8>, String> {
        let rel = opt.map(str::to_string).unwrap_or(fallback);
        os_package::index::validate_safe_rel_artifact_path(&rel, label)
            .map_err(|e| e.to_string())?;
        let p = dir.join(&rel);
        fs::read(&p).map_err(|e| format!("read {label} {}: {e}", p.display()))
    };
    let raw = read_rel(desc.raw_file.as_deref(), format!("{stem}.raw"), "raw_file")?;
    let man = read_rel(
        desc.manifest_file.as_deref(),
        format!("{stem}.manifest.json"),
        "manifest_file",
    )?;
    let sig = read_rel(
        desc.sig_file.as_deref(),
        format!("{stem}.sig.json"),
        "sig_file",
    )?;
    let del = match &desc.delegation_file {
        Some(rel) => Some(read_rel(Some(rel), String::new(), "delegation_file")?),
        None => {
            let p = dir.join(format!("{stem}.delegation.json"));
            if p.is_file() {
                Some(fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?)
            } else {
                None
            }
        }
    };
    let kernel = if let Some(ref k_rel) = desc.kernel_file {
        let kb = read_rel(Some(k_rel), String::new(), "kernel_file")?;
        let ksig = read_rel(
            desc.kernel_sig_file.as_deref(),
            format!("{k_rel}.sig"),
            "kernel_sig_file",
        )?;
        let initramfs = if let Some(ref i_rel) = desc.initramfs_file {
            let ib = read_rel(Some(i_rel), String::new(), "initramfs_file")?;
            let isig = read_rel(
                desc.initramfs_sig_file.as_deref(),
                format!("{i_rel}.sig"),
                "initramfs_sig_file",
            )?;
            Some((ib, isig))
        } else {
            None
        };
        Some(RawKernelBundle {
            kernel_bytes: kb,
            kernel_sig_bytes: ksig,
            initramfs,
        })
    } else {
        None
    };
    Ok((raw, man, sig, del, kernel))
}

fn verify_kernel_bundle(
    raw: RawKernelBundle,
    trust: Option<&Trust>,
    sec: &SecurityStateRecord,
) -> Result<VerifiedKernelBundle, String> {
    let t = trust
        .ok_or_else(|| "kernel/UKI verification requires pinned os.trust anchor".to_string())?;
    let kd = verify_dual_kernel_descriptor_bytes(&raw.kernel_bytes, &raw.kernel_sig_bytes, t, sec)?;
    if let Some((ref ib, ref isig)) = raw.initramfs {
        let _ = verify_dual_initramfs_descriptor_bytes(
            ib,
            isig,
            t,
            sec,
            kd.initramfs_sha384.as_deref(),
        )?;
    } else if kd.initramfs_sha384.is_some() {
        return Err(
            "kernel descriptor binds initramfs_sha384 but package provides no signed initramfs_file"
                .into(),
        );
    }
    Ok(VerifiedKernelBundle {
        kernel_bytes: raw.kernel_bytes,
        kernel_sig_bytes: raw.kernel_sig_bytes,
        kernel_desc: kd,
        initramfs: raw.initramfs,
    })
}

struct VerifiedInstallItem {
    planned: PlannedPackage,
    artifact: VerifiedDdiArtifact,
    kernel_payload: Option<VerifiedKernelBundle>,
}

fn verify_refresh_activated_planned(
    class: ExtensionClass,
    resp: &ExtRefreshResp,
    expected: &[(&str, &str, &str)],
) -> Result<(), String> {
    for &(name, version, root_sha384) in expected {
        if let Some(rej) = resp.rejected.iter().find(|r| r.name == name) {
            return Err(format!(
                "kernel rejected {class} extension '{name}_{version}': {}",
                rej.rejection_reason
                    .as_deref()
                    .unwrap_or("verification/policy rejected")
            ));
        }
        let activated = resp.active.iter().any(|a| {
            a.name == name
                && a.version == version
                && a.root_digest_sha384.eq_ignore_ascii_case(root_sha384)
        });
        if !activated {
            return Err(format!(
                "kernel EXT_IOC_REFRESH({class}) did not activate '{name}_{version}' (expected root '{root_sha384}')"
            ));
        }
    }
    Ok(())
}

/// Execute transactional install or upgrade plan with full verification-before-mutation,
/// crash recovery, hidden staging, atomic publish-with-backup, real CowFS A/B volume
/// materialization, `/dev/ext-ctl` active/rejected verification, and fail-closed rollback!
#[allow(clippy::too_many_arguments)]
fn execute_install_plan(
    opts: &PacmanOptions,
    cfg: &PacmanConfig,
    paths: &PacmanPaths,
    items: Vec<VerifiedInstallItem>,
    replaced_removed: &[InstalledPackageRecord],
    now_sec: u64,
    backend: &mut impl PacmanBackend,
) -> Result<Value, String> {
    let _ = cfg;
    let live_host = backend.is_live_host(&opts.root_dir);
    let journal = DeploymentJournalStore::new(paths.active_journal(opts.scope)?);
    let _lock = journal
        .acquire_lock("pacman", now_sec)
        .map_err(|e| e.to_string())?;
    // Strictly recover any interrupted prior crash before starting a fresh transaction!
    journal
        .recover_incomplete(now_sec)
        .map_err(|e| format!("recover prior interrupted transaction: {e}"))?;

    let tx_id = format!("pacman-install-{now_sec}-{}", items.len());
    let mut tx = journal
        .begin_tx(&tx_id, "pacman", opts.scope, now_sec)
        .map_err(|e| e.to_string())?;
    journal
        .advance(&mut tx, DeploymentState::Verified, now_sec)
        .map_err(|e| e.to_string())?;

    let local_db = paths.active_local_db(opts.scope)?.to_path_buf();
    let launchers_dir = paths.launchers_dir(opts.scope)?.to_path_buf();
    let scope_base = paths.scope_base_dir(opts.scope)?.to_path_buf();

    let mut need_refresh_sysext = false;
    let mut need_refresh_confext = false;
    let boot_status_snapshot = if live_host {
        backend.status().ok()
    } else {
        None
    };

    // Coalesce any `OsSlot` + `Kernel` items in this transaction into ONE coherent A/B deployment!
    let ab_os_item = items
        .iter()
        .find(|it| it.planned.descriptor.role == PackageTargetRole::OsSlot);
    let ab_kernel_item = items
        .iter()
        .find(|it| it.planned.descriptor.role == PackageTargetRole::Kernel)
        .or_else(|| items.iter().find(|it| it.kernel_payload.is_some()));

    let coherent_ab_plan = if ab_os_item.is_some() || ab_kernel_item.is_some() {
        let primary = ab_os_item.or(ab_kernel_item).unwrap();
        let entry_id = format!(
            "os-{}-{}.conf",
            primary.planned.descriptor.name, primary.planned.descriptor.version
        );
        if !valid_bls_entry_id(&entry_id) {
            return Err(format!("invalid derived BLS entry id '{entry_id}'"));
        }
        let qid = format!("local:{entry_id}");
        let already_blessed = boot_status_snapshot
            .as_ref()
            .and_then(|s| s.entries.get(&qid))
            .is_some_and(|e| e.status == BootAttemptStatus::Good);
        let slot_vol_id = ab_os_item.map(|b| {
            format!(
                "os-slot-{}-{}",
                b.planned.descriptor.name, b.planned.descriptor.version
            )
        });
        let release_seq = ab_os_item
            .and_then(|b| b.planned.descriptor.release_seq)
            .or_else(|| ab_kernel_item.and_then(|k| k.planned.descriptor.release_seq));
        Some((entry_id, qid, already_blessed, slot_vol_id, release_seq))
    } else {
        None
    };

    let run_tx: Result<Vec<Value>, String> = (|| {
        // 1. Stage EVERY verified artifact into hidden journal staging BEFORE publishing any live file!
        let mut staged_all = Vec::with_capacity(items.len());
        for item in &items {
            let staged = stage_ddi_in_journal(&journal, &mut tx, &item.artifact, now_sec)?;
            staged_all.push((item, staged));
        }
        journal
            .advance(&mut tx, DeploymentState::Staged, now_sec)
            .map_err(|e| e.to_string())?;

        // 2. Remove replaced packages (resolved safely inside `scope_base`, backed up in journal).
        for old in replaced_removed {
            let old_raw = resolve_under_root(&scope_base, &old.ddi_path)?;
            remove_ddi_slot_with_backup(&journal, &mut tx, &old_raw, now_sec)?;
            let old_desc = local_db_desc_path(&local_db, &old.name, &old.version);
            journal
                .remove_with_backup(&mut tx, &old_desc, now_sec)
                .map_err(|e| e.to_string())?;
            if let Some(ref lp) = old.launcher_path {
                let lp_abs = resolve_under_root(&scope_base, lp)?;
                journal
                    .remove_with_backup(&mut tx, &lp_abs, now_sec)
                    .map_err(|e| e.to_string())?;
            }
            match old.ddi_kind {
                DdiKind::Sysext => need_refresh_sysext = true,
                DdiKind::Confext => need_refresh_confext = true,
                _ => {}
            }
        }

        // 3. Publish each verified DDI into its target slot directory and write local DB receipt.
        let mut reports = Vec::with_capacity(items.len());
        let mut expected_sysexts: Vec<(&str, &str, &str)> = Vec::new();
        let mut expected_confexts: Vec<(&str, &str, &str)> = Vec::new();

        for (item, staged) in &staged_all {
            let d = &item.planned.descriptor;
            let slot_base = paths.slot_dir_for(d.ddi_kind, opts.scope)?;
            let dst = publish_staged_ddi_slot(
                &journal,
                &mut tx,
                slot_base,
                &item.artifact,
                staged,
                now_sec,
            )?;

            let is_ab_os = matches!(d.role, PackageTargetRole::OsSlot | PackageTargetRole::Kernel);
            if !is_ab_os
                && let Some(ref prev) = item.planned.replaces
                && prev.version != d.version
            {
                let prev_raw = resolve_under_root(&scope_base, &prev.ddi_path)?;
                if prev_raw != dst.raw {
                    remove_ddi_slot_with_backup(&journal, &mut tx, &prev_raw, now_sec)?;
                }
                let prev_desc = local_db_desc_path(&local_db, &prev.name, &prev.version);
                journal
                    .remove_with_backup(&mut tx, &prev_desc, now_sec)
                    .map_err(|e| e.to_string())?;
            }

            let recorded_ddi_path = if opts.scope == InstallScope::System {
                target_relative_posix_path(&opts.root_dir, &dst.raw)
            } else {
                dst.raw.display().to_string()
            };

            // Discover / preserve `DdiKind::App` entrypoints and write isolated RO `nodev,nosuid`
            // launcher descriptor.
            let app_entrypoints = if d.ddi_kind == DdiKind::App {
                if d.entrypoints.is_empty() {
                    crate::deployment::discover_app_entrypoints_from_raw(
                        &item.artifact.raw_bytes,
                        &d.name,
                        &d.name,
                    )?
                } else {
                    d.entrypoints.clone()
                }
            } else {
                Vec::new()
            };
            let launcher_path = if d.ddi_kind == DdiKind::App {
                let lp = launchers_dir.join(format!("{}.json", d.name));
                let app_desc = AppLaunchDescriptor {
                    version: APP_LAUNCH_DESCRIPTOR_VERSION,
                    name: d.name.clone(),
                    version_str: d.version.clone(),
                    user_scoped: opts.scope == InstallScope::User,
                    ddi_path: recorded_ddi_path.clone(),
                    manifest_sha384: item.artifact.manifest_sha384.clone(),
                    root_sha384: item.artifact.archive_root_hex.clone(),
                    mount_policy: AppMountPolicy::strict_isolated(),
                    entrypoints: app_entrypoints.clone(),
                    declared_grants: d.declared_grants.clone(),
                };
                app_desc.validate().map_err(|e| e.to_string())?;
                let lp_bytes = serde_json::to_vec_pretty(&app_desc).map_err(|e| e.to_string())?;
                let lp_staged = journal
                    .stage_file(&mut tx, &format!("launcher-{}.json", d.name), &lp_bytes, now_sec)
                    .map_err(|e| e.to_string())?;
                journal
                    .publish_staged(&mut tx, &lp_staged, &lp, now_sec)
                    .map_err(|e| e.to_string())?;
                Some(if opts.scope == InstallScope::System {
                    target_relative_posix_path(&opts.root_dir, &lp)
                } else {
                    lp.display().to_string()
                })
            } else {
                None
            };

            let (bls_entry_id, slot_volume_id, already_blessed_slot) = if is_ab_os {
                if let Some((ref eid, _, blessed, ref vol, _)) = coherent_ab_plan {
                    (Some(eid.clone()), vol.clone(), blessed)
                } else {
                    (None, None, false)
                }
            } else {
                (None, None, false)
            };

            let rec = InstalledPackageRecord {
                name: d.name.clone(),
                version: d.version.clone(),
                arch: d.arch.clone(),
                ddi_kind: d.ddi_kind,
                role: d.role,
                scope: d.scope,
                install_scope: opts.scope,
                repo_id: item.planned.repo_id.clone(),
                reason: item.planned.reason,
                manifest_sha384: item.artifact.manifest_sha384.clone(),
                root_sha384: item.artifact.archive_root_hex.clone(),
                ddi_path: recorded_ddi_path,
                launcher_path: launcher_path.clone(),
                bls_entry_id: bls_entry_id.clone(),
                slot_volume_id: slot_volume_id.clone(),
                active: if !live_host {
                    false
                } else {
                    !is_ab_os || already_blessed_slot
                },
                pending_reboot: is_ab_os && !already_blessed_slot,
                blessed_fallback: already_blessed_slot,
                installed_at: now_sec,
                release_seq: d.release_seq,
                description: d.description.clone(),
                depends: d.depends.clone(),
                provides: d.provides.clone(),
                conflicts: d.conflicts.clone(),
                files: if !item.artifact.files.is_empty() {
                    item.artifact.files.clone()
                } else {
                    d.files.clone()
                },
                entrypoints: app_entrypoints,
                declared_grants: d.declared_grants.clone(),
            };

            let desc_path = local_db_desc_path(&local_db, &rec.name, &rec.version);
            let desc_bytes = serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?;
            let desc_st = journal
                .stage_file(&mut tx, &format!("desc-{}-{}.json", rec.name, rec.version), &desc_bytes, now_sec)
                .map_err(|e| e.to_string())?;
            journal
                .publish_staged(&mut tx, &desc_st, &desc_path, now_sec)
                .map_err(|e| e.to_string())?;

            match d.ddi_kind {
                DdiKind::Sysext => {
                    need_refresh_sysext = true;
                    expected_sysexts.push((
                        d.name.as_str(),
                        d.version.as_str(),
                        item.artifact.archive_root_hex.as_str(),
                    ));
                }
                DdiKind::Confext => {
                    need_refresh_confext = true;
                    expected_confexts.push((
                        d.name.as_str(),
                        d.version.as_str(),
                        item.artifact.archive_root_hex.as_str(),
                    ));
                }
                _ => {}
            }

            reports.push(json!({
                "name": rec.name,
                "version": rec.version,
                "ddi_kind": rec.ddi_kind.as_str(),
                "role": rec.role.as_str(),
                "install_scope": rec.install_scope.as_str(),
                "ddi_path": rec.ddi_path,
                "launcher_path": rec.launcher_path,
                "bls_entry_id": rec.bls_entry_id,
                "slot_volume_id": rec.slot_volume_id,
                "pending_reboot": rec.pending_reboot,
                "manifest_sha384": rec.manifest_sha384,
                "root_sha384": rec.root_sha384,
            }));
        }

        // 4. Build ONE coherent bootable A/B deployment (materializing the CowFS rootfs volume +
        //    writing verified kernel/UKI + signed initramfs + ONE single BLS entry) BEFORE flipping
        //    any boot default or registering boot tries!
        if let Some((ref entry_id, ref qid, already_blessed, ref slot_vol_opt, _)) =
            coherent_ab_plan
        {
            if let (Some(base_item), Some(vol_id)) = (ab_os_item, slot_vol_opt.as_deref())
                && !already_blessed
            {
                backend.materialize_rootfs_volume(
                    vol_id,
                    &base_item.artifact.manifest,
                    &base_item.artifact.archive_root_hex,
                    &base_item.artifact.raw_bytes,
                )?;
            }

            let mut linux_rel = "/vmlinuz-os-wasm".to_string();
            let mut initrd_rels: Vec<String> = Vec::new();
            let mut kernel_ver = ab_os_item
                .map(|b| b.planned.descriptor.version.clone())
                .unwrap_or_else(|| "current".to_string());
            if let Some(k_item) = ab_kernel_item
                && let Some(ref kp) = k_item.kernel_payload
            {
                kernel_ver = kp.kernel_desc.version.clone();
                linux_rel = format!(
                    "/vmlinuz-{}-{}",
                    k_item.planned.descriptor.name, k_item.planned.descriptor.version
                );
                let k_abs = paths.esp_dir.join(linux_rel.trim_start_matches('/'));
                let ks_abs = paths
                    .esp_dir
                    .join(format!("{}.sig", linux_rel.trim_start_matches('/')));
                let k_st = journal
                    .stage_file(
                        &mut tx,
                        &format!("kernel-{}-{}.json", k_item.planned.descriptor.name, k_item.planned.descriptor.version),
                        &kp.kernel_bytes,
                        now_sec,
                    )
                    .map_err(|e| e.to_string())?;
                let ks_st = journal
                    .stage_file(
                        &mut tx,
                        &format!("kernel-{}-{}.sig", k_item.planned.descriptor.name, k_item.planned.descriptor.version),
                        &kp.kernel_sig_bytes,
                        now_sec,
                    )
                    .map_err(|e| e.to_string())?;
                journal
                    .publish_staged(&mut tx, &k_st, &k_abs, now_sec)
                    .map_err(|e| e.to_string())?;
                journal
                    .publish_staged(&mut tx, &ks_st, &ks_abs, now_sec)
                    .map_err(|e| e.to_string())?;

                if let Some((ref ib, ref isig)) = kp.initramfs {
                    let initrd_rel = format!(
                        "/initramfs-{}-{}.img",
                        k_item.planned.descriptor.name, k_item.planned.descriptor.version
                    );
                    let i_abs = paths.esp_dir.join(initrd_rel.trim_start_matches('/'));
                    let is_abs = paths
                        .esp_dir
                        .join(format!("{}.sig", initrd_rel.trim_start_matches('/')));
                    let i_st = journal
                        .stage_file(
                            &mut tx,
                            &format!("initrd-{}-{}.img", k_item.planned.descriptor.name, k_item.planned.descriptor.version),
                            ib,
                            now_sec,
                        )
                        .map_err(|e| e.to_string())?;
                    let is_st = journal
                        .stage_file(
                            &mut tx,
                            &format!("initrd-{}-{}.sig", k_item.planned.descriptor.name, k_item.planned.descriptor.version),
                            isig,
                            now_sec,
                        )
                        .map_err(|e| e.to_string())?;
                    journal
                        .publish_staged(&mut tx, &i_st, &i_abs, now_sec)
                        .map_err(|e| e.to_string())?;
                    journal
                        .publish_staged(&mut tx, &is_st, &is_abs, now_sec)
                        .map_err(|e| e.to_string())?;
                    initrd_rels.push(initrd_rel);
                }
            }

            let root_vol_spec = slot_vol_opt.as_deref().unwrap_or("auto");
            let cmdline = format!(
                "root=cowfs:UUID={root_vol_spec} ro rootflags=subvol=@ os.usr={OS_USR_IMAGE_CURRENT} init=/usr/bin/init"
            );
            parse_root_target_from_cmdline(&cmdline)
                .map_err(|e| format!("invalid A/B BLS cmdline: {e}"))?;
            let bls = BlsEntry {
                id: entry_id.clone(),
                source: BlsEntrySource::Local,
                qualified_id: qid.clone(),
                title: format!("OS {kernel_ver}"),
                version: Some(kernel_ver),
                machine_id: None,
                sort_key: Some("os".to_string()),
                linux: linux_rel,
                initrd: initrd_rels,
                options: vec![cmdline],
                architecture: None,
            };
            let bls_path = paths.esp_dir.join("loader/entries").join(entry_id);
            if !already_blessed || !bls_path.is_file() {
                let bls_st = journal
                    .stage_file(
                        &mut tx,
                        &format!("bls-{entry_id}"),
                        format_bls_entry(&bls).as_bytes(),
                        now_sec,
                    )
                    .map_err(|e| e.to_string())?;
                journal
                    .publish_staged(&mut tx, &bls_st, &bls_path, now_sec)
                    .map_err(|e| e.to_string())?;
            }
            if !already_blessed {
                tx.bls_entries.push(qid.clone());
            }
        }

        journal
            .advance(&mut tx, DeploymentState::Published, now_sec)
            .map_err(|e| e.to_string())?;

        // 5. On live host ONLY, refresh immutable RO overlays via `/dev/ext-ctl` and STRICTLY
        //    verify EVERY planned extension appears in `resp.active` and NONE in `resp.rejected`!
        if opts.scope == InstallScope::System && live_host {
            if need_refresh_sysext {
                let resp = backend.refresh_extensions(ExtensionClass::Sysext)?;
                verify_refresh_activated_planned(ExtensionClass::Sysext, &resp, &expected_sysexts)?;
            }
            if need_refresh_confext {
                let resp = backend.refresh_extensions(ExtensionClass::Confext)?;
                verify_refresh_activated_planned(
                    ExtensionClass::Confext,
                    &resp,
                    &expected_confexts,
                )?;
            }
        }

        // 6. Only AFTER DDI publication, CowFS volume materialization, AND overlay activation
        //    succeed, register `+3` boot tries (live host) and flip `/boot/loader/loader.conf`!
        if let Some((ref entry_id, ref qid, already_blessed, _, release_seq)) = coherent_ab_plan
            && !already_blessed
        {
            if live_host {
                backend
                    .register_tries(&BootRegisterTriesReq {
                        qualified_id: qid.clone(),
                        tries_left: DEFAULT_BOOT_TRIES,
                        release_seq,
                    })
                    .map_err(|e| format!("register +3 boot tries for {qid}: {e}"))?;
            }
            let loader_path = paths.esp_dir.join("loader/loader.conf");
            let mut loader_cfg = fs::read_to_string(&loader_path)
                .ok()
                .map(|s| parse_loader_conf(&s))
                .unwrap_or_default();
            loader_cfg.default = Some(entry_id.clone());
            let loader_st = journal
                .stage_file(
                    &mut tx,
                    &format!("loader-{entry_id}.conf"),
                    format_loader_conf(&loader_cfg).as_bytes(),
                    now_sec,
                )
                .map_err(|e| e.to_string())?;
            journal
                .publish_staged(&mut tx, &loader_st, &loader_path, now_sec)
                .map_err(|e| e.to_string())?;
        }

        journal
            .finalize_committed(&mut tx, DeploymentState::Activated, now_sec)
            .map_err(|e| e.to_string())?;

        Ok(reports)
    })();

    match run_tx {
        Ok(reports) => Ok(json!({
            "tx_id": tx_id,
            "scope": opts.scope.as_str(),
            "live_host": live_host,
            "installed": reports,
            "refreshed_sysext": need_refresh_sysext && opts.scope == InstallScope::System && live_host,
            "refreshed_confext": need_refresh_confext && opts.scope == InstallScope::System && live_host,
        })),
        Err(err) => {
            let rb_res = journal.rollback(&mut tx, &err, now_sec);
            // Best-effort re-refresh so live overlays match the rolled-back DDI directories.
            if opts.scope == InstallScope::System && live_host {
                if need_refresh_sysext {
                    let _ = backend.refresh_extensions(ExtensionClass::Sysext);
                }
                if need_refresh_confext {
                    let _ = backend.refresh_extensions(ExtensionClass::Confext);
                }
            }
            match rb_res {
                Ok(()) => Err(format!("{err} (transaction '{tx_id}' rolled back cleanly)")),
                Err(rb_err) => Err(format!(
                    "{err} (WARNING: transaction '{tx_id}' rollback incomplete, backups retained: {rb_err})"
                )),
            }
        }
    }
}

pub fn run_with(
    args: &[String],
    backend: &mut impl PacmanBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(PacmanAction::Help(h)) => return (Some(h), None, 0),
        Ok(PacmanAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };
    if opts.op == PacmanOp::RunApp {
        let Some(app_name) = opts.targets.first() else {
            return (
                None,
                Some("pacman: --run requires an installed <APP> name".into()),
                2,
            );
        };
        let mut app_args = vec!["run".to_string()];
        if opts.scope == InstallScope::User {
            app_args.push("--user".into());
        }
        if opts.root_dir != Path::new("/") {
            app_args.push("--root".into());
            app_args.push(opts.root_dir.to_string_lossy().into_owned());
        }
        if let Some(ref home) = opts.user_home {
            app_args.push("--user-home".into());
            app_args.push(home.to_string_lossy().into_owned());
        }
        if let Some(ref tp) = opts.trust_override {
            app_args.push("--trust".into());
            app_args.push(tp.to_string_lossy().into_owned());
        }
        if let Some(ref pp) = opts.pins_override {
            app_args.push("--pin".into());
            app_args.push(pp.to_string_lossy().into_owned());
        }
        if let Some(ref ep) = opts.run_entrypoint {
            app_args.push("--entrypoint".into());
            app_args.push(ep.clone());
        }
        app_args.push(app_name.clone());
        if !opts.run_args.is_empty() {
            app_args.push("--".into());
            app_args.extend(opts.run_args.iter().cloned());
        }
        struct PacmanAppAdapter<'a, B: PacmanBackend> {
            pacman: &'a mut B,
            os: crate::appctl::OsAppExecBackend,
        }
        impl<B: PacmanBackend> crate::appctl::AppExecBackend for PacmanAppAdapter<'_, B> {
            fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
                self.pacman.get_security_state()
            }
            fn now_unix_secs(&self) -> u64 {
                self.pacman.now_unix_secs()
            }
            fn open_and_read_raw_ddi(
                &mut self,
                path: &Path,
            ) -> Result<(crate::appctl::OpenedRawDdi, Vec<u8>), String> {
                self.os.open_and_read_raw_ddi(path)
            }
            fn exec_mounted_app(
                &mut self,
                req: crate::appctl::AppLaunchRequest,
            ) -> Result<i32, String> {
                self.os.exec_mounted_app(req)
            }
        }
        let mut adapter = PacmanAppAdapter {
            pacman: backend,
            os: crate::appctl::OsAppExecBackend::new(),
        };
        return crate::appctl::run_with_backend(&app_args, &mut adapter);
    }
    match execute_pacman(&opts, backend) {
        Ok((text, val)) => {
            let out = match opts.json {
                JsonMode::Pretty => serde_json::to_string_pretty(&val).unwrap_or_default(),
                JsonMode::Short => serde_json::to_string(&val).unwrap_or_default(),
                JsonMode::Off => text,
            };
            (Some(out), None, 0)
        }
        Err(err) => (None, Some(format!("pacman: {err}")), 1),
    }
}

fn execute_pacman(
    opts: &PacmanOptions,
    backend: &mut impl PacmanBackend,
) -> Result<(String, Value), String> {
    let now_sec = backend.now_unix_secs();
    let paths = PacmanPaths::from_opts(opts)?;
    let cfg = load_pacman_config(opts)?;
    let initial_sec = load_effective_security_state(opts, &paths, backend)?;
    let (trust, pins) = load_trust_and_pins(opts, &cfg, &initial_sec)?;

    match opts.op {
        PacmanOp::SyncOnly => {
            let synced = sync_repositories(opts, &cfg, &paths, trust.as_ref(), &pins, now_sec, backend)?;
            let summary: Vec<Value> = synced
                .iter()
                .map(|r| {
                    json!({
                        "repo_id": r.index.repo_id,
                        "repo_generation": r.index.repo_generation,
                        "packages": r.index.packages.len(),
                        "index_sha384": r.index_sha384,
                        "expires_at": r.index.expires_at,
                    })
                })
                .collect();
            let text = synced
                .iter()
                .map(|r| {
                    format!(
                        ":: Synchronized {} (gen={}, {} package(s))",
                        r.index.repo_id,
                        r.index.repo_generation,
                        r.index.packages.len()
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Ok((text, json!({ "synced": summary })))
        }

        PacmanOp::Search => {
            let repos = load_synced_verified_repos(
                opts,
                &cfg,
                &paths,
                trust.as_ref(),
                &pins,
                now_sec,
                true,
                backend,
            )?;
            let installed = load_installed_db(paths.active_local_db(opts.scope)?)?;
            let installed_map: BTreeMap<&str, &str> = installed
                .iter()
                .map(|r| (r.name.as_str(), r.version.as_str()))
                .collect();
            let queries: Vec<String> = opts.targets.iter().map(|q| q.to_ascii_lowercase()).collect();

            let mut lines = Vec::new();
            let mut results = Vec::new();
            for vr in &repos {
                if vr.freshness.stale {
                    lines.push(format!(
                        "WARNING: cached repository '{}' is stale ({})",
                        vr.index.repo_id,
                        vr.freshness.reason.as_deref().unwrap_or("expired")
                    ));
                }
                for pkg in &vr.index.packages {
                    if opts.scope == InstallScope::User
                        && (pkg.ddi_kind != DdiKind::App || !pkg.user_installable)
                    {
                        continue;
                    }
                    let hay = format!(
                        "{} {} {}",
                        pkg.name,
                        pkg.description.as_deref().unwrap_or(""),
                        pkg.provides.join(" ")
                    )
                    .to_ascii_lowercase();
                    if !queries.is_empty() && !queries.iter().all(|q| hay.contains(q)) {
                        continue;
                    }
                    let inst_tag = match installed_map.get(pkg.name.as_str()) {
                        Some(&ver) => format!(" [installed: {ver}]"),
                        None => String::new(),
                    };
                    lines.push(format!(
                        "{}/{} {} ({}){}",
                        vr.index.repo_id, pkg.name, pkg.version, pkg.ddi_kind, inst_tag
                    ));
                    if let Some(ref desc) = pkg.description {
                        lines.push(format!("    {desc}"));
                    }
                    results.push(json!({
                        "repo_id": vr.index.repo_id,
                        "name": pkg.name,
                        "version": pkg.version,
                        "ddi_kind": pkg.ddi_kind.as_str(),
                        "role": pkg.role.as_str(),
                        "description": pkg.description,
                        "installed": installed_map.get(pkg.name.as_str()).copied(),
                        "stale_cache": vr.freshness.stale,
                    }));
                }
            }
            Ok((lines.join("\n"), json!({ "results": results })))
        }

        PacmanOp::SyncInstall { refresh_sync } => {
            if opts.targets.is_empty() {
                return Err("pacman -S requires at least one target package".into());
            }
            let verified_repos = if refresh_sync {
                sync_repositories(opts, &cfg, &paths, trust.as_ref(), &pins, now_sec, backend)?
            } else {
                load_synced_verified_repos(
                    opts,
                    &cfg,
                    &paths,
                    trust.as_ref(),
                    &pins,
                    now_sec,
                    false,
                    backend,
                )?
            };
            let repo_indexes: Vec<RepoIndex> =
                verified_repos.iter().map(|v| v.index.clone()).collect();
            let sys_inst = load_installed_db(&paths.system_local_db)?;
            let user_inst = match &paths.user_local_db {
                Some(d) => load_installed_db(d)?,
                None => Vec::new(),
            };
            let plan = resolve_install(
                &opts.targets,
                &repo_indexes,
                &sys_inst,
                &user_inst,
                opts.scope,
                ResolveLimits::default(),
            )
            .map_err(|e| e.to_string())?;

            let sec = load_effective_security_state(opts, &paths, backend)?;
            let mut verified_items = Vec::with_capacity(plan.ordered.len());
            for planned in plan.ordered {
                let repo_cfg = cfg
                    .repos
                    .iter()
                    .find(|r| r.repo_id == planned.repo_id)
                    .ok_or_else(|| {
                        format!(
                            "repository '{}' not found in pacman.conf for package '{}'",
                            planned.repo_id, planned.descriptor.name
                        )
                    })?;
                let (raw, man, sig, del, kernel_raw) =
                    fetch_package_files_from_repo(repo_cfg, &planned.descriptor)?;
                let expected_id = ExpectedPackageIdentity {
                    name: &planned.descriptor.name,
                    version: &planned.descriptor.version,
                    kind: planned.descriptor.ddi_kind,
                    scope: planned.descriptor.scope,
                    release_seq: planned.descriptor.release_seq,
                    manifest_sha384: &planned.descriptor.manifest_sha384,
                    root_sha384: &planned.descriptor.root_sha384,
                };
                let artifact = verify_ddi_artifact_strict(
                    &man,
                    &sig,
                    del.as_deref(),
                    &raw,
                    Some(expected_id),
                    trust.as_ref(),
                    &pins,
                    &sec,
                    now_sec,
                )?;
                let kernel_payload = match kernel_raw {
                    Some(raw_kb) => Some(verify_kernel_bundle(raw_kb, trust.as_ref(), &sec)?),
                    None => None,
                };
                verified_items.push(VerifiedInstallItem {
                    planned,
                    artifact,
                    kernel_payload,
                });
            }

            let val = execute_install_plan(
                opts,
                &cfg,
                &paths,
                verified_items,
                &plan.replaced_removed,
                now_sec,
                backend,
            )?;
            let count = val["installed"].as_array().map_or(0, Vec::len);
            let text = format!(
                ":: Installed {count} dual-PQC-verified DDI package(s) (scope={}, /usr immutable)",
                opts.scope.as_str()
            );
            Ok((text, val))
        }

        PacmanOp::SysUpgrade => {
            let verified_repos =
                sync_repositories(opts, &cfg, &paths, trust.as_ref(), &pins, now_sec, backend)?;
            let repo_indexes: Vec<RepoIndex> =
                verified_repos.iter().map(|v| v.index.clone()).collect();
            let sys_inst = load_installed_db(&paths.system_local_db)?;
            let user_inst = match &paths.user_local_db {
                Some(d) => load_installed_db(d)?,
                None => Vec::new(),
            };
            let plan = resolve_system_upgrade(
                &repo_indexes,
                &sys_inst,
                &user_inst,
                opts.scope,
                ResolveLimits::default(),
            )
            .map_err(|e| e.to_string())?;
            if plan.ordered.is_empty() {
                return Ok((
                    ":: System is up to date (0 DDI upgrades)".to_string(),
                    json!({ "upgraded": [], "up_to_date": true }),
                ));
            }
            let sec = load_effective_security_state(opts, &paths, backend)?;
            let mut verified_items = Vec::with_capacity(plan.ordered.len());
            for planned in plan.ordered {
                let repo_cfg = cfg
                    .repos
                    .iter()
                    .find(|r| r.repo_id == planned.repo_id)
                    .ok_or_else(|| {
                        format!(
                            "repository '{}' not found in pacman.conf for upgrade '{}'",
                            planned.repo_id, planned.descriptor.name
                        )
                    })?;
                let (raw, man, sig, del, kernel_raw) =
                    fetch_package_files_from_repo(repo_cfg, &planned.descriptor)?;
                let expected_id = ExpectedPackageIdentity {
                    name: &planned.descriptor.name,
                    version: &planned.descriptor.version,
                    kind: planned.descriptor.ddi_kind,
                    scope: planned.descriptor.scope,
                    release_seq: planned.descriptor.release_seq,
                    manifest_sha384: &planned.descriptor.manifest_sha384,
                    root_sha384: &planned.descriptor.root_sha384,
                };
                let artifact = verify_ddi_artifact_strict(
                    &man,
                    &sig,
                    del.as_deref(),
                    &raw,
                    Some(expected_id),
                    trust.as_ref(),
                    &pins,
                    &sec,
                    now_sec,
                )?;
                let kernel_payload = match kernel_raw {
                    Some(raw_kb) => Some(verify_kernel_bundle(raw_kb, trust.as_ref(), &sec)?),
                    None => None,
                };
                verified_items.push(VerifiedInstallItem {
                    planned,
                    artifact,
                    kernel_payload,
                });
            }
            let val = execute_install_plan(
                opts,
                &cfg,
                &paths,
                verified_items,
                &plan.replaced_removed,
                now_sec,
                backend,
            )?;
            let count = val["installed"].as_array().map_or(0, Vec::len);
            let text = format!(
                ":: Staged atomic upgrade of {count} dual-PQC-verified DDI package(s) (A/B fallback preserved, /usr immutable)"
            );
            Ok((text, val))
        }

        PacmanOp::UpgradeLocal => {
            if opts.targets.is_empty() {
                return Err("pacman -U requires at least one local .raw DDI file".into());
            }
            let sec = load_effective_security_state(opts, &paths, backend)?;
            let active_installed = load_installed_db(paths.active_local_db(opts.scope)?)?;
            let mut verified_items = Vec::with_capacity(opts.targets.len());

            for target in &opts.targets {
                let raw_path = Path::new(target);
                let raw_bytes = fs::read(raw_path)
                    .map_err(|e| format!("read local DDI {}: {e}", raw_path.display()))?;
                let raw_str = raw_path.to_string_lossy();
                let stem = raw_str.strip_suffix(".raw").unwrap_or(&raw_str);
                let man_path = opts
                    .local_manifest
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(format!("{stem}.manifest.json")));
                let sig_path = opts
                    .local_sig
                    .clone()
                    .unwrap_or_else(|| PathBuf::from(format!("{stem}.sig.json")));
                let del_path = opts.local_delegation.clone().or_else(|| {
                    let p = PathBuf::from(format!("{stem}.delegation.json"));
                    p.is_file().then_some(p)
                });
                let man_bytes = fs::read(&man_path).map_err(|e| {
                    format!(
                        "local DDI {} missing required manifest {}: {e}",
                        raw_path.display(),
                        man_path.display()
                    )
                })?;
                let sig_bytes = fs::read(&sig_path).map_err(|e| {
                    format!(
                        "local DDI {} missing mandatory dual signature {}: {e}",
                        raw_path.display(),
                        sig_path.display()
                    )
                })?;
                let del_bytes = match del_path {
                    Some(p) => Some(
                        fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))?,
                    ),
                    None => None,
                };

                let artifact = verify_ddi_artifact_strict(
                    &man_bytes,
                    &sig_bytes,
                    del_bytes.as_deref(),
                    &raw_bytes,
                    None,
                    trust.as_ref(),
                    &pins,
                    &sec,
                    now_sec,
                )?;
                if opts.scope == InstallScope::User && artifact.manifest.kind != DdiKind::App {
                    return Err(format!(
                        "local DDI '{}' has kind '{}'; --user only allows DdiKind::App",
                        artifact.manifest.slug, artifact.manifest.kind
                    ));
                }
                let role = PackageTargetRole::from_ddi_kind(artifact.manifest.kind)
                    .map_err(|e| e.to_string())?;
                let discovered_entrypoints = if artifact.manifest.kind == DdiKind::App {
                    crate::deployment::discover_app_entrypoints_from_raw(
                        &artifact.raw_bytes,
                        &artifact.manifest.slug,
                        &artifact.manifest.slug,
                    )?
                } else {
                    Vec::new()
                };
                let desc = PackageDescriptor {
                    name: artifact.manifest.slug.clone(),
                    version: artifact.manifest.version.clone(),
                    arch: "wasm32".into(),
                    ddi_kind: artifact.manifest.kind,
                    role,
                    scope: artifact.manifest.scope,
                    manifest_sha384: artifact.manifest_sha384.clone(),
                    root_sha384: artifact.archive_root_hex.clone(),
                    raw_size_bytes: artifact.raw_bytes.len() as u64,
                    release_seq: artifact.manifest.release_seq,
                    description: artifact.manifest.description.clone(),
                    depends: Vec::new(),
                    provides: Vec::new(),
                    conflicts: Vec::new(),
                    replaces: Vec::new(),
                    entrypoints: discovered_entrypoints,
                    declared_grants: Vec::new(),
                    files: artifact.files.clone(),
                    raw_file: None,
                    manifest_file: None,
                    sig_file: None,
                    delegation_file: None,
                    kernel_file: None,
                    kernel_sig_file: None,
                    initramfs_file: None,
                    initramfs_sig_file: None,
                    user_installable: artifact.manifest.kind == DdiKind::App,
                };
                let prev = active_installed
                    .iter()
                    .find(|r| r.name == desc.name)
                    .cloned();
                verified_items.push(VerifiedInstallItem {
                    planned: PlannedPackage {
                        repo_id: "local".into(),
                        descriptor: desc,
                        reason: InstallReason::Explicit,
                        replaces: prev,
                    },
                    artifact,
                    kernel_payload: None,
                });
            }

            let val = execute_install_plan(
                opts,
                &cfg,
                &paths,
                verified_items,
                &[],
                now_sec,
                backend,
            )?;
            let count = val["installed"].as_array().map_or(0, Vec::len);
            let text = format!(
                ":: Installed {count} verified local DDI image(s) (scope={}, /usr immutable)",
                opts.scope.as_str()
            );
            Ok((text, val))
        }

        PacmanOp::Remove => {
            if opts.targets.is_empty() {
                return Err("pacman -R requires at least one installed package name".into());
            }
            let local_db = paths.active_local_db(opts.scope)?.to_path_buf();
            let installed = load_installed_db(&local_db)?;
            let protected = collect_protected_slots(&installed);
            let plan = resolve_removal(&opts.targets, &installed, opts.scope, &protected)
                .map_err(|e| e.to_string())?;

            let live_host = backend.is_live_host(&opts.root_dir);
            let scope_base = paths.scope_base_dir(opts.scope)?.to_path_buf();
            let journal = DeploymentJournalStore::new(paths.active_journal(opts.scope)?);
            let _lock = journal
                .acquire_lock("pacman", now_sec)
                .map_err(|e| e.to_string())?;
            journal
                .recover_incomplete(now_sec)
                .map_err(|e| format!("recover prior interrupted transaction: {e}"))?;
            let tx_id = format!("pacman-remove-{now_sec}");
            let mut tx = journal
                .begin_tx(&tx_id, "pacman", opts.scope, now_sec)
                .map_err(|e| e.to_string())?;
            journal
                .advance(&mut tx, DeploymentState::Verified, now_sec)
                .map_err(|e| e.to_string())?;
            journal
                .advance(&mut tx, DeploymentState::Staged, now_sec)
                .map_err(|e| e.to_string())?;

            let mut need_refresh_sysext = false;
            let mut need_refresh_confext = false;
            let mut removed_names = Vec::with_capacity(plan.to_remove.len());
            let mut removed_sysext_names: Vec<String> = Vec::new();
            let mut removed_confext_names: Vec<String> = Vec::new();

            let run_rm: Result<(), String> = (|| {
                for rec in &plan.to_remove {
                    let rec_raw = resolve_under_root(&scope_base, &rec.ddi_path)?;
                    remove_ddi_slot_with_backup(&journal, &mut tx, &rec_raw, now_sec)?;
                    let desc_path = local_db_desc_path(&local_db, &rec.name, &rec.version);
                    journal
                        .remove_with_backup(&mut tx, &desc_path, now_sec)
                        .map_err(|e| e.to_string())?;
                    if let Some(ref lp) = rec.launcher_path {
                        let lp_abs = resolve_under_root(&scope_base, lp)?;
                        journal
                            .remove_with_backup(&mut tx, &lp_abs, now_sec)
                            .map_err(|e| e.to_string())?;
                    }
                    if let Some(parent) = desc_path.parent()
                        && let Ok(mut rd) = fs::read_dir(parent)
                        && rd.next().is_none()
                    {
                        let _ = fs::remove_dir(parent);
                    }
                    match rec.ddi_kind {
                        DdiKind::Sysext => {
                            need_refresh_sysext = true;
                            removed_sysext_names.push(rec.name.clone());
                        }
                        DdiKind::Confext => {
                            need_refresh_confext = true;
                            removed_confext_names.push(rec.name.clone());
                        }
                        _ => {}
                    }
                    removed_names.push(format!("{}-{}", rec.name, rec.version));
                }
                journal
                    .advance(&mut tx, DeploymentState::Published, now_sec)
                    .map_err(|e| e.to_string())?;
                if opts.scope == InstallScope::System && live_host {
                    if need_refresh_sysext {
                        let resp = backend.refresh_extensions(ExtensionClass::Sysext)?;
                        for name in &removed_sysext_names {
                            if resp.active.iter().any(|a| &a.name == name) {
                                return Err(format!(
                                    "removed sysext '{name}' remained active after EXT_IOC_REFRESH"
                                ));
                            }
                        }
                    }
                    if need_refresh_confext {
                        let resp = backend.refresh_extensions(ExtensionClass::Confext)?;
                        for name in &removed_confext_names {
                            if resp.active.iter().any(|a| &a.name == name) {
                                return Err(format!(
                                    "removed confext '{name}' remained active after EXT_IOC_REFRESH"
                                ));
                            }
                        }
                    }
                }
                journal
                    .finalize_committed(&mut tx, DeploymentState::Activated, now_sec)
                    .map_err(|e| e.to_string())?;
                Ok(())
            })();

            if let Err(err) = run_rm {
                let rb_res = journal.rollback(&mut tx, &err, now_sec);
                if opts.scope == InstallScope::System && live_host {
                    if need_refresh_sysext {
                        let _ = backend.refresh_extensions(ExtensionClass::Sysext);
                    }
                    if need_refresh_confext {
                        let _ = backend.refresh_extensions(ExtensionClass::Confext);
                    }
                }
                return match rb_res {
                    Ok(()) => Err(format!("{err} (removal '{tx_id}' rolled back cleanly)")),
                    Err(rb_err) => Err(format!(
                        "{err} (WARNING: removal '{tx_id}' rollback incomplete, backups retained: {rb_err})"
                    )),
                };
            }

            let text = format!(
                ":: Removed {} DDI package(s): {}",
                removed_names.len(),
                removed_names.join(", ")
            );
            Ok((
                text,
                json!({
                    "tx_id": tx_id,
                    "scope": opts.scope.as_str(),
                    "live_host": live_host,
                    "removed": removed_names,
                    "refreshed_sysext": need_refresh_sysext && opts.scope == InstallScope::System && live_host,
                    "refreshed_confext": need_refresh_confext && opts.scope == InstallScope::System && live_host,
                }),
            ))
        }

        PacmanOp::QueryList => {
            let installed = load_installed_db(paths.active_local_db(opts.scope)?)?;
            let boot_status = if backend.is_live_host(&opts.root_dir) {
                backend.status().ok()
            } else {
                None
            };
            let active_slot = boot_status
                .as_ref()
                .and_then(|s| s.active_attempt.as_ref())
                .map(|a| a.qualified_id.clone());
            let mut lines = Vec::new();
            if let Some(ref slot) = active_slot {
                lines.push(format!("# Active OS boot slot: {slot}"));
            }
            for rec in &installed {
                let status = if rec.pending_reboot {
                    "pending-reboot"
                } else if rec.active {
                    "active"
                } else {
                    "staged"
                };
                lines.push(format!(
                    "{} {} [{} | {}]",
                    rec.name, rec.version, rec.ddi_kind, status
                ));
            }
            Ok((
                lines.join("\n"),
                json!({
                    "scope": opts.scope.as_str(),
                    "active_os_slot": active_slot,
                    "packages": installed,
                }),
            ))
        }

        PacmanOp::QueryInfo => {
            let installed = load_installed_db(paths.active_local_db(opts.scope)?)?;
            let boot_status = if backend.is_live_host(&opts.root_dir) {
                backend.status().ok()
            } else {
                None
            };
            let active_slot = boot_status
                .as_ref()
                .and_then(|s| s.active_attempt.as_ref())
                .map(|a| a.qualified_id.clone());
            let matched: Vec<&InstalledPackageRecord> = if opts.targets.is_empty() {
                installed.iter().collect()
            } else {
                let mut m = Vec::new();
                for t in &opts.targets {
                    let found: Vec<&InstalledPackageRecord> =
                        installed.iter().filter(|r| &r.name == t).collect();
                    if found.is_empty() {
                        return Err(format!("package '{t}' was not found"));
                    }
                    m.extend(found);
                }
                m
            };

            let mut blocks = Vec::new();
            for rec in &matched {
                let mut block = format!(
                    "Name            : {}\n\
                     Version         : {}\n\
                     Architecture    : {}\n\
                     DDI Kind        : {}\n\
                     Role            : {}\n\
                     Scope           : {}\n\
                     Repository      : {}\n\
                     DDI Path        : {}\n\
                     Manifest SHA384 : {}\n\
                     Root SHA384     : {}\n\
                     Depends On      : {}\n\
                     State           : {}",
                    rec.name,
                    rec.version,
                    rec.arch,
                    rec.ddi_kind,
                    rec.role,
                    rec.install_scope.as_str(),
                    rec.repo_id,
                    rec.ddi_path,
                    rec.manifest_sha384,
                    rec.root_sha384,
                    if rec.depends.is_empty() {
                        "None".to_string()
                    } else {
                        rec.depends.join("  ")
                    },
                    if rec.pending_reboot {
                        "staged (pending reboot)"
                    } else if rec.active {
                        "active"
                    } else {
                        "staged"
                    }
                );
                if let Some(ref slot) = active_slot {
                    block.push_str(&format!("\nActive OS Slot  : {slot}"));
                }
                blocks.push(block);
            }
            Ok((
                blocks.join("\n\n"),
                json!({
                    "scope": opts.scope.as_str(),
                    "active_os_slot": active_slot,
                    "packages": matched,
                }),
            ))
        }

        PacmanOp::QueryFiles => {
            if opts.targets.is_empty() {
                return Err("pacman -Ql requires at least one installed package name".into());
            }
            let installed = load_installed_db(paths.active_local_db(opts.scope)?)?;
            let mut lines = Vec::new();
            let mut map = BTreeMap::new();
            for t in &opts.targets {
                let Some(rec) = installed.iter().find(|r| &r.name == t) else {
                    return Err(format!("package '{t}' was not found"));
                };
                for f in &rec.files {
                    lines.push(format!("{} {f}", rec.name));
                }
                map.insert(rec.name.clone(), rec.files.clone());
            }
            Ok((
                lines.join("\n"),
                json!({
                    "scope": opts.scope.as_str(),
                    "files": map,
                }),
            ))
        }

        PacmanOp::RunApp => Err("internal error: --run is dispatched directly via run_with".into()),
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut backend = OsPacmanBackend::new();
    let (out, err, code) = run_with(args, &mut backend);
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
    fn parses_arch_flags_and_refuses_all_security_bypasses() {
        for flag in [
            "--no-verify",
            "--ignore-ttl",
            "--allow-downgrade",
            "--force",
            "--nodeps",
            "-d",
            "-Sdd",
        ] {
            let err = parse_args(&["-S".into(), flag.into(), "foo".into()]).unwrap_err();
            assert_eq!(err.1, 2, "expected exit 2 for {flag}");
            assert!(err.0.contains("forbidden"), "msg={}", err.0);
        }

        let sy = match parse_args(&["-Sy".into()]).unwrap() {
            PacmanAction::Run(o) => o,
            _ => panic!("expected Run"),
        };
        assert_eq!(sy.op, PacmanOp::SyncOnly);

        let syu = match parse_args(&["-Syu".into()]).unwrap() {
            PacmanAction::Run(o) => o,
            _ => panic!("expected Run"),
        };
        assert_eq!(syu.op, PacmanOp::SysUpgrade);

        let qi = match parse_args(&["-Qi".into(), "ripgrep".into()]).unwrap() {
            PacmanAction::Run(o) => o,
            _ => panic!("expected Run"),
        };
        assert_eq!(qi.op, PacmanOp::QueryInfo);
        assert_eq!(qi.targets, vec!["ripgrep"]);
    }
}
