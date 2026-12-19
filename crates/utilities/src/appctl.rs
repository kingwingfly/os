#![forbid(unsafe_code)]
//! `appctl` — Fail-closed CLI verifier and isolated private-namespace launcher for `DdiKind::App`
//! bundles installed via `pacman -S` / `pacman -U` or `pacstrap`.
//!
//! Security invariants:
//! - NEVER mutates `/usr` or `/etc`.
//! - NEVER trusts `/run/os/apps/<name>.json` without re-verifying the installed `.raw` archive,
//!   companion `.manifest.json`, `.sig.json`, and optional `.delegation.json` against pinned
//!   `/etc/os-trust/os.trust.json`, `/etc/os-trust/publisher-pins.json`, and host out-of-`/var`
//!   `SecurityStateRecord` AT LAUNCH TIME.
//! - Zero TOCTOU on WASI: opens `.raw` once (`O_RDONLY | O_NOFOLLOW`), reads & verifies those
//!   exact bytes from the open descriptor, and binds that SAME open descriptor read-only to a
//!   free `/dev/loopN` via `LOOP_SET_FD` inside a private `unshare(CLONE_NEWNS)` mount namespace
//!   mounted strictly `MS_RDONLY | MS_NODEV | MS_NOSUID`.

use crate::bless_boot::{BootCtlBackend, JsonMode, OsBootCtlBackend};
use crate::deployment::{
    ExpectedPackageIdentity, LocalPublisherPin, VerifiedDdiArtifact,
    discover_app_entrypoints_from_raw, parse_publisher_pins, read_esp_security_state,
    resolve_under_root, verify_app_entrypoint_in_raw, verify_ddi_artifact_strict,
};
use abi::boot_ctl::SecurityStateRecord;
use abi::contract::{mount_flags, statfs_flags, umount_flags, unshare_flags};
use cowfs::oci_client::{DdiKind, Trust};
use os_package::app_launch::{
    APP_LAUNCH_DESCRIPTOR_VERSION, AppLaunchDescriptor, AppMountPolicy, is_forbidden_app_grant,
};
use os_package::index::{AppEntrypoint, verify_trust_anchor_bytes};
use os_package::resolver::{InstallScope, InstalledPackageRecord};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_APP_DDI_BYTES: usize = 64 * 1024 * 1024;
const LOOP_CTL_PATH: &str = "/dev/loop-control";
const APP_MOUNTS_ROOT: &str = "/run/os/app-mounts";

const FORBIDDEN_BYPASS_FLAGS: &[&str] = &[
    "--no-verify",
    "--skip-verify",
    "--allow-unsigned",
    "--unsigned",
    "--allow-downgrade",
    "--force",
    "--insecure",
    "--unsafe",
    "--no-sandbox",
    "--no-isolate",
    "--rw",
];

pub const USAGE: &str = "\
Usage:
  appctl list [--user] [--root DIR] [--user-home DIR] [--json[=pretty|short]]
  appctl verify [--user] [--root DIR] [--user-home DIR] [--trust FILE] [--pin FILE] [--json[=pretty|short]] <APP>
  appctl run [--user] [--root DIR] [--user-home DIR] [--trust FILE] [--pin FILE] [--entrypoint NAME] <APP> [-- <ARGS...>]

Verify and execute installed dual-PQC-signed DdiKind::App bundles in a private read-only
nodev,nosuid mount namespace without touching /usr or /etc.

Options:
  --user                 operate on user-scoped apps (~/.local/share/os/apps)
  --root DIR             alternate system root prefix (default /)
  --user-home DIR        override home directory for --user mode
  --trust FILE           override pinned os.trust JSON anchor
  --pin FILE             override pinned publisher-pins JSON
  --entrypoint NAME      select a specific declared entrypoint inside the app DDI
  --json[=pretty|short]  emit structured JSON output (list, verify)
  -h, --help             display this help and exit";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AppCtlOp {
    List,
    Verify {
        app: String,
    },
    Run {
        app: String,
        entrypoint: Option<String>,
        args: Vec<String>,
    },
}

#[derive(Clone, Debug)]
pub struct AppCtlOptions {
    pub op: AppCtlOp,
    pub scope: InstallScope,
    pub root_dir: PathBuf,
    pub user_home: Option<PathBuf>,
    pub trust_override: Option<PathBuf>,
    pub pins_override: Option<PathBuf>,
    pub json: JsonMode,
}

#[derive(Clone, Debug)]
pub enum AppCtlAction {
    Help(String),
    Run(Box<AppCtlOptions>),
}

/// An already-opened `O_RDONLY | O_NOFOLLOW` handle to a verified `.raw` DDI image, preventing
/// TOCTOU substitution between cryptographic verification and `/dev/loopN` attachment.
pub struct OpenedRawDdi {
    pub path: PathBuf,
    /// Open kernel descriptor on WASI (bound to `/dev/loopN` via `LOOP_SET_FD`, closed on drop).
    raw_fd: Option<u32>,
}

impl OpenedRawDdi {
    pub fn from_path(path: PathBuf) -> Self {
        Self { path, raw_fd: None }
    }

    pub fn from_kernel_fd(path: PathBuf, fd: u32) -> Self {
        Self {
            path,
            raw_fd: Some(fd),
        }
    }
}

impl Drop for OpenedRawDdi {
    fn drop(&mut self) {
        if let Some(fd) = self.raw_fd.take() {
            let _ = os_posix::batch(&[abi::Call::Close { fd: fd.into() }]);
        }
    }
}

/// Verified, ready-to-launch immutable `DdiKind::App` execution plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAppPlan {
    pub name: String,
    pub version: String,
    pub scope: String,
    pub ddi_path: String,
    pub manifest_sha384: String,
    pub root_sha384: String,
    pub mount_policy: AppMountPolicy,
    pub entrypoints: Vec<AppEntrypoint>,
    pub selected_entrypoint: Option<AppEntrypoint>,
    pub declared_grants: Vec<String>,
}

/// Isolated execution request passed to [`AppExecBackend::exec_mounted_app`].
pub struct AppLaunchRequest {
    pub plan: VerifiedAppPlan,
    pub entrypoint: AppEntrypoint,
    pub extra_args: Vec<String>,
    pub opened_raw: OpenedRawDdi,
}

/// Host execution & control-plane backend for `appctl` (abstracted for deterministic unit tests).
pub trait AppExecBackend {
    fn get_security_state(&mut self) -> io::Result<SecurityStateRecord>;

    fn now_unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    /// Open `path` strictly `O_RDONLY | O_NOFOLLOW` and read its exact bytes from that single
    /// descriptor so verification and subsequent loop attachment operate on identical bytes.
    fn open_and_read_raw_ddi(&mut self, path: &Path) -> Result<(OpenedRawDdi, Vec<u8>), String>;

    /// Mount `req.opened_raw` read-only with `MS_RDONLY | MS_NODEV | MS_NOSUID` inside a private
    /// `CLONE_NEWNS` mount namespace and execute `req.entrypoint` with `req.extra_args`.
    fn exec_mounted_app(&mut self, req: AppLaunchRequest) -> Result<i32, String>;
}

pub struct OsAppExecBackend {
    boot: OsBootCtlBackend<'static>,
}

impl Default for OsAppExecBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl OsAppExecBackend {
    pub fn new() -> Self {
        Self {
            boot: OsBootCtlBackend::new(),
        }
    }
}

fn read_regular_nofollow(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("stat {label} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing symlink for {label} {}", path.display()));
    }
    if !meta.file_type().is_file() {
        return Err(format!("{label} {} is not a regular file", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} {} exceeds maximum size ({max_bytes} bytes)",
            path.display()
        ));
    }
    fs::read(path).map_err(|e| format!("read {label} {}: {e}", path.display()))
}

#[cfg(target_os = "wasi")]
fn call_one(call: abi::Call) -> io::Result<serde_json::Value> {
    os_posix::batch(&[call])?
        .results
        .remove(0)
        .into_result()
        .map_err(crate::bless_boot::abi_err_io)
}

#[cfg(target_os = "wasi")]
fn open_readonly(path: &Path) -> io::Result<(u32, serde_json::Value)> {
    let reply = call_one(abi::Call::Open {
        path: os_posix::raw_path(path)?,
        flags: abi::O_RDONLY | abi::O_NOFOLLOW,
        mode: 0,
        size: None,
        sha256: None,
        version: None,
    })?;
    let fd = reply["fd"]
        .as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| io::Error::other("kernel returned invalid fd"))?;
    Ok((fd, reply))
}

#[cfg(target_os = "wasi")]
fn open_and_read_raw_via_kernel_fd(path: &Path) -> Result<(OpenedRawDdi, Vec<u8>), String> {
    let path_str = path.display();
    let (fd, val) = open_readonly(path).map_err(|e| format!("open app DDI {path_str}: {e}"))?;
    let opened = OpenedRawDdi::from_kernel_fd(path.to_path_buf(), fd);

    // Both hosts return fstat metadata from the actual open file description.
    let st: abi::Stat = serde_json::from_value(val["stat"].clone())
        .map_err(|e| format!("missing open-file metadata for {path_str}: {e}"))?;
    if !st.is_file() {
        return Err(format!("app DDI {path_str} is not a regular file"));
    }
    if st.size > MAX_APP_DDI_BYTES as u64 {
        return Err(format!(
            "app DDI {path_str} exceeds maximum size ({MAX_APP_DDI_BYTES} bytes)"
        ));
    }

    let mut bytes = Vec::with_capacity(st.size as usize);
    let mut off = 0u64;
    while off < st.size {
        let count = (st.size - off).min(abi::INLINE_MAX);
        let r_val = call_one(abi::Call::Pread {
            fd: Some(fd.into()),
            path: None,
            count,
            offset: off,
        })
        .map_err(|e| format!("read app DDI {path_str}: {e}"))?;
        let chunk: abi::Data = serde_json::from_value(r_val)
            .map_err(|e| format!("decode pread bytes for {path_str}: {e}"))?;
        if chunk.size != st.size || chunk.data.is_empty() || chunk.data.len() as u64 > count {
            return Err(format!(
                "app DDI {path_str} changed size or returned a short read"
            ));
        }
        bytes.extend_from_slice(&chunk.data);
        off = bytes.len() as u64;
    }
    Ok((opened, bytes))
}

#[cfg(target_os = "wasi")]
fn loop_ioctl_at(
    path: &str,
    request: u32,
    arg: serde_json::Value,
) -> io::Result<serde_json::Value> {
    let (fd, _) = open_readonly(Path::new(path))?;
    let result = call_one(abi::Call::Ioctl {
        fd: fd.into(),
        request,
        arg,
    });
    let _ = call_one(abi::Call::Close { fd: fd.into() });
    result
}

#[cfg(target_os = "wasi")]
fn check_app_mount(path: &Path) -> Result<(), String> {
    let sf = os_posix::statfs(path).map_err(|e| format!("statfs {}: {e}", path.display()))?;
    let required = statfs_flags::ST_RDONLY | statfs_flags::ST_NODEV | statfs_flags::ST_NOSUID;
    if sf.flags & required != required {
        return Err(format!(
            "kernel mount at {} failed to enforce ro,nodev,nosuid (flags=0x{:x})",
            path.display(),
            sf.flags
        ));
    }
    Ok(())
}

#[cfg(target_os = "wasi")]
struct IsolatedLoopMountGuard {
    mountpoint: Option<PathBuf>,
    loop_path: Option<String>,
    mounted: bool,
}

#[cfg(target_os = "wasi")]
impl IsolatedLoopMountGuard {
    fn cleanup(&mut self) -> io::Result<()> {
        if self.mounted {
            let path = self
                .mountpoint
                .as_ref()
                .ok_or_else(|| io::Error::other("missing mountpoint"))?;
            os_posix::umount2(path, umount_flags::MNT_DETACH)?;
            self.mounted = false;
        }
        if let Some(path) = &self.loop_path {
            loop_ioctl_at(
                path,
                abi::contract::loop_ioctl::LOOP_CLR_FD,
                serde_json::Value::Null,
            )?;
            self.loop_path = None;
        }
        if let Some(path) = &self.mountpoint {
            fs::remove_dir(path)?;
            self.mountpoint = None;
        }
        Ok(())
    }
}

#[cfg(target_os = "wasi")]
impl Drop for IsolatedLoopMountGuard {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

impl AppExecBackend for OsAppExecBackend {
    fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
        self.boot.get_security_state()
    }

    fn open_and_read_raw_ddi(&mut self, path: &Path) -> Result<(OpenedRawDdi, Vec<u8>), String> {
        #[cfg(target_os = "wasi")]
        {
            open_and_read_raw_via_kernel_fd(path)
        }
        #[cfg(not(target_os = "wasi"))]
        {
            let bytes = read_regular_nofollow(path, MAX_APP_DDI_BYTES, "app DDI")?;
            Ok((OpenedRawDdi::from_path(path.to_path_buf()), bytes))
        }
    }

    fn exec_mounted_app(&mut self, req: AppLaunchRequest) -> Result<i32, String> {
        req.plan
            .mount_policy
            .validate()
            .map_err(|e| e.to_string())?;
        #[cfg(target_os = "wasi")]
        {
            use abi::contract::loop_ioctl;

            let raw_fd = req.opened_raw.raw_fd.ok_or_else(|| {
                "internal error: verified app DDI missing live kernel file descriptor".to_string()
            })?;

            // 1. Isolate into a private mount namespace (`CLONE_NEWNS`) so the read-only app tree
            //    is invisible outside this invocation and never touches `/usr`.
            if let Err(err) = os_posix::unshare(unshare_flags::CLONE_NEWNS) {
                if os_posix::errno_of(&err) == Some(abi::Errno::EPERM) {
                    return Err(
                        "appctl run requires root privileges for private CLONE_NEWNS /dev/loop mount isolation (EPERM)"
                            .to_string(),
                    );
                }
                return Err(format!("unshare(CLONE_NEWNS) failed: {err}"));
            }

            // 2. Allocate a free `/dev/loopN` and bind the ALREADY-VERIFIED open `raw_fd` read-only
            //    via `LOOP_SET_FD` (zero TOCTOU).
            let free = loop_ioctl_at(
                LOOP_CTL_PATH,
                loop_ioctl::LOOP_CTL_GET_FREE,
                serde_json::Value::Null,
            )
            .map_err(|e| format!("LOOP_CTL_GET_FREE: {e}"))?;
            let loop_idx = free
                .as_u64()
                .ok_or_else(|| format!("unexpected LOOP_CTL_GET_FREE reply: {free}"))?;
            let loop_path = format!("/dev/loop{loop_idx}");
            loop_ioctl_at(
                &loop_path,
                loop_ioctl::LOOP_SET_FD,
                serde_json::json!(raw_fd),
            )
            .map_err(|e| format!("LOOP_SET_FD {loop_path}: {e}"))?;
            drop(req.opened_raw);

            // 3. Create private mountpoint and mount `/dev/loopN` strictly `ro,nodev,nosuid`.
            let mut guard = IsolatedLoopMountGuard {
                mountpoint: None,
                loop_path: Some(loop_path.clone()),
                mounted: false,
            };
            fs::create_dir_all(APP_MOUNTS_ROOT)
                .map_err(|e| format!("mkdir {APP_MOUNTS_ROOT}: {e}"))?;
            // The child needs search permission, but cannot list or modify other mountpoints.
            crate::deployment::set_path_mode(Path::new(APP_MOUNTS_ROOT), 0o711)
                .map_err(|e| format!("chmod {APP_MOUNTS_ROOT}: {e}"))?;
            let mut nonce = [0u8; 8];
            getrandom::fill(&mut nonce).map_err(|e| format!("app mount nonce: {e}"))?;
            let nonce_hex = u64::from_le_bytes(nonce);
            let mp = PathBuf::from(format!(
                "{APP_MOUNTS_ROOT}/{}-{}-{nonce_hex:016x}",
                req.plan.name,
                std::process::id()
            ));
            fs::create_dir(&mp).map_err(|e| format!("mkdir {}: {e}", mp.display()))?;
            guard.mountpoint = Some(mp.clone());
            crate::deployment::set_path_mode(&mp, 0o711)
                .map_err(|e| format!("chmod {}: {e}", mp.display()))?;

            let required_flags =
                mount_flags::MS_RDONLY | mount_flags::MS_NODEV | mount_flags::MS_NOSUID;
            os_posix::mount(
                Some(Path::new(&loop_path)),
                &mp,
                Some("cowfs"),
                required_flags,
                Some("ro"),
            )
            .map_err(|e| format!("mount {loop_path} -> {}: {e}", mp.display()))?;
            guard.mounted = true;

            check_app_mount(&mp)?;

            // 4. Spawn declared entrypoint binary inside the private RO mount namespace and wait.
            let exec_path = format!(
                "{}/{}",
                mp.to_string_lossy().trim_end_matches('/'),
                req.entrypoint.path.trim_start_matches('/')
            );
            // Spawn only the trusted system launcher as root. The child drops credentials
            // before resolving the app image. Keep privileged environment data out of both.
            let mut argv = vec![
                "/usr/bin/appctl".to_string(),
                "--exec-as-nobody".to_string(),
                exec_path.clone(),
            ];
            argv.extend(req.entrypoint.args.iter().cloned());
            argv.extend(req.extra_args.iter().cloned());
            let env = [
                "PATH=/usr/bin:/bin".to_string(),
                "HOME=/nonexistent".to_string(),
                "USER=nobody".to_string(),
                format!("OS_APP_NAME={}", req.plan.name),
                format!("OS_APP_VERSION={}", req.plan.version),
                format!("OS_APP_ROOT={}", mp.display()),
            ];
            let child = os_posix::process::spawn_with(
                &argv,
                os_posix::process::Stdin::Inherit,
                "/",
                &env,
                None,
            )
            .map_err(|e| format!("exec app '{}' ({exec_path}): {e}", req.plan.name))?;
            let status = child
                .wait()
                .map_err(|e| format!("wait for app '{}': {e}", req.plan.name))?;
            guard
                .cleanup()
                .map_err(|e| format!("cleanup {loop_path}: {e}"))?;

            let code = status
                .code()
                .or_else(|| status.signal().map(|sig| 128 + sig))
                .unwrap_or(1);
            Ok(code)
        }
        #[cfg(not(target_os = "wasi"))]
        {
            let _ = (
                LOOP_CTL_PATH,
                APP_MOUNTS_ROOT,
                mount_flags::MS_RDONLY,
                statfs_flags::ST_RDONLY,
                umount_flags::MNT_DETACH,
                unshare_flags::CLONE_NEWNS,
            );
            Err(format!(
                "isolated namespace execution of app '{}' ({}) requires the OS WASI runtime",
                req.plan.name, req.entrypoint.path
            ))
        }
    }
}

fn is_forbidden_flag(arg: &str) -> bool {
    let key = arg.split_once('=').map_or(arg, |(k, _)| k);
    FORBIDDEN_BYPASS_FLAGS.contains(&key)
}

pub fn parse_args(args: &[String]) -> Result<AppCtlAction, (String, i32)> {
    const PROG: &str = "appctl";
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Ok(AppCtlAction::Help(USAGE.to_string()));
    }

    let mut scope = InstallScope::System;
    let mut root_dir = PathBuf::from("/");
    let mut user_home: Option<PathBuf> = None;
    let mut trust_override: Option<PathBuf> = None;
    let mut pins_override: Option<PathBuf> = None;
    let mut entrypoint: Option<String> = None;
    let mut json = JsonMode::Off;

    let subcmd = args[0].as_str();
    if !matches!(subcmd, "list" | "verify" | "run") {
        return Err((
            format!("{PROG}: unknown subcommand '{subcmd}' (expected list|verify|run)\n{USAGE}"),
            2,
        ));
    }

    let mut pos: Vec<String> = Vec::new();
    let mut extra_args: Vec<String> = Vec::new();
    let mut after_double_dash = false;
    let mut idx = 1usize;

    while idx < args.len() {
        let arg = &args[idx];
        if after_double_dash {
            extra_args.push(arg.clone());
            idx += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        // For `appctl run <APP> <app-args...>`, once `<APP>` is captured, forward remaining args!
        if subcmd == "run" && !pos.is_empty() {
            extra_args.push(arg.clone());
            idx += 1;
            continue;
        }
        if matches!(arg.as_str(), "-h" | "--help") {
            return Ok(AppCtlAction::Help(USAGE.to_string()));
        }
        if is_forbidden_flag(arg) {
            return Err((
                format!(
                    "{PROG}: option '{arg}' is forbidden (dual PQC verification and RO nodev,nosuid isolation cannot be bypassed)"
                ),
                2,
            ));
        }

        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };
        let take_val =
            |i: &mut usize, inline: Option<&str>, name: &str| -> Result<String, (String, i32)> {
                if let Some(v) = inline {
                    return Ok(v.to_string());
                }
                *i += 1;
                args.get(*i)
                    .cloned()
                    .ok_or_else(|| (format!("{PROG}: {name} requires a value"), 2))
            };

        match flag {
            "--user" => scope = InstallScope::User,
            "--root" => root_dir = PathBuf::from(take_val(&mut idx, inline, flag)?),
            "--user-home" => user_home = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
            "--trust" => trust_override = Some(PathBuf::from(take_val(&mut idx, inline, flag)?)),
            "--pin" | "--pins" => {
                pins_override = Some(PathBuf::from(take_val(&mut idx, inline, flag)?))
            }
            "--entrypoint" => entrypoint = Some(take_val(&mut idx, inline, flag)?),
            "--json" => {
                json = match inline.unwrap_or("pretty") {
                    "pretty" => JsonMode::Pretty,
                    "short" => JsonMode::Short,
                    "off" => JsonMode::Off,
                    other => {
                        return Err((
                            format!(
                                "{PROG}: invalid --json mode '{other}' (expected pretty|short|off)"
                            ),
                            2,
                        ));
                    }
                };
            }
            other if other.starts_with('-') => {
                return Err((format!("{PROG}: unsupported option '{other}'"), 2));
            }
            word => pos.push(word.to_string()),
        }
        idx += 1;
    }

    let op = match subcmd {
        "list" => {
            if !pos.is_empty() {
                return Err((format!("{PROG}: list accepts no positional arguments"), 2));
            }
            AppCtlOp::List
        }
        "verify" => {
            if pos.len() != 1 {
                return Err((format!("{PROG}: verify requires exactly one <APP> name"), 2));
            }
            AppCtlOp::Verify { app: pos.remove(0) }
        }
        "run" => {
            if pos.is_empty() {
                return Err((format!("{PROG}: run requires an <APP> name"), 2));
            }
            AppCtlOp::Run {
                app: pos.remove(0),
                entrypoint,
                args: extra_args,
            }
        }
        _ => unreachable!(),
    };

    Ok(AppCtlAction::Run(Box::new(AppCtlOptions {
        op,
        scope,
        root_dir,
        user_home,
        trust_override,
        pins_override,
        json,
    })))
}

fn scope_base_dir(opts: &AppCtlOptions) -> Result<PathBuf, String> {
    match opts.scope {
        InstallScope::System => Ok(opts.root_dir.clone()),
        InstallScope::User => opts
            .user_home
            .clone()
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                "cannot resolve user home directory for --user (set HOME or pass --user-home)"
                    .to_string()
            }),
    }
}

fn local_db_dir(opts: &AppCtlOptions) -> Result<PathBuf, String> {
    let base = scope_base_dir(opts)?;
    Ok(match opts.scope {
        InstallScope::System => base.join("var/lib/pacman/local"),
        InstallScope::User => base.join(".local/share/os/pacman/local"),
    })
}

fn load_installed_apps(opts: &AppCtlOptions) -> Result<Vec<InstalledPackageRecord>, String> {
    let dir = local_db_dir(opts)?;
    let mut apps = Vec::new();
    let rd = match fs::read_dir(&dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(apps),
        Err(e) => return Err(format!("read local package DB {}: {e}", dir.display())),
    };
    for ent in rd {
        let ent = ent.map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        if !ent.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let desc_path = ent.path().join("desc.json");
        if !desc_path.is_file() {
            continue;
        }
        let raw = fs::read(&desc_path).map_err(|e| format!("read {}: {e}", desc_path.display()))?;
        let rec: InstalledPackageRecord = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse {}: {e}", desc_path.display()))?;
        if rec.ddi_kind == DdiKind::App {
            apps.push(rec);
        }
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.version.cmp(&b.version)));
    Ok(apps)
}

fn load_security_state(
    opts: &AppCtlOptions,
    backend: &mut dyn AppExecBackend,
) -> Result<SecurityStateRecord, String> {
    let mut sec = match backend.get_security_state() {
        Ok(s) => s,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported
            ) =>
        {
            SecurityStateRecord::new()
        }
        Err(e) => return Err(format!("read host security state: {e}")),
    };
    sec.validate()
        .map_err(|e| format!("invalid host security state: {e}"))?;
    let esp_dir = opts.root_dir.join("boot");
    if let Some(esp_sec) = read_esp_security_state(&esp_dir)? {
        sec.merge_monotonic(&esp_sec);
    }
    sec.validate()
        .map_err(|e| format!("invalid merged security state: {e}"))?;
    Ok(sec)
}

fn load_trust_anchor(
    opts: &AppCtlOptions,
    sec: &SecurityStateRecord,
) -> Result<Option<Trust>, String> {
    let candidates: Vec<PathBuf> = if let Some(ref p) = opts.trust_override {
        vec![p.clone()]
    } else {
        vec![
            opts.root_dir.join("etc/os-trust/os.trust.json"),
            opts.root_dir.join("etc/os-trust/trust.json"),
            opts.root_dir.join("boot/trust.json"),
        ]
    };
    for cand in candidates {
        if cand.is_file() {
            let bytes = fs::read(&cand)
                .map_err(|e| format!("read trust anchor {}: {e}", cand.display()))?;
            let trust = verify_trust_anchor_bytes(&bytes, sec)
                .map_err(|e| format!("invalid trust anchor {}: {e}", cand.display()))?;
            return Ok(Some(trust));
        }
    }
    if opts.trust_override.is_some() {
        return Err("specified --trust file does not exist".into());
    }
    Ok(None)
}

fn load_publisher_pins(opts: &AppCtlOptions) -> Result<Vec<LocalPublisherPin>, String> {
    if let Some(ref p) = opts.pins_override {
        let bytes = fs::read(p).map_err(|e| format!("read --pin {}: {e}", p.display()))?;
        return parse_publisher_pins(&bytes);
    }
    let mut merged = Vec::new();
    let mut candidates = vec![opts.root_dir.join("etc/os-trust/publisher-pins.json")];
    if opts.scope == InstallScope::User
        && let Ok(home) = scope_base_dir(opts)
    {
        candidates.push(home.join(".config/os/publisher-pins.json"));
    }
    for cand in candidates {
        if cand.is_file() {
            let bytes = fs::read(&cand).map_err(|e| format!("read {}: {e}", cand.display()))?;
            merged.extend(parse_publisher_pins(&bytes)?);
        }
    }
    Ok(merged)
}

fn companion_paths(raw_path: &Path) -> Result<(PathBuf, PathBuf, Option<PathBuf>), String> {
    let raw_str = raw_path.to_string_lossy();
    let stem = raw_str.strip_suffix(".raw").ok_or_else(|| {
        format!(
            "installed app DDI path '{}' does not end with '.raw'",
            raw_path.display()
        )
    })?;
    let manifest = PathBuf::from(format!("{stem}.manifest.json"));
    let sig = PathBuf::from(format!("{stem}.sig.json"));
    let del = PathBuf::from(format!("{stem}.delegation.json"));
    let del_opt = del.exists().then_some(del);
    Ok((manifest, sig, del_opt))
}

/// Fail-closed verification of an installed `DdiKind::App` directly from an already-opened
/// `O_RDONLY | O_NOFOLLOW` descriptor, returning the verified launch plan + open handle.
pub fn verify_installed_app_for_launch(
    opts: &AppCtlOptions,
    app_name: &str,
    requested_entrypoint: Option<&str>,
    backend: &mut dyn AppExecBackend,
) -> Result<(VerifiedAppPlan, VerifiedDdiArtifact, OpenedRawDdi), String> {
    let apps = load_installed_apps(opts)?;
    let rec = apps
        .into_iter()
        .find(|r| r.name == app_name)
        .ok_or_else(|| {
            format!(
                "app '{}' is not installed (scope={})",
                app_name,
                opts.scope.as_str()
            )
        })?;
    if rec.ddi_kind != DdiKind::App {
        return Err(format!(
            "package '{}' is '{}' (expected DdiKind::App)",
            rec.name, rec.ddi_kind
        ));
    }

    let base = scope_base_dir(opts)?;
    let raw_path = resolve_under_root(&base, &rec.ddi_path)?;
    let (man_path, sig_path, del_path) = companion_paths(&raw_path)?;

    // Open `.raw` ONCE (`O_RDONLY | O_NOFOLLOW`) and verify the exact bytes from that handle!
    let (opened_raw, raw_bytes) = backend.open_and_read_raw_ddi(&raw_path)?;
    let man_bytes = read_regular_nofollow(&man_path, 1024 * 1024, "app manifest")?;
    let sig_bytes = read_regular_nofollow(&sig_path, 1024 * 1024, "app dual signature")?;
    let del_bytes = match del_path {
        Some(p) => Some(read_regular_nofollow(&p, 1024 * 1024, "app delegation")?),
        None => None,
    };

    let sec = load_security_state(opts, backend)?;
    let trust = load_trust_anchor(opts, &sec)?;
    let pins = load_publisher_pins(opts)?;
    let now_sec = backend.now_unix_secs();

    let expected_id = ExpectedPackageIdentity {
        name: &rec.name,
        version: &rec.version,
        kind: DdiKind::App,
        scope: rec.scope,
        release_seq: rec.release_seq,
        manifest_sha384: &rec.manifest_sha384,
        root_sha384: &rec.root_sha384,
    };
    let artifact = verify_ddi_artifact_strict(
        &man_bytes,
        &sig_bytes,
        del_bytes.as_deref(),
        &raw_bytes,
        Some(expected_id),
        trust.as_ref(),
        &pins,
        &sec,
        now_sec,
    )?;

    // Cross-check optional `/run/os/apps/<name>.json` (or user launcher) if present, never trusting
    // it over the verified `.raw` + DB receipt!
    let mut declared_grants = rec.declared_grants.clone();
    let mut entrypoints = rec.entrypoints.clone();
    if let Some(ref lp) = rec.launcher_path {
        let lp_abs = resolve_under_root(&base, lp)?;
        if lp_abs.exists() {
            let lp_bytes = read_regular_nofollow(&lp_abs, 256 * 1024, "app launcher descriptor")?;
            let desc: AppLaunchDescriptor = serde_json::from_slice(&lp_bytes)
                .map_err(|e| format!("parse launcher descriptor {}: {e}", lp_abs.display()))?;
            desc.validate()
                .map_err(|e| format!("invalid launcher descriptor {}: {e}", lp_abs.display()))?;
            if desc.name != rec.name
                || desc.version_str != rec.version
                || !desc
                    .manifest_sha384
                    .eq_ignore_ascii_case(&artifact.manifest_sha384)
                || !desc
                    .root_sha384
                    .eq_ignore_ascii_case(&artifact.archive_root_hex)
            {
                return Err(format!(
                    "launcher descriptor {} disagrees with verified app DDI '{}' (possible tamper)",
                    lp_abs.display(),
                    rec.name
                ));
            }
            if entrypoints.is_empty() && !desc.entrypoints.is_empty() {
                entrypoints = desc.entrypoints;
            }
            if declared_grants.is_empty() && !desc.declared_grants.is_empty() {
                declared_grants = desc.declared_grants;
            }
        }
    }

    for grant in &declared_grants {
        if is_forbidden_app_grant(grant) {
            return Err(format!(
                "app '{}' declares forbidden grant '{grant}'",
                rec.name
            ));
        }
    }

    // Discover entrypoints from the verified OSCOWA2 archive if none were persisted.
    if entrypoints.is_empty() {
        entrypoints = discover_app_entrypoints_from_raw(&raw_bytes, &rec.name, &rec.name)?;
    }
    if entrypoints.is_empty() {
        return Err(format!(
            "app '{}' has no executable WASI entrypoints under /app/bin/",
            rec.name
        ));
    }

    let selected = match requested_entrypoint {
        Some(want) => entrypoints
            .iter()
            .find(|ep| ep.name == want || ep.path == want)
            .cloned()
            .ok_or_else(|| {
                let names: Vec<&str> = entrypoints.iter().map(|e| e.name.as_str()).collect();
                format!(
                    "app '{}' has no entrypoint '{}' (available: {})",
                    rec.name,
                    want,
                    names.join(", ")
                )
            })?,
        None => entrypoints[0].clone(),
    };
    selected.validate().map_err(|e| e.to_string())?;
    verify_app_entrypoint_in_raw(&raw_bytes, &selected.path, &rec.name)?;

    // Validate the full AppLaunchDescriptor contract before permitting launch.
    let mount_policy = AppMountPolicy::strict_isolated();
    let launch_desc = AppLaunchDescriptor {
        version: APP_LAUNCH_DESCRIPTOR_VERSION,
        name: rec.name.clone(),
        version_str: rec.version.clone(),
        user_scoped: opts.scope == InstallScope::User,
        ddi_path: rec.ddi_path.clone(),
        manifest_sha384: artifact.manifest_sha384.clone(),
        root_sha384: artifact.archive_root_hex.clone(),
        mount_policy: mount_policy.clone(),
        entrypoints: entrypoints.clone(),
        declared_grants: declared_grants.clone(),
    };
    launch_desc.validate().map_err(|e| e.to_string())?;

    let plan = VerifiedAppPlan {
        name: rec.name,
        version: rec.version,
        scope: opts.scope.as_str().to_string(),
        ddi_path: rec.ddi_path,
        manifest_sha384: artifact.manifest_sha384.clone(),
        root_sha384: artifact.archive_root_hex.clone(),
        mount_policy,
        entrypoints,
        selected_entrypoint: Some(selected),
        declared_grants,
    };

    Ok((plan, artifact, opened_raw))
}

pub fn run_with_backend(
    args: &[String],
    backend: &mut dyn AppExecBackend,
) -> (Option<String>, Option<String>, i32) {
    let opts = match parse_args(args) {
        Ok(AppCtlAction::Help(h)) => return (Some(h), None, 0),
        Ok(AppCtlAction::Run(o)) => o,
        Err((msg, code)) => return (None, Some(msg), code),
    };

    match &opts.op {
        AppCtlOp::List => match load_installed_apps(&opts) {
            Ok(apps) => {
                let text = match opts.json {
                    JsonMode::Pretty => serde_json::to_string_pretty(&apps).unwrap_or_default(),
                    JsonMode::Short => serde_json::to_string(&apps).unwrap_or_default(),
                    JsonMode::Off => {
                        if apps.is_empty() {
                            format!(
                                "No DdiKind::App bundles installed (scope={})",
                                opts.scope.as_str()
                            )
                        } else {
                            apps.iter()
                                .map(|a| {
                                    let eps = if a.entrypoints.is_empty() {
                                        "(auto)".to_string()
                                    } else {
                                        a.entrypoints
                                            .iter()
                                            .map(|e| e.name.as_str())
                                            .collect::<Vec<_>>()
                                            .join(",")
                                    };
                                    format!(
                                        "{} {} [{}] entrypoints={eps} {}",
                                        a.name,
                                        a.version,
                                        a.install_scope.as_str(),
                                        a.ddi_path
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("\n")
                        }
                    }
                };
                (Some(text), None, 0)
            }
            Err(err) => (None, Some(format!("appctl: {err}")), 1),
        },
        AppCtlOp::Verify { app } => {
            match verify_installed_app_for_launch(&opts, app, None, backend) {
                Ok((plan, _, _)) => {
                    let text = match opts.json {
                        JsonMode::Pretty => serde_json::to_string_pretty(&plan).unwrap_or_default(),
                        JsonMode::Short => serde_json::to_string(&plan).unwrap_or_default(),
                        JsonMode::Off => format!(
                            "appctl: verified {} {} (dual-PQC OK, root_sha384={}, ro/nodev/nosuid private mount policy, entrypoint={})",
                            plan.name,
                            plan.version,
                            plan.root_sha384,
                            plan.selected_entrypoint
                                .as_ref()
                                .map_or("-", |e| e.path.as_str())
                        ),
                    };
                    (Some(text), None, 0)
                }
                Err(err) => (None, Some(format!("appctl: {err}")), 1),
            }
        }
        AppCtlOp::Run {
            app,
            entrypoint,
            args: extra_args,
        } => match verify_installed_app_for_launch(&opts, app, entrypoint.as_deref(), backend) {
            Ok((plan, _, opened_raw)) => {
                let selected = match plan.selected_entrypoint.clone() {
                    Some(ep) => ep,
                    None => {
                        return (
                            None,
                            Some(format!("appctl: app '{app}' has no selectable entrypoint")),
                            1,
                        );
                    }
                };
                let req = AppLaunchRequest {
                    plan,
                    entrypoint: selected,
                    extra_args: extra_args.clone(),
                    opened_raw,
                };
                match backend.exec_mounted_app(req) {
                    Ok(code) => (None, None, code),
                    Err(err) => (None, Some(format!("appctl: {err}")), 1),
                }
            }
            Err(err) => (None, Some(format!("appctl: {err}")), 1),
        },
    }
}

#[cfg(any(target_os = "wasi", test))]
fn check_app_creds(creds: &abi::Creds) -> Result<(), String> {
    use os_core::permissions::GUEST;
    if creds.uid != GUEST
        || creds.gid != GUEST
        || creds.groups.iter().any(|&g| g != GUEST)
        || creds.can_sudo
        || creds.sudo_active
    {
        return Err("refusing to execute app without unprivileged nobody credentials".into());
    }
    Ok(())
}

#[cfg(target_os = "wasi")]
fn exec_as_nobody(argv: &[String]) -> Result<(), String> {
    let file = argv.first().ok_or("missing app entrypoint")?;
    let root = std::env::var("OS_APP_ROOT").map_err(|_| "missing app root")?;
    if Path::new(&root).parent() != Some(Path::new(APP_MOUNTS_ROOT))
        || !Path::new(file).starts_with(Path::new(&root).join("app"))
        || Path::new(file)
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err("invalid app mount path".into());
    }
    // Login(force) is root-only. It replaces local credentials and clears ambient remote
    // authority. Never fall back to executing with inherited credentials on either host.
    call_one(abi::Call::Login {
        username: "nobody".into(),
        password: String::new(),
        force: true,
    })
    .map_err(|e| format!("drop app credentials: {e}"))?;
    let creds = call_one(abi::Call::Getcreds).map_err(|e| e.to_string())?;
    let creds = serde_json::from_value(creds).map_err(|e| e.to_string())?;
    check_app_creds(&creds)?;
    // Check the namespace actually inherited by the child, with its final credentials.
    check_app_mount(Path::new(&root))?;
    Err(os_posix::process::execvp(file, argv).to_string())
}

pub fn run(args: &[String]) -> i32 {
    #[cfg(target_os = "wasi")]
    if args.first().is_some_and(|arg| arg == "--exec-as-nobody") {
        if let Err(err) = exec_as_nobody(&args[1..]) {
            eprintln!("appctl: {err}");
        }
        return 126;
    }
    let mut backend = OsAppExecBackend::new();
    let (out, err, code) = run_with_backend(args, &mut backend);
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
    use cowfs::archive_pack::{
        CowPackEntry, CowPackEntryKind, CowPackOptions, pack_entries_to_cowpack_vec,
    };
    use os_image::{
        ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, CatalogDdiManifestV4, CatalogScope,
        ColdRootDelegationV4, DELEGATION_VERSION, OFFICIAL_PUBLISHER,
        SIGNING_DOMAIN_CATALOG_DDI_V4, Trust, b64url_encode, key_id_hex,
        mldsa87_public_key_from_seed, sign_catalog_ddi_v4, sign_cold_root_delegation_v4,
        slh_dsa_keygen, slh_dsa_public_key_from_secret,
    };
    use os_package::index::PackageTargetRole;
    use os_package::resolver::InstallReason;
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn app_child_requires_unprivileged_uid_gid_and_groups() {
        let mut creds = abi::Creds {
            uid: 65534,
            gid: 65534,
            groups: vec![65534],
            ..Default::default()
        };
        assert!(check_app_creds(&creds).is_ok());
        creds.uid = 0;
        assert!(check_app_creds(&creds).is_err());
        creds.uid = 65534;
        creds.gid = 0;
        assert!(check_app_creds(&creds).is_err());
        creds.gid = 65534;
        creds.groups.push(0);
        assert!(check_app_creds(&creds).is_err());
    }

    const MINIMAL_WASM_MODULE: &[u8] = b"\0asm\x01\x00\x00\x00";

    struct DetRng(u8);
    impl slh_dsa::signature::rand_core::TryRng for DetRng {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
            for slot in dest {
                *slot = self.0;
                self.0 = self.0.wrapping_add(19);
            }
            Ok(())
        }
    }
    impl slh_dsa::signature::rand_core::TryCryptoRng for DetRng {}

    fn pack_dir(path: &str, mode: u16) -> CowPackEntry {
        CowPackEntry {
            path: path.into(),
            kind: CowPackEntryKind::Directory,
            mode,
            uid: 0,
            gid: 0,
            mtime: abi::fs::Timespec {
                sec: 1_750_000_000,
                nsec: 0,
            },
            xattrs: BTreeMap::new(),
        }
    }

    fn pack_file(path: &str, mode: u16, data: Vec<u8>) -> CowPackEntry {
        CowPackEntry {
            path: path.into(),
            kind: CowPackEntryKind::File(data),
            mode,
            uid: 0,
            gid: 0,
            mtime: abi::fs::Timespec {
                sec: 1_750_000_000,
                nsec: 0,
            },
            xattrs: BTreeMap::new(),
        }
    }

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        let n = u64::from_le_bytes(r);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("os-appctl-{tag}-{ts}-{n:016x}"));
        fs::create_dir_all(&p).unwrap();
        p
    }

    struct MockAppExecBackend {
        sec: SecurityStateRecord,
        now: u64,
        launched: Vec<(String, String, Vec<String>, AppMountPolicy)>,
        exit_code: i32,
    }

    impl AppExecBackend for MockAppExecBackend {
        fn get_security_state(&mut self) -> io::Result<SecurityStateRecord> {
            Ok(self.sec.clone())
        }

        fn now_unix_secs(&self) -> u64 {
            self.now
        }

        fn open_and_read_raw_ddi(
            &mut self,
            path: &Path,
        ) -> Result<(OpenedRawDdi, Vec<u8>), String> {
            let bytes = read_regular_nofollow(path, MAX_APP_DDI_BYTES, "app DDI")?;
            Ok((OpenedRawDdi::from_path(path.to_path_buf()), bytes))
        }

        fn exec_mounted_app(&mut self, req: AppLaunchRequest) -> Result<i32, String> {
            req.plan
                .mount_policy
                .validate()
                .map_err(|e| e.to_string())?;
            self.launched.push((
                req.plan.name,
                req.entrypoint.path,
                req.extra_args,
                req.plan.mount_policy,
            ));
            Ok(self.exit_code)
        }
    }

    fn seed_signed_app(
        root: &Path,
        name: &str,
        version: &str,
        entries: Vec<CowPackEntry>,
    ) -> (PathBuf, PathBuf) {
        let now = 1_750_000_000u64;
        let ml_seed = [0x33u8; 32];
        let mut rng = DetRng(7);
        let slh_sk = slh_dsa_keygen(&mut rng);
        let ml_pk = mldsa87_public_key_from_seed(&ml_seed);
        let slh_pk = slh_dsa_public_key_from_secret(&slh_sk).unwrap();

        let cat_ml_seed = [0x77u8; 32];
        let mut cat_rng = DetRng(91);
        let cat_slh_sk = slh_dsa_keygen(&mut cat_rng);
        let cat_ml_pk = mldsa87_public_key_from_seed(&cat_ml_seed);
        let cat_slh_pk = slh_dsa_public_key_from_secret(&cat_slh_sk).unwrap();

        let del = ColdRootDelegationV4 {
            version: DELEGATION_VERSION,
            delegation_id: "del-app-1".into(),
            scope: CatalogScope::OfficialPublic.as_str().into(),
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "official-catalog-1".into(),
            key_epoch: 1,
            ml_dsa_87_pk_b64: b64url_encode(&cat_ml_pk),
            dsa_kid_hex: key_id_hex(ALG_ML_DSA_87, &cat_ml_pk),
            slh_dsa_sha2_256s_pk_b64: b64url_encode(&cat_slh_pk),
            slh_kid_hex: key_id_hex(ALG_SLH_DSA_SHA2_256S, &cat_slh_pk),
            not_before: now - 60,
            expires_at: now + 86_400 * 30,
            revocation_seq: 1,
        };
        let signed_del = sign_cold_root_delegation_v4(del, &ml_seed, &slh_sk).unwrap();
        let mut trust = Trust::default();
        trust.add_root_mldsa_key(&ml_pk).unwrap();
        trust.add_root_slh_key(&slh_pk).unwrap();
        trust.add_release_key(&ml_pk).unwrap();
        trust.add_release_slh_key(&slh_pk).unwrap();
        trust.delegations.push(signed_del);

        let (raw_bytes, pack_res) =
            pack_entries_to_cowpack_vec(&entries, &CowPackOptions::default()).unwrap();
        let root_hex = cowfs::digest_to_hex(&pack_res.root_digest);
        let manifest = CatalogDdiManifestV4 {
            schema_version: os_image::CATALOG_DDI_VERSION,
            slug: name.into(),
            version: version.into(),
            kind: DdiKind::App,
            scope: CatalogScope::OfficialPublic,
            publisher: OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "official-catalog-1".into(),
            key_epoch: 1,
            architecture: Some("wasm32".into()),
            release_seq: Some(1),
            root_digest_sha384: root_hex.clone(),
            encryption_mode: Some(os_image::ENCRYPTION_MODE_PUBLIC_UNENCRYPTED.into()),
            oci_ref: None,
            volume_id: None,
            tenant: None,
            size_bytes: Some(raw_bytes.len() as u64),
            description: Some("Signed test app".into()),
            created_at: Some(now),
        };
        let man_bytes = serde_json::to_vec_pretty(&manifest).unwrap();
        let sig = sign_catalog_ddi_v4(&man_bytes, &cat_ml_seed, &cat_slh_sk).unwrap();
        assert_eq!(sig.domain, SIGNING_DOMAIN_CATALOG_DDI_V4);
        let sig_bytes = serde_json::to_vec_pretty(&sig).unwrap();

        fs::create_dir_all(root.join("etc/os-trust")).unwrap();
        fs::write(
            root.join("etc/os-trust/os.trust.json"),
            serde_json::to_vec_pretty(&trust).unwrap(),
        )
        .unwrap();

        let slot_dir = root.join(format!("var/lib/apps/{name}.v"));
        fs::create_dir_all(&slot_dir).unwrap();
        let stem = format!("{name}_{version}");
        let raw_path = slot_dir.join(format!("{stem}.raw"));
        fs::write(&raw_path, &raw_bytes).unwrap();
        fs::write(slot_dir.join(format!("{stem}.manifest.json")), &man_bytes).unwrap();
        fs::write(slot_dir.join(format!("{stem}.sig.json")), &sig_bytes).unwrap();

        let rec = InstalledPackageRecord {
            name: name.into(),
            version: version.into(),
            arch: "wasm32".into(),
            ddi_kind: DdiKind::App,
            role: PackageTargetRole::App,
            scope: CatalogScope::OfficialPublic,
            install_scope: InstallScope::System,
            repo_id: "local".into(),
            reason: InstallReason::Explicit,
            manifest_sha384: os_sha256::sha384_hex(&man_bytes),
            root_sha384: root_hex,
            ddi_path: format!("/var/lib/apps/{name}.v/{stem}.raw"),
            launcher_path: None,
            bls_entry_id: None,
            slot_volume_id: None,
            active: true,
            pending_reboot: false,
            blessed_fallback: false,
            installed_at: now,
            release_seq: Some(1),
            description: Some("Signed test app".into()),
            depends: Vec::new(),
            provides: Vec::new(),
            conflicts: Vec::new(),
            files: vec!["/app/bin/hello.wasm".into()],
            entrypoints: Vec::new(),
            declared_grants: Vec::new(),
        };
        let db_dir = root.join(format!("var/lib/pacman/local/{name}-{version}"));
        fs::create_dir_all(&db_dir).unwrap();
        let desc_path = db_dir.join("desc.json");
        fs::write(&desc_path, serde_json::to_vec_pretty(&rec).unwrap()).unwrap();
        (raw_path, desc_path)
    }

    #[test]
    fn appctl_verifies_launches_isolated_and_rejects_tamper_and_forbidden_paths() {
        let root = unique_tmp_dir("verify-run");
        let (raw_path, _desc_path) = seed_signed_app(
            &root,
            "hello",
            "1.0.0",
            vec![
                pack_dir("/app", 0o755),
                pack_dir("/app/bin", 0o755),
                pack_file("/app/bin/hello.wasm", 0o755, MINIMAL_WASM_MODULE.to_vec()),
            ],
        );

        let mut backend = MockAppExecBackend {
            sec: SecurityStateRecord::new(),
            now: 1_750_000_000,
            launched: Vec::new(),
            exit_code: 42,
        };
        let root_str = root.to_string_lossy().into_owned();

        // 1. Forbidden bypass flags fail closed with exit 2.
        for bad in ["--no-verify", "--allow-unsigned", "--no-sandbox", "--rw"] {
            let (_, err, code) =
                run_with_backend(&["run".into(), bad.into(), "hello".into()], &mut backend);
            assert_eq!(code, 2);
            assert!(err.unwrap().contains("forbidden"));
        }

        // 2. `appctl list` & `appctl verify` succeed and report strict RO nodev,nosuid policy.
        let (list_out, _, list_code) = run_with_backend(
            &["list".into(), "--root".into(), root_str.clone()],
            &mut backend,
        );
        assert_eq!(list_code, 0);
        assert!(list_out.unwrap().contains("hello 1.0.0"));

        let (ver_out, ver_err, ver_code) = run_with_backend(
            &[
                "verify".into(),
                "--root".into(),
                root_str.clone(),
                "--json".into(),
                "hello".into(),
            ],
            &mut backend,
        );
        assert_eq!(ver_code, 0, "err={ver_err:?}");
        let plan: VerifiedAppPlan = serde_json::from_str(&ver_out.unwrap()).unwrap();
        assert_eq!(plan.mount_policy, AppMountPolicy::strict_isolated());
        assert_eq!(
            plan.selected_entrypoint.unwrap().path,
            "/app/bin/hello.wasm"
        );

        // 3. `appctl run` forwards arguments and exit code strictly under isolated policy!
        let (_, run_err, run_code) = run_with_backend(
            &[
                "run".into(),
                "--root".into(),
                root_str.clone(),
                "hello".into(),
                "--".into(),
                "--flag".into(),
                "world".into(),
            ],
            &mut backend,
        );
        assert_eq!(run_code, 42, "err={run_err:?}");
        assert_eq!(backend.launched.len(), 1);
        assert_eq!(backend.launched[0].0, "hello");
        assert_eq!(backend.launched[0].1, "/app/bin/hello.wasm");
        assert_eq!(backend.launched[0].2, vec!["--flag", "world"]);
        assert_eq!(backend.launched[0].3, AppMountPolicy::strict_isolated());
        assert!(!root.join("usr").exists(), "appctl must never touch /usr");

        // 4. Tampering a single byte of the installed `.raw` archive MUST fail closed at launch!
        let mut tampered = fs::read(&raw_path).unwrap();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        fs::write(&raw_path, &tampered).unwrap();
        let (_, tamper_err, tamper_code) = run_with_backend(
            &[
                "run".into(),
                "--root".into(),
                root_str.clone(),
                "hello".into(),
            ],
            &mut backend,
        );
        assert_eq!(tamper_code, 1);
        assert!(tamper_err.is_some());
        assert_eq!(backend.launched.len(), 1, "tampered app must NEVER launch");

        // 5. Even a dual-signed App DDI touching `/usr/bin/hijack` MUST fail closed!
        let root2 = unique_tmp_dir("forbidden-usr");
        seed_signed_app(
            &root2,
            "evilapp",
            "1.0.0",
            vec![
                pack_dir("/app", 0o755),
                pack_dir("/app/bin", 0o755),
                pack_file("/app/bin/evilapp.wasm", 0o755, MINIMAL_WASM_MODULE.to_vec()),
                pack_dir("/usr", 0o755),
                pack_dir("/usr/bin", 0o755),
                pack_file("/usr/bin/hijack", 0o755, b"bad".to_vec()),
            ],
        );
        let (_, evil_err, evil_code) = run_with_backend(
            &[
                "verify".into(),
                "--root".into(),
                root2.to_string_lossy().into_owned(),
                "evilapp".into(),
            ],
            &mut backend,
        );
        assert_eq!(evil_code, 1);
        assert!(
            evil_err.unwrap().contains("forbidden path"),
            "App DDI touching /usr must be rejected fail-closed"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&root2);
    }
}
