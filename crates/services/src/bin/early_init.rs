//! Stage 1 `initramfs` early `/init` (PID 1, local `uid 0`; Contract §2.15, §5, #56 L3c).
//!
//! Runs inside Stage 1 `tmpfs` `/`:
//! 1. Reads `/run/os/boot-profile.json` (`0444`). If `recovery == true`, drops directly into
//!    Stage 1 interactive `/bin/sh` recovery shell.
//! 2. Checks `COWFS_FORMAT_VERSION` & runs `/bin/cowfsck /dev/vd0` before mounting root.
//!    - Incompatible format version -> `EPROTONOSUPPORT` into Stage 1 recovery chooser
//!      (**NEVER silently formats or wipes user data!**).
//!    - Corruption -> prints diagnostics & offers snapshot rollback or recovery shell.
//! 3. Mounts local `os-cowfs` root at `/sysroot` (`ForkOnBusy` default or `Exclusive`).
//!    - On `ForkOnBusy` fork -> emits non-blocking console banner announcing O(1) fork.
//!    - On `Exclusive` busy -> `EBUSY` into Stage 1 recovery chooser.
//! 4. Ensures `/run/os/root` (`0444`) is recorded, mounts verified Release v2 `/sysroot/usr`
//!    (`image`, `MS_RDONLY | MS_NODEV`) and fresh `tmpfs` (`01777`) at `/sysroot/tmp`.
//! 5. Transfers PID 1 cleanly via `/bin/switch_root /sysroot /usr/bin/init` preserving PID 1
//!    and original `start_time`.

use abi::Errno;
use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BOOT_ENTRIES_DIR, BOOT_LOADER_CONF,
    BOOT_ONESHOT_PATH, BOOT_POLICY_PATH, CRYPTTAB_PATH, CRYPTTAB_STATUS_PATH, ESP_VOLUME_ID,
    FSTAB_PATH, LoaderConfig, LockedBootPolicy, RootTarget, cmdline_has_flag, cmdline_param,
    parse_bls_entry, parse_init_from_cmdline, parse_loader_conf, parse_root_target_from_cmdline,
    parse_systemd_volatile, parse_usr_image_spec, resolve_boot_entry, valid_bls_entry_id,
};
use abi::contract::mount_flags;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;

pub const BOOT_PROFILE_PATH: &str = "/run/os/boot-profile.json";
pub const MOUNTED_ROOT_PATH: &str = "/run/os/root";
pub const STAGE2_INIT_PATH: &str = "/usr/bin/init";
pub const RECOVERY_SHELL_PATH: &str = "/bin/sh";
pub const STAGE1_EXTRA_DIR: &str = "/.extra";
pub const SYSROOT_EXTRA_DIR: &str = "/sysroot/.extra";
pub const EARLY_CONFEXT_LOWERS_PATH: &str = "/run/os/early-confext-lowers";
pub const EARLY_CONFEXT_MOUNT_PREFIX: &str = "/run/os/early-confexts/";
pub const VOLATILE_ETC_DIR: &str = "/run/os/etc-volatile";
const MAX_EARLY_CONFEXT_LOWERS_BYTES: usize = 64 * 1024;
const MAX_EARLY_CONFEXT_LOWERS: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootWriterMode {
    #[default]
    ForkOnBusy,
    Exclusive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootSpec {
    CowFs {
        volume_uuid: Option<String>,
        #[serde(default)]
        writer_mode: BootWriterMode,
    },
    Snapshot {
        volume_uuid: String,
        snapshot: String,
    },
    Ephemeral,
    CloudOptIn {
        #[serde(default)]
        subpath: Option<String>,
    },
}

fn default_boot_user() -> String {
    "root".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootProfile {
    pub version: u32,
    pub root: RootSpec,
    #[serde(default = "default_boot_user")]
    pub default_user: String,
    pub generation: Option<String>,
    pub recovery: bool,
}

impl Default for BootProfile {
    fn default() -> Self {
        Self {
            version: 1,
            root: RootSpec::CowFs {
                volume_uuid: None,
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            default_user: default_boot_user(),
            generation: None,
            recovery: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedRootInfo {
    pub fstype: String,
    pub volume_uuid: Option<String>,
    pub forked_from: Option<String>,
    pub base_epoch: u64,
    pub ephemeral_if_unmodified: bool,
    pub writer_mode: String,
    pub first_boot_seeded: bool,
    #[serde(default)]
    pub mounted_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EarlyBootOutcome {
    SwitchedToStage2 {
        init: String,
    },
    Recovery {
        reason: String,
        errno: Option<Errno>,
    },
}

/// Hard safety cap for general Stage 1 text/config reads (`1 MiB`, `R2-M25`).
const MAX_EARLY_INIT_TEXT_BYTES: usize = 1024 * 1024;

/// Read a UTF-8 file strictly bounded to `max_bytes` using `Read::take(max_bytes + 1)` BEFORE
/// allocating a full `String` (`R2-M25`).
fn read_file_bounded_fs(path: &str, max_bytes: usize) -> io::Result<String> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::other(os_posix::OsCallError(
            abi::Error::because(
                Errno::EFBIG,
                format!("{path} exceeds {max_bytes} byte limit"),
            ),
        )));
    }
    String::from_utf8(buf).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{path} is not valid UTF-8"),
        )
    })
}

pub trait EarlyInitBackend {
    fn getpid(&self) -> io::Result<u32>;
    fn read_file(&self, path: &str) -> io::Result<String>;
    fn read_file_bounded(&self, path: &str, max_bytes: usize) -> io::Result<String> {
        let raw = self.read_file(path)?;
        if raw.len() > max_bytes {
            return Err(io::Error::other(os_posix::OsCallError(
                abi::Error::because(
                    Errno::EFBIG,
                    format!("{path} exceeds {max_bytes} byte limit"),
                ),
            )));
        }
        Ok(raw)
    }
    fn list_dir(&self, _path: &str) -> io::Result<Vec<String>> {
        Err(io::Error::new(io::ErrorKind::NotFound, "not found"))
    }
    fn write_file(&mut self, path: &str, content: &str, mode: u32) -> io::Result<()>;
    fn mkdir_all(&mut self, _path: &str, _mode: u32) -> io::Result<()> {
        Ok(())
    }
    fn run_cowfsck(&mut self, target: &str) -> io::Result<i32>;
    fn run_cryptsetup_unlock_all(&mut self, _crypttab_path: &str, _prefix: &str) -> io::Result<i32> {
        Ok(0)
    }
    fn run_cryptsetup_close(&mut self, _name: &str) -> io::Result<i32> {
        Ok(0)
    }
    fn mount(
        &mut self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> io::Result<()>;
    fn log(&mut self, line: &str);
    fn exec_switch_root(&mut self, newroot: &str, init: &str) -> io::Result<()>;
    fn enter_recovery(&mut self, reason: &str) -> io::Result<()>;
}

struct OsEarlyInitBackend;

impl EarlyInitBackend for OsEarlyInitBackend {
    fn getpid(&self) -> io::Result<u32> {
        #[cfg(target_os = "wasi")]
        {
            #[link(wasm_import_module = "wasix_32v1")]
            unsafe extern "C" {
                fn proc_id(pid: *mut u32) -> u32;
            }
            let mut pid = 0u32;
            // SAFETY: scalar output pointer lives across the import.
            if unsafe { proc_id(&mut pid) } == 0 && pid != 0 {
                return Ok(pid);
            }
        }
        let mut reply = os_posix::batch(&[abi::Call::Getpid])?;
        let val = reply
            .results
            .remove(0)
            .into_result()
            .map_err(|e| io::Error::other(os_posix::OsCallError(e)))?;
        val.as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| io::Error::other("invalid getpid reply"))
    }

    fn read_file(&self, path: &str) -> io::Result<String> {
        read_file_bounded_fs(path, MAX_EARLY_INIT_TEXT_BYTES)
    }

    fn read_file_bounded(&self, path: &str, max_bytes: usize) -> io::Result<String> {
        read_file_bounded_fs(path, max_bytes)
    }

    fn list_dir(&self, path: &str) -> io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(path)? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn write_file(&mut self, path: &str, content: &str, mode: u32) -> io::Result<()> {
        if let Some(parent) = Path::new(path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, content)?;
        let _ = os_posix::chmod(Path::new(path), mode);
        Ok(())
    }

    fn mkdir_all(&mut self, path: &str, mode: u32) -> io::Result<()> {
        std::fs::create_dir_all(path)?;
        let _ = os_posix::chmod(Path::new(path), mode);
        Ok(())
    }

    fn run_cowfsck(&mut self, target: &str) -> io::Result<i32> {
        let child = os_posix::process::spawn(
            &["/bin/cowfsck".to_string(), target.to_string()],
            os_posix::process::Stdin::Null,
        )?;
        let status = child.wait()?;
        Ok(status.code().unwrap_or(8))
    }

    fn run_cryptsetup_unlock_all(&mut self, crypttab_path: &str, prefix: &str) -> io::Result<i32> {
        let bin = if Path::new("/sysroot/usr/bin/cryptsetup").exists() {
            "/sysroot/usr/bin/cryptsetup"
        } else {
            "/usr/bin/cryptsetup"
        };
        let child = os_posix::process::spawn(
            &[
                bin.to_string(),
                "unlock-all".to_string(),
                "--crypttab".to_string(),
                crypttab_path.to_string(),
                "--prefix".to_string(),
                prefix.to_string(),
            ],
            os_posix::process::Stdin::Null,
        )?;
        let status = child.wait()?;
        Ok(status.code().unwrap_or(1))
    }

    fn run_cryptsetup_close(&mut self, name: &str) -> io::Result<i32> {
        let bin = if Path::new("/sysroot/usr/bin/cryptsetup").exists() {
            "/sysroot/usr/bin/cryptsetup"
        } else {
            "/usr/bin/cryptsetup"
        };
        let child = os_posix::process::spawn(
            &[bin.to_string(), "close".to_string(), name.to_string()],
            os_posix::process::Stdin::Null,
        )?;
        let status = child.wait()?;
        Ok(status.code().unwrap_or(1))
    }

    fn mount(
        &mut self,
        source: Option<&str>,
        target: &str,
        fstype: Option<&str>,
        flags: u64,
        data: Option<&str>,
    ) -> io::Result<()> {
        os_posix::mount(
            source.map(Path::new),
            Path::new(target),
            fstype,
            flags,
            data,
        )
    }

    fn log(&mut self, line: &str) {
        eprintln!("{line}");
    }

    fn exec_switch_root(&mut self, newroot: &str, init: &str) -> io::Result<()> {
        let env: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
        Err(os_posix::process::execve(
            "/bin/switch_root",
            &[
                "/bin/switch_root".to_string(),
                newroot.to_string(),
                init.to_string(),
            ],
            &env,
        ))
    }

    fn enter_recovery(&mut self, reason: &str) -> io::Result<()> {
        eprintln!("os: Stage 1 recovery: {reason}");
        let env: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
        Err(os_posix::process::execve(
            RECOVERY_SHELL_PATH,
            &[RECOVERY_SHELL_PATH.to_string(), "-i".to_string()],
            &env,
        ))
    }
}

fn is_absent_subvol_err(err: &io::Error) -> bool {
    matches!(
        os_posix::errno_of(err),
        Some(Errno::ENOENT | Errno::EOPNOTSUPP | Errno::ENOSYS)
    ) || matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::Unsupported
    )
}

fn probe_mount_home_subvol(
    backend: &mut impl EarlyInitBackend,
    source: &str,
    flags: u64,
    data: &str,
) -> io::Result<bool> {
    match backend.mount(
        Some(source),
        "/sysroot/home",
        Some("cowfs"),
        flags,
        Some(data),
    ) {
        Ok(()) => Ok(true),
        Err(err) if is_absent_subvol_err(&err) => Ok(false),
        Err(err)
            if (flags & mount_flags::MS_RDONLY) == 0
                && os_posix::errno_of(&err) == Some(Errno::EROFS) =>
        {
            let ro_data = if data.split(',').any(|o| o == "ro") {
                data.to_string()
            } else {
                format!("{data},ro")
            };
            match backend.mount(
                Some(source),
                "/sysroot/home",
                Some("cowfs"),
                flags | mount_flags::MS_RDONLY,
                Some(&ro_data),
            ) {
                Ok(()) => Ok(true),
                Err(ro_err) if is_absent_subvol_err(&ro_err) => Ok(false),
                Err(ro_err) => Err(ro_err),
            }
        }
        Err(err) => Err(err),
    }
}

fn normalize_mount_target_simple(path: &str) -> &str {
    let trimmed = path.trim();
    if trimmed == "/" {
        "/"
    } else {
        trimmed.trim_end_matches('/')
    }
}

fn fstab_text_overrides_target(fstab_text: &str, target: &str) -> bool {
    abi::boot::parse_fstab(fstab_text).into_iter().any(|entry| {
        !entry.is_swap_or_ignore() && normalize_mount_target_simple(&entry.file) == target
    })
}

fn sysroot_fstab_overrides_target(backend: &impl EarlyInitBackend, target: &str) -> bool {
    if let Ok(lowers) = read_early_confext_lowers(backend) {
        for lower in lowers {
            let candidate = format!("{lower}/fstab");
            if let Ok(text) = backend.read_file(&candidate) {
                return fstab_text_overrides_target(&text, target);
            }
        }
    }
    let sysroot_fstab_path = format!("/sysroot{FSTAB_PATH}");
    backend
        .read_file(&sysroot_fstab_path)
        .is_ok_and(|text| fstab_text_overrides_target(&text, target))
}

fn enter_recovery_outcome(
    backend: &mut impl EarlyInitBackend,
    reason: String,
    errno: Option<Errno>,
) -> io::Result<EarlyBootOutcome> {
    backend.log(&format!("os: {reason}"));
    backend.enter_recovery(&reason)?;
    Ok(EarlyBootOutcome::Recovery { reason, errno })
}

fn verify_volume_with_cowfsck(
    backend: &mut impl EarlyInitBackend,
    uuid: &str,
) -> io::Result<Option<EarlyBootOutcome>> {
    let target = format!("volume:{uuid}");
    match backend.run_cowfsck(&target) {
        Ok(0) => Ok(None),
        Ok(4) => {
            let reason = format!(
                "cowfsck detected corruption on volume {uuid}; refusing to mount (use cowfsck --rollback <snapshot> or recovery shell)"
            );
            Ok(Some(enter_recovery_outcome(
                backend,
                reason,
                Some(Errno::EIO),
            )?))
        }
        Ok(code) => {
            let reason = format!(
                "cowfsck failed on volume {uuid} (exit {code}, possible EPROTONOSUPPORT format mismatch); refusing to format or wipe user data"
            );
            Ok(Some(enter_recovery_outcome(
                backend,
                reason,
                Some(Errno::EPROTONOSUPPORT),
            )?))
        }
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            let reason =
                format!("cowfsck error on volume {uuid}: {err}; preserving user volume untouched");
            Ok(Some(enter_recovery_outcome(backend, reason, errno)?))
        }
    }
}

fn resolve_bls_cmdline(backend: &impl EarlyInitBackend) -> io::Result<Option<(String, bool)>> {
    match backend.read_file(ACTIVE_BOOT_ENTRY_PATH) {
        Ok(raw) => {
            let active: ActiveBootEntry = serde_json::from_str(&raw).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid {ACTIVE_BOOT_ENTRY_PATH}: {e}"),
                )
            })?;
            if !active.cmdline.trim().is_empty() {
                let is_default_local = !active.oneshot_used
                    && active.source.is_local()
                    && active.entry_id == abi::boot::BOOT_DEFAULT_ENTRY_ID;
                return Ok(Some((active.cmdline, is_default_local)));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    match backend.list_dir(BOOT_ENTRIES_DIR) {
        Ok(names) => {
            let mut entries = Vec::new();
            for name in names {
                if !valid_bls_entry_id(&name) {
                    continue;
                }
                let full = format!("{BOOT_ENTRIES_DIR}/{name}");
                let text = backend.read_file(&full)?;
                if let Ok(entry) = parse_bls_entry(&name, &text)
                    && let Ok(qualified) = entry.with_source(abi::boot::BlsEntrySource::Local)
                {
                    entries.push(qualified);
                }
            }
            if !entries.is_empty() {
                abi::boot::sort_bls_entries(&mut entries);
                let loader = match backend.read_file(BOOT_LOADER_CONF) {
                    Ok(raw) => parse_loader_conf(&raw),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => LoaderConfig::default(),
                    Err(e) => return Err(e),
                };
                let oneshot = match backend.read_file(BOOT_ONESHOT_PATH) {
                    Ok(raw) => {
                        let s = raw.trim().to_string();
                        (!s.is_empty()).then_some(s)
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e),
                };
                let selected =
                    resolve_boot_entry(&entries, &loader, oneshot.as_deref()).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "no selectable BLS entry under /boot/loader/entries",
                        )
                    })?;
                let oneshot_matches_selected = oneshot.as_deref().is_some_and(|raw| {
                    abi::boot::parse_local_or_qualified_bls_id(raw)
                        .is_ok_and(|(src, id)| src == selected.source && id == selected.id)
                });
                let is_default_local = !oneshot_matches_selected
                    && selected.source.is_local()
                    && selected.id == abi::boot::BOOT_DEFAULT_ENTRY_ID;
                return Ok(Some((selected.cmdline(), is_default_local)));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    match backend.read_file("/proc/cmdline") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && (cmdline_param(trimmed, "root").is_some()
                    || cmdline_param(trimmed, "os.usr").is_some()
                    || cmdline_param(trimmed, "init").is_some())
            {
                return Ok(Some((trimmed.to_string(), false)));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    Ok(None)
}

fn rootflags_has_excl(cmdline: &str) -> bool {
    cmdline_param(cmdline, "rootflags")
        .is_some_and(|rf| rf.split(',').map(str::trim).any(|o| o == "excl"))
}

fn resolve_volatile_mode(
    backend: &impl EarlyInitBackend,
    bls_cmdline: Option<&str>,
) -> Result<bool, (String, Option<Errno>)> {
    match backend.read_file(BOOT_POLICY_PATH) {
        Ok(raw) => {
            let policy: LockedBootPolicy = serde_json::from_str(&raw).map_err(|e| {
                (
                    format!("invalid {BOOT_POLICY_PATH}: {e}"),
                    Some(Errno::EINVAL),
                )
            })?;
            policy.validate().map_err(|e| {
                (
                    format!("failed to validate {BOOT_POLICY_PATH}: {e}"),
                    Some(Errno::EPERM),
                )
            })?;
            Ok(policy.volatile_mode)
        }
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
        {
            match bls_cmdline {
                Some(cmd) => parse_systemd_volatile(cmd).map_err(|e| {
                    (
                        format!("invalid systemd.volatile kernel parameter: {e}"),
                        Some(Errno::EINVAL),
                    )
                }),
                None => Ok(false),
            }
        }
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            Err((format!("failed to read {BOOT_POLICY_PATH}: {err}"), errno))
        }
    }
}

fn sysroot_etc_overlay_already_mounted(
    backend: &impl EarlyInitBackend,
    volatile_mode: bool,
) -> bool {
    let Ok(mountinfo) = backend.read_file("/proc/self/mountinfo") else {
        return false;
    };
    let mut matched = None;
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_cols: Vec<&str> = pre.split_whitespace().collect();
        let post_cols: Vec<&str> = post.split_whitespace().collect();
        if pre_cols.len() >= 6 && pre_cols[4] == "/sysroot/etc" {
            let is_overlay = post_cols.first().copied() == Some("overlay");
            let is_ro = pre_cols[5].split(',').any(|o| o == "ro");
            matched = Some(is_overlay && is_ro == !volatile_mode);
        }
    }
    matched.unwrap_or(false)
}

fn validate_overlay_lower_path(raw: &str) -> Result<String, String> {
    if raw.is_empty()
        || !raw.starts_with(EARLY_CONFEXT_MOUNT_PREFIX)
        || raw.len() <= EARLY_CONFEXT_MOUNT_PREFIX.len()
        || raw.len() > abi::PATH_MAX
        || raw.contains(['\0', ':', ','])
        || raw.chars().any(char::is_control)
        || raw.ends_with('/')
        || raw[1..]
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == ".." || seg.len() > abi::NAME_MAX)
    {
        return Err(format!("invalid early confext lower path '{raw}'"));
    }
    Ok(raw.to_string())
}

fn read_early_confext_lowers(
    backend: &impl EarlyInitBackend,
) -> Result<Vec<String>, (String, Option<Errno>)> {
    match backend.read_file_bounded(EARLY_CONFEXT_LOWERS_PATH, MAX_EARLY_CONFEXT_LOWERS_BYTES) {
        Ok(raw) => {
            if raw.len() > MAX_EARLY_CONFEXT_LOWERS_BYTES {
                return Err((
                    format!(
                        "{EARLY_CONFEXT_LOWERS_PATH} exceeds {MAX_EARLY_CONFEXT_LOWERS_BYTES} byte limit"
                    ),
                    Some(Errno::EFBIG),
                ));
            }
            let mut out = Vec::new();
            for line in raw.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let clean = validate_overlay_lower_path(trimmed)
                    .map_err(|e| (e, Some(Errno::EINVAL)))?;
                if clean != "/sysroot/etc" && !out.contains(&clean) {
                    if out.len() >= MAX_EARLY_CONFEXT_LOWERS {
                        return Err((
                            format!(
                                "{EARLY_CONFEXT_LOWERS_PATH} exceeds {MAX_EARLY_CONFEXT_LOWERS} layer limit"
                            ),
                            Some(Errno::EINVAL),
                        ));
                    }
                    out.push(clean);
                }
            }
            Ok(out)
        }
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
        {
            Ok(Vec::new())
        }
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            Err((
                format!("failed to read {EARLY_CONFEXT_LOWERS_PATH}: {err}"),
                errno,
            ))
        }
    }
}

fn stage_extra_into_sysroot(
    backend: &mut impl EarlyInitBackend,
) -> Result<(), (String, Option<Errno>)> {
    let entries = match backend.list_dir(STAGE1_EXTRA_DIR) {
        Ok(list) => list,
        Err(err)
            if err.kind() == io::ErrorKind::NotFound
                || os_posix::errno_of(&err) == Some(Errno::ENOENT) =>
        {
            return Ok(());
        }
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            return Err((format!("failed to inspect {STAGE1_EXTRA_DIR}: {err}"), errno));
        }
    };
    let flags = mount_flags::MS_BIND
        | mount_flags::MS_REC
        | mount_flags::MS_RDONLY
        | mount_flags::MS_NOSUID
        | mount_flags::MS_NODEV
        | mount_flags::MS_NOEXEC;
    match backend.mount(Some(STAGE1_EXTRA_DIR), SYSROOT_EXTRA_DIR, None, flags, None) {
        Ok(()) => Ok(()),
        Err(err)
            if entries.is_empty()
                && (err.kind() == io::ErrorKind::NotFound
                    || os_posix::errno_of(&err) == Some(Errno::ENOENT)) =>
        {
            Ok(())
        }
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            Err((
                format!("failed to stage {STAGE1_EXTRA_DIR} onto {SYSROOT_EXTRA_DIR}: {err}"),
                errno,
            ))
        }
    }
}

fn mount_sysroot_etc_overlay(
    backend: &mut impl EarlyInitBackend,
    volatile_mode: bool,
) -> Result<(), (String, Option<Errno>)> {
    if sysroot_etc_overlay_already_mounted(backend, volatile_mode) {
        return Ok(());
    }
    let mut lowers = read_early_confext_lowers(backend)?;
    lowers.push("/sysroot/etc".to_string());
    let lowerdir = lowers.join(":");
    if volatile_mode {
        backend.mkdir_all(VOLATILE_ETC_DIR, 0o700).map_err(|err| {
            let errno = os_posix::errno_of(&err);
            (format!("failed to prepare {VOLATILE_ETC_DIR}: {err}"), errno)
        })?;
        backend
            .mount(
                Some("tmpfs"),
                VOLATILE_ETC_DIR,
                Some("tmpfs"),
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                Some("mode=0700"),
            )
            .map_err(|err| {
                let errno = os_posix::errno_of(&err);
                (
                    format!("failed to mount volatile /etc tmpfs at {VOLATILE_ETC_DIR}: {err}"),
                    errno,
                )
            })?;
        let upper = format!("{VOLATILE_ETC_DIR}/upper");
        let work = format!("{VOLATILE_ETC_DIR}/work");
        backend.mkdir_all(&upper, 0o700).map_err(|err| {
            let errno = os_posix::errno_of(&err);
            (format!("failed to prepare {upper}: {err}"), errno)
        })?;
        backend.mkdir_all(&work, 0o700).map_err(|err| {
            let errno = os_posix::errno_of(&err);
            (format!("failed to prepare {work}: {err}"), errno)
        })?;
        let data = format!("lowerdir={lowerdir},upperdir={upper},workdir={work}");
        backend
            .mount(
                Some("overlay"),
                "/sysroot/etc",
                Some("overlay"),
                mount_flags::MS_NOSUID | mount_flags::MS_NODEV | mount_flags::MS_NOEXEC,
                Some(&data),
            )
            .map_err(|err| {
                let errno = os_posix::errno_of(&err);
                (
                    format!("failed to mount volatile /sysroot/etc overlay: {err}"),
                    errno,
                )
            })
    } else {
        let data = format!("lowerdir={lowerdir}");
        backend
            .mount(
                Some("overlay"),
                "/sysroot/etc",
                Some("overlay"),
                mount_flags::MS_RDONLY
                    | mount_flags::MS_NOSUID
                    | mount_flags::MS_NODEV
                    | mount_flags::MS_NOEXEC,
                Some(&data),
            )
            .map_err(|err| {
                let errno = os_posix::errno_of(&err);
                (
                    format!("failed to mount read-only /sysroot/etc overlay: {err}"),
                    errno,
                )
            })
    }
}

pub fn run_early_init(backend: &mut impl EarlyInitBackend) -> io::Result<EarlyBootOutcome> {
    let pid = backend.getpid()?;
    if pid != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            os_posix::OsCallError(abi::Error::because(
                Errno::EPERM,
                "early_init must run as PID 1",
            )),
        ));
    }

    // Step 1: Load persisted BootProfile injected by Stage 0 at `/run/os/boot-profile.json`.
    let profile: BootProfile = match backend.read_file(BOOT_PROFILE_PATH) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid {BOOT_PROFILE_PATH}: {e}"),
            )
        })?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => BootProfile::default(),
        Err(err) => return Err(err),
    };

    if profile.recovery {
        return enter_recovery_outcome(
            backend,
            "boot profile requested Stage 1 recovery shell".to_string(),
            None,
        );
    }

    // Step 1b: Resolve selected BLS boot plan (`/run/os/boot-active.json`, `/boot/loader/*`,
    // or `/proc/cmdline`) before falling back to `BootProfile` (`USER2-P1-04` / `BOOT-R2-P1-05`).
    let (bls_cmdline, is_default_local_entry) = match resolve_bls_cmdline(backend) {
        Ok(Some((plan, is_default))) => (Some(plan), is_default),
        Ok(None) => (None, false),
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            return enter_recovery_outcome(
                backend,
                format!("failed to resolve Stage 1 BLS boot plan: {err}"),
                errno,
            );
        }
    };

    let mut stage2_init_path = STAGE2_INIT_PATH.to_string();
    if let Some(ref cmdline) = bls_cmdline {
        if let Some(raw_init) = cmdline_param(cmdline, "init")
            && (!raw_init.starts_with('/')
                || raw_init.contains('\0')
                || raw_init.split('/').any(|s| s == ".."))
        {
            return enter_recovery_outcome(
                backend,
                format!("invalid init= parameter in BLS boot plan: {raw_init}"),
                Some(Errno::EINVAL),
            );
        }
        stage2_init_path = parse_init_from_cmdline(cmdline);
    }

    // Resolve `volatile_mode` strictly BEFORE mounting `/sysroot` and `@home` so `--volatile`
    // CowFS boots never attempt persistent RW `@home` mounts on a read-only root (`B7`).
    let volatile_mode = match resolve_volatile_mode(backend, bls_cmdline.as_deref()) {
        Ok(v) => v,
        Err((reason, errno)) => return enter_recovery_outcome(backend, reason, errno),
    };

    // Step 2: Mount `/sysroot` from the selected BLS boot plan (or legacy/snapshot `BootProfile`).
    let use_bls_root = bls_cmdline.is_some()
        && !(matches!(profile.root, RootSpec::Snapshot { .. }) && is_default_local_entry);
    let root_info = if use_bls_root
        && let Some(ref cmdline) = bls_cmdline
    {
        let target = match parse_root_target_from_cmdline(cmdline) {
            Ok(t) => t,
            Err(msg) => {
                return enter_recovery_outcome(
                    backend,
                    format!("invalid BLS boot plan root=: {msg}"),
                    Some(Errno::EINVAL),
                );
            }
        };
        let excl = rootflags_has_excl(cmdline);
        match target {
            RootTarget::CowfsLocal {
                volume_uuid,
                subvol,
                read_only: _,
            } => {
                if let Some(ref uuid) = volume_uuid
                    && let Some(recovery) = verify_volume_with_cowfsck(backend, uuid)?
                {
                    return Ok(recovery);
                }
                let source = match &volume_uuid {
                    Some(uuid) => format!("volume:{uuid}"),
                    None => "/dev/vd0".to_string(),
                };
                // Phase 4 (#135): Mount `/sysroot` strictly read-only (`MS_RDONLY`).
                let mut opts = vec![format!("subvol={subvol}")];
                if excl {
                    opts.push("excl".to_string());
                }
                opts.push("ro".to_string());
                let data = opts.join(",");
                if let Err(err) = backend.mount(
                    Some(&source),
                    "/sysroot",
                    Some("cowfs"),
                    mount_flags::MS_RDONLY,
                    Some(&data),
                ) {
                    let errno = os_posix::errno_of(&err);
                    let reason = match errno {
                        Some(Errno::EPROTONOSUPPORT) => {
                            "incompatible os-cowfs format version (EPROTONOSUPPORT); volume preserved untouched (NEVER silently formatted)".to_string()
                        }
                        Some(Errno::EBUSY) => {
                            "root volume locked exclusively by another tab (EBUSY); choose fork, another volume, force-takeover, or recovery shell".to_string()
                        }
                        _ => format!("failed to mount cowfs root at /sysroot: {err}"),
                    };
                    return enter_recovery_outcome(backend, reason, errno);
                }
                let info = if let Ok(existing) = backend.read_file(MOUNTED_ROOT_PATH)
                    && let Ok(parsed) = serde_json::from_str::<MountedRootInfo>(&existing)
                {
                    if let (Some(fork_uuid), Some(_parent)) =
                        (&parsed.volume_uuid, &parsed.forked_from)
                    {
                        let short: String = fork_uuid.chars().take(12).collect();
                        backend.log(&format!(
                            "os: root volume busy; booted O(1) fork {short} (pruned on clean shutdown if unmodified)"
                        ));
                    }
                    parsed
                } else {
                    MountedRootInfo {
                        fstype: "cowfs".into(),
                        volume_uuid: volume_uuid.clone(),
                        forked_from: None,
                        base_epoch: 0,
                        ephemeral_if_unmodified: false,
                        writer_mode: if excl {
                            "exclusive".into()
                        } else {
                            "fork_on_busy".into()
                        },
                        first_boot_seeded: volume_uuid.is_none(),
                        mounted_at: 0,
                    }
                };
                if subvol == "@"
                    && !volatile_mode
                    && !sysroot_fstab_overrides_target(backend, "/home")
                {
                    let home_source = info
                        .volume_uuid
                        .as_deref()
                        .map(|u| format!("volume:{u}"))
                        .unwrap_or(source);
                    if let Err(err) =
                        probe_mount_home_subvol(backend, &home_source, 0, "subvol=@home")
                    {
                        let errno = os_posix::errno_of(&err);
                        return enter_recovery_outcome(
                            backend,
                            format!("failed to mount @home subvolume at /sysroot/home: {err}"),
                            errno,
                        );
                    }
                }
                info
            }
            RootTarget::Ephemeral => {
                // `R2-H10`: Mount `--root ephemeral` strictly RO (`MS_RDONLY`) unless
                // `systemd.volatile=yes` is explicitly active (and not overridden by `ro`)!
                let read_only = !volatile_mode || cmdline_has_flag(cmdline, "ro");
                let flags = if read_only { mount_flags::MS_RDONLY } else { 0 };
                if let Err(err) = backend.mount(
                    Some("ephemeral"),
                    "/sysroot",
                    Some("tmpfs"),
                    flags,
                    Some("mode=0755"),
                ) {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!("failed to mount ephemeral tmpfs root at /sysroot: {err}"),
                        errno,
                    );
                }
                MountedRootInfo {
                    fstype: "tmpfs".into(),
                    volume_uuid: None,
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: true,
                    writer_mode: "ephemeral".into(),
                    first_boot_seeded: true,
                    mounted_at: 0,
                }
            }
            RootTarget::CloudFs {
                org_slug,
                namespace_slug,
                slug,
                read_only,
            } => {
                let src = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                if let Err(err) = backend.mount(
                    Some(&src),
                    "/sysroot",
                    Some("cloud"),
                    mount_flags::MS_RDONLY,
                    None,
                ) {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!("cloud root mount {src} failed: {err}"),
                        errno,
                    );
                }
                let _ = read_only;
                MountedRootInfo {
                    fstype: "cloudfs".into(),
                    volume_uuid: Some(src),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    writer_mode: "ro".into(),
                    first_boot_seeded: false,
                    mounted_at: 0,
                }
            }
            RootTarget::RemoteCowfs {
                org_slug,
                namespace_slug,
                slug,
                subvol,
                read_only,
                public_unencrypted,
            } => {
                if public_unencrypted && !read_only {
                    return enter_recovery_outcome(
                        backend,
                        format!(
                            "remote cowfs root sr:{org_slug}:{namespace_slug}:{slug} cannot mount public_unencrypted read-write"
                        ),
                        Some(Errno::EACCES),
                    );
                }
                let vol_id = format!("sr_{org_slug}_{namespace_slug}_{slug}");
                let src = format!("remote:volume:{vol_id}");
                let mut opts = vec![
                    format!("subvol={subvol}"),
                    "remote".to_string(),
                    format!("tenant=org-{org_slug}"),
                    "ro".to_string(),
                ];
                if public_unencrypted {
                    opts.push("public_unencrypted".to_string());
                }
                let data = opts.join(",");
                if let Err(err) = backend.mount(
                    Some(&src),
                    "/sysroot",
                    Some("cowfs"),
                    mount_flags::MS_RDONLY,
                    Some(&data),
                ) {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!("remote cowfs root mount {src} failed: {err}"),
                        errno,
                    );
                }
                MountedRootInfo {
                    fstype: "remote-cowfs".into(),
                    volume_uuid: Some(format!("sr:{org_slug}:{namespace_slug}:{slug}")),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    writer_mode: "ro".into(),
                    first_boot_seeded: false,
                    mounted_at: 0,
                }
            }
            RootTarget::Oci {
                org_slug,
                namespace_slug,
                slug,
                subvol,
                ..
            } => {
                let src = format!("oci:sr:{org_slug}:{namespace_slug}:{slug}");
                let data = format!("subvol={subvol},ro");
                if let Err(err) = backend.mount(
                    Some(&src),
                    "/sysroot",
                    Some("cowfs"),
                    mount_flags::MS_RDONLY,
                    Some(&data),
                ) {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!("oci root mount {src} failed: {err}"),
                        errno,
                    );
                }
                MountedRootInfo {
                    fstype: "oci-cowfs".into(),
                    volume_uuid: Some(format!("sr:{org_slug}:{namespace_slug}:{slug}")),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    writer_mode: "ro".into(),
                    first_boot_seeded: false,
                    mounted_at: 0,
                }
            }
        }
    } else {
        match &profile.root {
            RootSpec::CowFs {
                volume_uuid,
                writer_mode,
            } => {
                // Existing volume: ALWAYS run pre-mount `cowfsck` before mounting rw!
                if let Some(uuid) = volume_uuid
                    && let Some(recovery) = verify_volume_with_cowfsck(backend, uuid)?
                {
                    return Ok(recovery);
                }

                let source = match volume_uuid {
                    Some(uuid) => format!("volume:{uuid}"),
                    None => "/dev/vd0".to_string(),
                };
                let mode_opt = match writer_mode {
                    BootWriterMode::Exclusive => "subvol=@,excl,ro",
                    BootWriterMode::ForkOnBusy => "subvol=@,ro",
                };
                if let Err(err) = backend.mount(
                    Some(&source),
                    "/sysroot",
                    Some("cowfs"),
                    mount_flags::MS_RDONLY,
                    Some(mode_opt),
                ) {
                    let errno = os_posix::errno_of(&err);
                    let reason = match errno {
                        Some(Errno::EPROTONOSUPPORT) => {
                            "incompatible os-cowfs format version (EPROTONOSUPPORT); volume preserved untouched (NEVER silently formatted)".to_string()
                        }
                        Some(Errno::EBUSY) => {
                            "root volume locked exclusively by another tab (EBUSY); choose fork, another volume, force-takeover, or recovery shell".to_string()
                        }
                        _ => format!("failed to mount cowfs root at /sysroot: {err}"),
                    };
                    return enter_recovery_outcome(backend, reason, errno);
                }

                let info = if let Ok(existing) = backend.read_file(MOUNTED_ROOT_PATH)
                    && let Ok(parsed) = serde_json::from_str::<MountedRootInfo>(&existing)
                {
                    if let (Some(fork_uuid), Some(_parent)) =
                        (&parsed.volume_uuid, &parsed.forked_from)
                    {
                        let short: String = fork_uuid.chars().take(12).collect();
                        backend.log(&format!(
                            "os: root volume busy; booted O(1) fork {short} (pruned on clean shutdown if unmodified)"
                        ));
                    }
                    parsed
                } else {
                    MountedRootInfo {
                        fstype: "cowfs".into(),
                        volume_uuid: volume_uuid.clone(),
                        forked_from: None,
                        base_epoch: 0,
                        ephemeral_if_unmodified: false,
                        writer_mode: match writer_mode {
                            BootWriterMode::ForkOnBusy => "fork_on_busy".into(),
                            BootWriterMode::Exclusive => "exclusive".into(),
                        },
                        first_boot_seeded: volume_uuid.is_none(),
                        mounted_at: 0,
                    }
                };

                if !volatile_mode && !sysroot_fstab_overrides_target(backend, "/home") {
                    let home_source = info
                        .volume_uuid
                        .as_deref()
                        .map(|u| format!("volume:{u}"))
                        .unwrap_or(source);
                    if let Err(err) =
                        probe_mount_home_subvol(backend, &home_source, 0, "subvol=@home")
                    {
                        let errno = os_posix::errno_of(&err);
                        return enter_recovery_outcome(
                            backend,
                            format!("failed to mount @home subvolume at /sysroot/home: {err}"),
                            errno,
                        );
                    }
                }
                info
            }
            RootSpec::Snapshot {
                volume_uuid,
                snapshot,
            } => {
                if volume_uuid.is_empty()
                    || snapshot.is_empty()
                    || volume_uuid.contains('/')
                    || volume_uuid.contains('\0')
                    || snapshot.contains('/')
                    || snapshot.contains('\0')
                    || snapshot.contains('@')
                {
                    return enter_recovery_outcome(
                        backend,
                        "invalid snapshot root specification in boot profile".to_string(),
                        Some(Errno::EINVAL),
                    );
                }
                if let Some(recovery) = verify_volume_with_cowfsck(backend, volume_uuid)? {
                    return Ok(recovery);
                }
                let source = format!("snapshot:{volume_uuid}@{snapshot}");
                if let Err(err) = backend.mount(
                    Some(&source),
                    "/sysroot",
                    Some("cowfs"),
                    mount_flags::MS_RDONLY,
                    Some("subvol=@,ro"),
                ) {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!("failed to mount snapshot root {source} at /sysroot: {err}"),
                        errno,
                    );
                }
                if !volatile_mode
                    && !sysroot_fstab_overrides_target(backend, "/home")
                    && let Err(err) = probe_mount_home_subvol(
                        backend,
                        &source,
                        mount_flags::MS_RDONLY,
                        "subvol=@home,ro",
                    )
                {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!(
                            "failed to mount snapshot @home subvolume {source} at /sysroot/home: {err}"
                        ),
                        errno,
                    );
                }
                if let Ok(existing) = backend.read_file(MOUNTED_ROOT_PATH)
                    && let Ok(parsed) = serde_json::from_str::<MountedRootInfo>(&existing)
                {
                    parsed
                } else {
                    MountedRootInfo {
                        fstype: "cowfs".into(),
                        volume_uuid: Some(volume_uuid.clone()),
                        forked_from: Some(format!("{volume_uuid}@{snapshot}")),
                        base_epoch: 0,
                        ephemeral_if_unmodified: false,
                        writer_mode: "snapshot_ro".into(),
                        first_boot_seeded: false,
                        mounted_at: 0,
                    }
                }
            }
            RootSpec::Ephemeral => {
                // `R2-H10`: Mount `--root ephemeral` strictly RO (`MS_RDONLY`) unless
                // `systemd.volatile=yes` is explicitly active!
                let flags = if volatile_mode {
                    0
                } else {
                    mount_flags::MS_RDONLY
                };
                if let Err(err) = backend.mount(
                    Some("ephemeral"),
                    "/sysroot",
                    Some("tmpfs"),
                    flags,
                    Some("mode=0755"),
                ) {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!("failed to mount ephemeral tmpfs root at /sysroot: {err}"),
                        errno,
                    );
                }
                if let Ok(existing) = backend.read_file(MOUNTED_ROOT_PATH)
                    && let Ok(parsed) = serde_json::from_str::<MountedRootInfo>(&existing)
                {
                    parsed
                } else {
                    MountedRootInfo {
                        fstype: "tmpfs".into(),
                        volume_uuid: None,
                        forked_from: None,
                        base_epoch: 0,
                        ephemeral_if_unmodified: true,
                        writer_mode: "ephemeral".into(),
                        first_boot_seeded: true,
                        mounted_at: 0,
                    }
                }
            }
            RootSpec::CloudOptIn { subpath } => {
                let src = subpath.as_deref().unwrap_or("cloud");
                if let Err(err) = backend.mount(
                    Some(src),
                    "/sysroot",
                    Some("cloud"),
                    mount_flags::MS_RDONLY,
                    None,
                ) {
                    let errno = os_posix::errno_of(&err);
                    return enter_recovery_outcome(
                        backend,
                        format!("opt-in cloud root mount failed: {err}"),
                        errno,
                    );
                }
                MountedRootInfo {
                    fstype: "cloud".into(),
                    volume_uuid: None,
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    writer_mode: "ro".into(),
                    first_boot_seeded: false,
                    mounted_at: 0,
                }
            }
        }
    };

    // Step 3: Record `/run/os/root` (`0444`), stage Stage 1 `/.extra/` into `/sysroot/.extra/`,
    // and mount `/sysroot/etc` `OverlayFs` (base + verified early `confext` layers; ephemeral
    // `tmpfs` upper strictly when `volatile_mode == true`) BEFORE reading `/sysroot/etc/fstab`
    // or unlocking `/sysroot/etc/crypttab` (Phase 4 #135).
    let root_json = serde_json::to_string_pretty(&root_info).map_err(io::Error::other)?;
    backend.write_file(MOUNTED_ROOT_PATH, &root_json, 0o444)?;

    if let Err((reason, errno)) = stage_extra_into_sysroot(backend) {
        return enter_recovery_outcome(backend, reason, errno);
    }
    if let Err((reason, errno)) = mount_sysroot_etc_overlay(backend, volatile_mode) {
        return enter_recovery_outcome(backend, reason, errno);
    }

    // Honor BLS/fstab `/usr` DDI policy (never unconditionally overwriting `/sysroot/usr` when
    // `os.usr=none`), and mount `/sysroot/tmp`.

    let sysroot_fstab_path = format!("/sysroot{FSTAB_PATH}");
    let sysroot_fstab = match backend.read_file(&sysroot_fstab_path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            return enter_recovery_outcome(
                backend,
                format!("failed to read {sysroot_fstab_path}: {err}"),
                errno,
            );
        }
    };
    let usr_mount_spec: Option<String> = match bls_cmdline.as_deref() {
        Some(cmdline) => parse_usr_image_spec(cmdline, sysroot_fstab.as_deref()),
        None => match sysroot_fstab.as_deref() {
            Some(fstab) => parse_usr_image_spec("", Some(fstab)),
            None => Some("release-v2".to_string()),
        },
    };
    if let Some(usr_spec) = usr_mount_spec
        && let Err(err) = backend.mount(
            Some(&usr_spec),
            "/sysroot/usr",
            Some("image"),
            mount_flags::MS_RDONLY | mount_flags::MS_NODEV,
            None,
        )
    {
        let errno = os_posix::errno_of(&err);
        return enter_recovery_outcome(
            backend,
            format!("failed to mount Stage 2 /sysroot/usr ({usr_spec}): {err}"),
            errno,
        );
    }
    if let Err(err) = backend.mount(
        Some("tmpfs"),
        "/sysroot/tmp",
        Some("tmpfs"),
        mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
        Some("mode=1777"),
    ) {
        let errno = os_posix::errno_of(&err);
        return enter_recovery_outcome(
            backend,
            format!("failed to mount Stage 2 /sysroot/tmp: {err}"),
            errno,
        );
    }

    // Move or mount the verified Stage 1 ESP onto `/sysroot/boot` so Stage 2 `bootctl`,
    // `BOOT_IOC_BLESS`, and `/etc/fstab` see the exact live ESP (whether FAT32 `vfat` on a GPT
    // disk image or independent `os-cowfs` ESP, `BOOT-R3-P1-03`).
    // Under `systemd.volatile=yes`, enforce strictly read-only `/boot` (`H4`).
    if backend.list_dir(BOOT_ENTRIES_DIR).is_ok() {
        let moved = backend
            .mount(
                Some(abi::boot::BOOT_DIR),
                "/sysroot/boot",
                None,
                mount_flags::MS_MOVE,
                None,
            )
            .is_ok();
        if !moved {
            let esp_source = format!("volume:{ESP_VOLUME_ID}");
            let esp_flags = if volatile_mode {
                mount_flags::MS_RDONLY
            } else {
                0
            };
            let esp_data = volatile_mode.then_some("ro");
            let _ = backend.mount(
                Some(&esp_source),
                "/sysroot/boot",
                Some("cowfs"),
                esp_flags,
                esp_data,
            );
        }
    }

    // Stage 1 may already have unlocked only the root. cryptsetup checks the live
    // registry for each entry and publishes the complete set, including rd.luks.
    let mut opened_here = Vec::new();
    let sysroot_crypttab_path = format!("/sysroot{CRYPTTAB_PATH}");
    match backend.read_file(&sysroot_crypttab_path) {
        Ok(text) => {
            let entries = match abi::boot::parse_crypttab_strict(&text) {
                Ok(entries) => entries,
                Err(err) => {
                    return enter_recovery_outcome(
                        backend,
                        format!("invalid crypttab: {err}"),
                        Some(Errno::EINVAL),
                    );
                }
            };
            if entries.iter().any(|e| !e.parsed_options().noauto) {
                let previous = match backend.list_dir(abi::boot::DEV_MAPPER_DIR) {
                    Ok(names) => names,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
                    Err(e) => {
                        return enter_recovery_outcome(
                            backend,
                            format!("cannot enumerate active mappers: {e}"),
                            os_posix::errno_of(&e),
                        );
                    }
                };
                match backend.run_cryptsetup_unlock_all(&sysroot_crypttab_path, "/sysroot") {
                    Ok(0) => {
                        opened_here = entries
                            .into_iter()
                            .filter(|e| !e.parsed_options().noauto && !previous.contains(&e.name))
                            .map(|e| e.name)
                            .collect();
                    }
                    Ok(code) => {
                        return enter_recovery_outcome(
                            backend,
                            format!(
                                "Stage 1 /etc/crypttab auto-unlock failed (exit {code}); rolled back partial mappings"
                            ),
                            Some(Errno::EACCES),
                        );
                    }
                    Err(err) => {
                        let errno = os_posix::errno_of(&err);
                        return enter_recovery_outcome(
                            backend,
                            format!("Stage 1 /etc/crypttab auto-unlock error: {err}"),
                            errno,
                        );
                    }
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            let errno = os_posix::errno_of(&err);
            return enter_recovery_outcome(
                backend,
                format!("failed to read {sysroot_crypttab_path}: {err}"),
                errno,
            );
        }
    }

    // Step 4: Transfer PID 1 to Stage 2 via `switch_root` using the selected `init=` target.
    if let Err(err) = backend.exec_switch_root("/sysroot", &stage2_init_path) {
        if !opened_here.is_empty()
            && let Ok(raw) = backend.read_file(CRYPTTAB_STATUS_PATH)
            && let Ok(map) =
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&raw)
        {
            for name in opened_here
                .iter()
                .rev()
                .filter(|name| map.contains_key(*name))
            {
                let _ = backend.run_cryptsetup_close(name);
            }
        }
        let errno = os_posix::errno_of(&err);
        return enter_recovery_outcome(backend, format!("switch_root failed: {err}"), errno);
    }

    Ok(EarlyBootOutcome::SwitchedToStage2 {
        init: stage2_init_path,
    })
}

fn main() {
    let mut backend = OsEarlyInitBackend;
    if let Err(error) = run_early_init(&mut backend) {
        eprintln!("early_init: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MockEarlyInit {
        pid: u32,
        files: BTreeMap<String, String>,
        cowfsck_code: i32,
        cowfsck_targets: Vec<String>,
        cryptsetup_code: i32,
        cryptsetup_calls: Vec<(String, String)>,
        cryptsetup_closed: Vec<String>,
        cryptsetup_status_on_ok: Option<String>,
        mount_fail_errno: Option<Errno>,
        home_subvol_errno: Option<Errno>,
        fail_switch_root: bool,
        fail_recovery_exec: bool,
        mounts: Vec<(String, String, u64, Option<String>)>,
        logs: Vec<String>,
        switched: Option<(String, String)>,
        recovered: Option<String>,
    }

    impl MockEarlyInit {
        fn new(profile: &BootProfile) -> Self {
            let mut files = BTreeMap::new();
            files.insert(
                BOOT_PROFILE_PATH.into(),
                serde_json::to_string(profile).unwrap(),
            );
            Self {
                pid: 1,
                files,
                cowfsck_code: 0,
                cowfsck_targets: Vec::new(),
                cryptsetup_code: 0,
                cryptsetup_calls: Vec::new(),
                cryptsetup_closed: Vec::new(),
                cryptsetup_status_on_ok: None,
                mount_fail_errno: None,
                home_subvol_errno: Some(Errno::ENOENT),
                fail_switch_root: false,
                fail_recovery_exec: false,
                mounts: Vec::new(),
                logs: Vec::new(),
                switched: None,
                recovered: None,
            }
        }
    }

    impl EarlyInitBackend for MockEarlyInit {
        fn getpid(&self) -> io::Result<u32> {
            Ok(self.pid)
        }
        fn read_file(&self, path: &str) -> io::Result<String> {
            self.files
                .get(path)
                .cloned()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, path))
        }
        fn list_dir(&self, path: &str) -> io::Result<Vec<String>> {
            let prefix = format!("{}/", path.trim_end_matches('/'));
            let mut out = Vec::new();
            for key in self.files.keys() {
                if let Some(rest) = key.strip_prefix(&prefix) {
                    let child = rest.split('/').next().unwrap_or(rest);
                    if !child.is_empty() && !out.iter().any(|existing| existing == child) {
                        out.push(child.to_string());
                    }
                }
            }
            if out.is_empty() {
                Err(io::Error::new(io::ErrorKind::NotFound, path))
            } else {
                Ok(out)
            }
        }
        fn write_file(&mut self, path: &str, content: &str, _mode: u32) -> io::Result<()> {
            self.files.insert(path.to_string(), content.to_string());
            Ok(())
        }
        fn run_cowfsck(&mut self, target: &str) -> io::Result<i32> {
            self.cowfsck_targets.push(target.to_string());
            Ok(self.cowfsck_code)
        }
        fn run_cryptsetup_unlock_all(&mut self, crypttab_path: &str, prefix: &str) -> io::Result<i32> {
            self.cryptsetup_calls
                .push((crypttab_path.to_string(), prefix.to_string()));
            if self.cryptsetup_code == 0
                && let Some(ref status_json) = self.cryptsetup_status_on_ok
            {
                self.files
                    .insert(CRYPTTAB_STATUS_PATH.to_string(), status_json.clone());
            }
            Ok(self.cryptsetup_code)
        }
        fn run_cryptsetup_close(&mut self, name: &str) -> io::Result<i32> {
            self.cryptsetup_closed.push(name.to_string());
            Ok(0)
        }
        fn mount(
            &mut self,
            source: Option<&str>,
            target: &str,
            fstype: Option<&str>,
            flags: u64,
            data: Option<&str>,
        ) -> io::Result<()> {
            if target == "/sysroot"
                && let Some(errno) = self.mount_fail_errno
            {
                return Err(io::Error::other(os_posix::OsCallError(abi::Error::new(
                    errno,
                ))));
            }
            if target == "/sysroot/home"
                && let Some(errno) = self.home_subvol_errno
            {
                return Err(io::Error::other(os_posix::OsCallError(abi::Error::new(
                    errno,
                ))));
            }
            self.mounts.push((
                format!("{}:{}", fstype.unwrap_or(""), source.unwrap_or("")),
                target.to_string(),
                flags,
                data.map(str::to_string),
            ));
            Ok(())
        }
        fn log(&mut self, line: &str) {
            self.logs.push(line.to_string());
        }
        fn exec_switch_root(&mut self, newroot: &str, init: &str) -> io::Result<()> {
            if self.fail_switch_root {
                return Err(io::Error::other(os_posix::OsCallError(abi::Error::new(
                    Errno::ENOEXEC,
                ))));
            }
            self.switched = Some((newroot.to_string(), init.to_string()));
            Ok(())
        }
        fn enter_recovery(&mut self, reason: &str) -> io::Result<()> {
            self.recovered = Some(reason.to_string());
            if self.fail_recovery_exec {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no /bin/sh"));
            }
            Ok(())
        }
    }

    #[test]
    fn early_init_mounts_sysroot_usr_tmp_and_switches_root() {
        let profile = BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-main".into()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            ..BootProfile::default()
        };
        let mut mock = MockEarlyInit::new(&profile);
        let outcome = run_early_init(&mut mock).unwrap();
        assert_eq!(
            outcome,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        assert_eq!(
            mock.switched,
            Some(("/sysroot".into(), "/usr/bin/init".into()))
        );
        assert_eq!(mock.mounts.len(), 4);
        assert_eq!(mock.mounts[0].1, "/sysroot");
        assert_eq!(mock.mounts[0].2, mount_flags::MS_RDONLY);
        assert_eq!(mock.mounts[0].3.as_deref(), Some("subvol=@,ro"));
        assert_eq!(mock.mounts[1].0, "overlay:overlay");
        assert_eq!(mock.mounts[1].1, "/sysroot/etc");
        assert_eq!(
            mock.mounts[1].2,
            mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC
        );
        assert_eq!(mock.mounts[1].3.as_deref(), Some("lowerdir=/sysroot/etc"));
        assert_eq!(mock.mounts[2].1, "/sysroot/usr");
        assert_eq!(
            mock.mounts[2].2,
            mount_flags::MS_RDONLY | mount_flags::MS_NODEV
        );
        assert_eq!(mock.mounts[3].1, "/sysroot/tmp");
        assert_eq!(mock.mounts[3].3.as_deref(), Some("mode=1777"));
        assert_eq!(BootProfile::default().default_user, "root");
        assert!(mock.files.contains_key(MOUNTED_ROOT_PATH));
    }

    #[test]
    fn early_init_enters_recovery_on_eprotonosupport_corrupt_cowfsck_and_exclusive_ebusy() {
        // 1. Corrupt cowfsck (exit 4) -> recovery, NEVER mounts /sysroot!
        let profile = BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-corrupt".into()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            ..BootProfile::default()
        };
        let mut m1 = MockEarlyInit::new(&profile);
        m1.cowfsck_code = 4;
        let out1 = run_early_init(&mut m1).unwrap();
        assert!(matches!(
            out1,
            EarlyBootOutcome::Recovery {
                errno: Some(Errno::EIO),
                ..
            }
        ));
        assert!(m1.mounts.is_empty());
        assert!(m1.switched.is_none());

        // 2. EPROTONOSUPPORT on mount -> recovery without formatting!
        let mut m2 = MockEarlyInit::new(&profile);
        m2.mount_fail_errno = Some(Errno::EPROTONOSUPPORT);
        let out2 = run_early_init(&mut m2).unwrap();
        assert!(matches!(
            out2,
            EarlyBootOutcome::Recovery {
                errno: Some(Errno::EPROTONOSUPPORT),
                ..
            }
        ));
        assert!(m2.recovered.unwrap().contains("EPROTONOSUPPORT"));

        // 3. Exclusive EBUSY -> recovery chooser!
        let excl_profile = BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-busy".into()),
                writer_mode: BootWriterMode::Exclusive,
            },
            ..BootProfile::default()
        };
        let mut m3 = MockEarlyInit::new(&excl_profile);
        m3.mount_fail_errno = Some(Errno::EBUSY);
        let out3 = run_early_init(&mut m3).unwrap();
        assert!(matches!(
            out3,
            EarlyBootOutcome::Recovery {
                errno: Some(Errno::EBUSY),
                ..
            }
        ));
        assert!(m3.recovered.unwrap().contains("EBUSY"));
    }

    #[test]
    fn early_init_round_trips_boot_stage_mounted_root_json_and_emits_fork_banner() {
        let profile = BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-parent-primary".into()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            ..BootProfile::default()
        };
        let mut mock = MockEarlyInit::new(&profile);
        // Exact wire format emitted by `os_client_kernel::boot_stage::MountedRootInfo` (includes
        // `fstype: "cowfs"`, `mounted_at`, and non-ASCII UTF-8 safety test in `volume_uuid`).
        let boot_stage_json = r#"{
  "fstype": "cowfs",
  "volume_uuid": "vol-førk-9876543210",
  "forked_from": "vol-parent-primary",
  "base_epoch": 7,
  "ephemeral_if_unmodified": true,
  "first_boot_seeded": false,
  "writer_mode": "fork_on_busy",
  "mounted_at": 1735001234
}"#;
        mock.files
            .insert(MOUNTED_ROOT_PATH.into(), boot_stage_json.into());

        let outcome = run_early_init(&mut mock).unwrap();
        assert_eq!(
            outcome,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );

        let persisted: MountedRootInfo =
            serde_json::from_str(mock.files.get(MOUNTED_ROOT_PATH).unwrap()).unwrap();
        assert_eq!(persisted.fstype, "cowfs");
        assert_eq!(
            persisted.volume_uuid.as_deref(),
            Some("vol-førk-9876543210")
        );
        assert_eq!(persisted.forked_from.as_deref(), Some("vol-parent-primary"));
        assert_eq!(persisted.base_epoch, 7);
        assert!(persisted.ephemeral_if_unmodified);
        assert!(!persisted.first_boot_seeded);
        assert_eq!(persisted.writer_mode, "fork_on_busy");
        assert_eq!(persisted.mounted_at, 1_735_001_234);

        assert!(
            mock.logs
                .iter()
                .any(|l| l.contains("booted O(1) fork vol-førk-987")
                    && l.contains("pruned on clean shutdown if unmodified")),
            "expected O(1) fork banner in logs: {:?}",
            mock.logs
        );
    }

    #[test]
    fn early_init_mounts_at_home_subvolume_when_present_and_recovers_on_home_io_error() {
        let profile = BootProfile {
            root: RootSpec::CowFs {
                volume_uuid: Some("vol-with-home".into()),
                writer_mode: BootWriterMode::ForkOnBusy,
            },
            ..BootProfile::default()
        };
        let mut mock = MockEarlyInit::new(&profile);
        mock.home_subvol_errno = None; // `@home` exists!
        let outcome = run_early_init(&mut mock).unwrap();
        assert_eq!(
            outcome,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        assert_eq!(mock.mounts.len(), 5);
        assert_eq!(mock.mounts[0].1, "/sysroot");
        assert_eq!(mock.mounts[0].2, mount_flags::MS_RDONLY);
        assert_eq!(mock.mounts[0].3.as_deref(), Some("subvol=@,ro"));
        assert_eq!(mock.mounts[1].0, "cowfs:volume:vol-with-home");
        assert_eq!(mock.mounts[1].1, "/sysroot/home");
        assert_eq!(mock.mounts[1].3.as_deref(), Some("subvol=@home"));
        assert_eq!(mock.mounts[2].1, "/sysroot/etc");
        assert_eq!(mock.mounts[3].1, "/sysroot/usr");
        assert_eq!(mock.mounts[4].1, "/sysroot/tmp");

        // EOPNOTSUPP on `@home` is ignored cleanly (volume without `@home`).
        let mut no_home = MockEarlyInit::new(&profile);
        no_home.home_subvol_errno = Some(Errno::EOPNOTSUPP);
        assert_eq!(
            run_early_init(&mut no_home).unwrap(),
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        assert_eq!(no_home.mounts.len(), 4);

        // Real EIO on `@home` enters Stage 1 recovery instead of exposing underlying `/home`.
        let mut io_err = MockEarlyInit::new(&profile);
        io_err.home_subvol_errno = Some(Errno::EIO);
        assert!(matches!(
            run_early_init(&mut io_err).unwrap(),
            EarlyBootOutcome::Recovery {
                errno: Some(Errno::EIO),
                ..
            }
        ));
        assert!(io_err.switched.is_none());
    }

    #[test]
    fn early_init_supports_snapshot_and_ephemeral_root_specs() {
        // 1. Snapshot root (rejects retired legacy `snapshot_name` key).
        let snap_json = r#"{
            "version": 1,
            "root": { "snapshot": { "volume_uuid": "vol-1", "snapshot": "snap-good" } },
            "default_user": "root",
            "generation": null,
            "recovery": false
        }"#;
        let snap_profile: BootProfile = serde_json::from_str(snap_json).unwrap();
        assert!(
            serde_json::from_str::<BootProfile>(
                r#"{
                    "version": 1,
                    "root": { "snapshot": { "volume_uuid": "vol-1", "snapshot_name": "snap-good" } },
                    "default_user": "root",
                    "generation": null,
                    "recovery": false
                }"#,
            )
            .is_err(),
            "legacy snapshot_name alias must be rejected"
        );

        let mut snap_mock = MockEarlyInit::new(&snap_profile);
        snap_mock.home_subvol_errno = None;
        let out = run_early_init(&mut snap_mock).unwrap();
        assert_eq!(
            out,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        assert_eq!(snap_mock.cowfsck_targets, vec!["volume:vol-1"]);
        assert_eq!(snap_mock.mounts[0].0, "cowfs:snapshot:vol-1@snap-good");
        assert_eq!(snap_mock.mounts[0].1, "/sysroot");
        assert_eq!(snap_mock.mounts[0].2, mount_flags::MS_RDONLY);
        assert_eq!(snap_mock.mounts[0].3.as_deref(), Some("subvol=@,ro"));
        assert_eq!(snap_mock.mounts[1].0, "cowfs:snapshot:vol-1@snap-good");
        assert_eq!(snap_mock.mounts[1].1, "/sysroot/home");
        assert_eq!(snap_mock.mounts[1].2, mount_flags::MS_RDONLY);
        assert_eq!(snap_mock.mounts[1].3.as_deref(), Some("subvol=@home,ro"));

        // 2. Ephemeral root (deserializes `"ephemeral"`, skips cowfsck, mounts tmpfs at `/sysroot`).
        let eph_profile: BootProfile = serde_json::from_str(
            r#"{
                "version": 1,
                "root": "ephemeral",
                "default_user": "root",
                "generation": null,
                "recovery": false
            }"#,
        )
        .unwrap();
        assert_eq!(eph_profile.root, RootSpec::Ephemeral);
        let mut eph_mock = MockEarlyInit::new(&eph_profile);
        let out = run_early_init(&mut eph_mock).unwrap();
        assert_eq!(
            out,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        assert!(eph_mock.cowfsck_targets.is_empty());
        assert_eq!(eph_mock.mounts[0].0, "tmpfs:ephemeral");
        assert_eq!(eph_mock.mounts[0].1, "/sysroot");
        assert_eq!(
            eph_mock.mounts[0].2,
            mount_flags::MS_RDONLY,
            "non-volatile ephemeral root must mount strictly RO (R2-H10)"
        );
        assert_eq!(eph_mock.mounts[1].1, "/sysroot/etc");
        assert_eq!(eph_mock.mounts[2].1, "/sysroot/usr");
        assert_eq!(eph_mock.mounts[3].1, "/sysroot/tmp");
        let root_info: MountedRootInfo =
            serde_json::from_str(eph_mock.files.get(MOUNTED_ROOT_PATH).unwrap()).unwrap();
        assert_eq!(root_info.fstype, "tmpfs");
        assert!(root_info.ephemeral_if_unmodified);
    }

    #[test]
    fn early_init_executes_selected_bls_boot_plan_honoring_rootflags_os_usr_none_and_init() {
        let mut mock = MockEarlyInit::new(&BootProfile::default());
        mock.files.insert(
            BOOT_LOADER_CONF.into(),
            "default os-local.conf\ntimeout 3\n".into(),
        );
        mock.files.insert(BOOT_ONESHOT_PATH.into(), "os-custom.conf\n".into());
        mock.files.insert(
            format!("{BOOT_ENTRIES_DIR}/os-local.conf"),
            "title Default\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID=vol-default rw os.usr=current init=/usr/bin/init\n".into(),
        );
        mock.files.insert(
            format!("{BOOT_ENTRIES_DIR}/os-custom.conf"),
            "title Custom Native\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID=vol-custom rw rootflags=subvol=@work,excl os.usr=none init=/sbin/custom-init\n".into(),
        );
        // Even if `/sysroot/etc/fstab` declares `/usr image`, explicit `os.usr=none` MUST win!
        mock.files.insert(
            format!("/sysroot{FSTAB_PATH}"),
            "os-usr /usr image ro,os.usr=current 0 0\n".into(),
        );

        let outcome = run_early_init(&mut mock).unwrap();
        assert_eq!(
            outcome,
            EarlyBootOutcome::SwitchedToStage2 {
                init: "/sbin/custom-init".into()
            }
        );
        assert_eq!(
            mock.switched,
            Some(("/sysroot".into(), "/sbin/custom-init".into()))
        );
        assert_eq!(mock.cowfsck_targets, vec!["volume:vol-custom"]);
        assert_eq!(mock.mounts.len(), 4);
        assert_eq!(mock.mounts[0].0, "cowfs:volume:vol-custom");
        assert_eq!(mock.mounts[0].1, "/sysroot");
        assert_eq!(mock.mounts[0].2, mount_flags::MS_RDONLY);
        assert_eq!(mock.mounts[0].3.as_deref(), Some("subvol=@work,excl,ro"));
        assert_eq!(mock.mounts[1].1, "/sysroot/etc");
        // `/sysroot/usr` MUST NOT be mounted when `os.usr=none`!
        assert!(!mock.mounts.iter().any(|m| m.1 == "/sysroot/usr"));
        assert_eq!(mock.mounts[2].1, "/sysroot/tmp");
        assert_eq!(mock.mounts[3].0, ":/boot");
        assert_eq!(mock.mounts[3].2, mount_flags::MS_MOVE);
        assert_eq!(mock.mounts[3].3, None);
        assert_eq!(mock.mounts[3].1, "/sysroot/boot");
    }

    #[test]
    fn early_init_runs_stage1_crypttab_unlock_all_and_rolls_back_on_failure() {
        // 1. Non-zero `cryptsetup unlock-all` fails closed into Stage 1 recovery before switch_root.
        let mut fail_mock = MockEarlyInit::new(&BootProfile::default());
        fail_mock.files.insert(
            format!("/sysroot{CRYPTTAB_PATH}"),
            "vault /var/vault.img /etc/cryptsetup-keys.d/vault.key luks\n".into(),
        );
        fail_mock.cryptsetup_code = 1;
        let out = run_early_init(&mut fail_mock).unwrap();
        assert!(matches!(out, EarlyBootOutcome::Recovery { .. }));
        assert_eq!(
            fail_mock.cryptsetup_calls,
            vec![(format!("/sysroot{CRYPTTAB_PATH}"), "/sysroot".to_string())]
        );
        assert!(fail_mock.switched.is_none());

        // 2. When `cryptsetup unlock-all` succeeds and `switch_root` subsequently fails,
        //    Stage 1 closes the mappers it opened in reverse order before entering recovery.
        let mut rollback_mock = MockEarlyInit::new(&BootProfile::default());
        rollback_mock.files.insert(
            format!("/sysroot{CRYPTTAB_PATH}"),
            "a_vault /var/a.img /etc/cryptsetup-keys.d/a.key luks\nb_vault /var/b.img /etc/cryptsetup-keys.d/b.key luks\n".into(),
        );
        rollback_mock
            .files
            .insert("/dev/mapper/cryptroot".into(), String::new());
        rollback_mock
            .files
            .insert(CRYPTTAB_STATUS_PATH.into(), r#"{"cryptroot":{}}"#.into());
        rollback_mock
            .files
            .get_mut(&format!("/sysroot{CRYPTTAB_PATH}"))
            .unwrap()
            .push_str("cryptroot /dev/vd0p2 none luks\n");
        rollback_mock.cryptsetup_status_on_ok =
            Some(r#"{"cryptroot":{},"a_vault":{"active":true},"b_vault":{"active":true}}"#.into());
        rollback_mock.fail_switch_root = true;
        let out = run_early_init(&mut rollback_mock).unwrap();
        assert!(matches!(out, EarlyBootOutcome::Recovery { .. }));
        assert_eq!(
            rollback_mock.cryptsetup_closed,
            vec!["b_vault".to_string(), "a_vault".to_string()]
        );
    }

    #[test]
    fn early_init_propagates_failed_recovery_execve_as_err() {
        let profile = BootProfile {
            recovery: true,
            ..BootProfile::default()
        };
        let mut mock = MockEarlyInit::new(&profile);
        mock.fail_recovery_exec = true;
        assert!(run_early_init(&mut mock).is_err());
    }

    #[test]
    fn early_init_stages_extra_and_etc_overlay_before_crypttab_with_volatile_gate() {
        // 1. Default non-volatile boot stages `/.extra` RO and mounts `/sysroot/etc` strictly RO
        //    with early confext lowers BEFORE unlocking `/sysroot/etc/crypttab`.
        let mut mock = MockEarlyInit::new(&BootProfile::default());
        mock.files.insert(
            format!("{STAGE1_EXTRA_DIR}/confext/10-net.confext.raw"),
            "stub".into(),
        );
        mock.files.insert(
            EARLY_CONFEXT_LOWERS_PATH.into(),
            "/run/os/early-confexts/90-override/etc\n/run/os/early-confexts/10-base/etc\n".into(),
        );
        mock.files.insert(
            format!("/sysroot{CRYPTTAB_PATH}"),
            "var_enc /dev/vd1 /etc/cryptsetup-keys.d/var.key luks\n".into(),
        );
        let out = run_early_init(&mut mock).unwrap();
        assert_eq!(
            out,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        let extra_idx = mock
            .mounts
            .iter()
            .position(|m| m.1 == SYSROOT_EXTRA_DIR)
            .expect("/sysroot/.extra staged");
        let etc_idx = mock
            .mounts
            .iter()
            .position(|m| m.1 == "/sysroot/etc")
            .expect("/sysroot/etc overlay mounted");
        assert!(extra_idx < etc_idx);
        assert_eq!(
            mock.mounts[extra_idx].2,
            mount_flags::MS_BIND
                | mount_flags::MS_REC
                | mount_flags::MS_RDONLY
                | mount_flags::MS_NOSUID
                | mount_flags::MS_NODEV
                | mount_flags::MS_NOEXEC
        );
        assert_eq!(
            mock.mounts[etc_idx].3.as_deref(),
            Some(
                "lowerdir=/run/os/early-confexts/90-override/etc:/run/os/early-confexts/10-base/etc:/sysroot/etc"
            )
        );
        assert_ne!(mock.mounts[etc_idx].2 & mount_flags::MS_RDONLY, 0);
        assert_eq!(mock.cryptsetup_calls.len(), 1);

        // 2. `volatile_mode == true` mounts ephemeral tmpfs upperdir+workdir on `/sysroot/etc`.
        let mut vol_mock = MockEarlyInit::new(&BootProfile::default());
        let vol_policy = LockedBootPolicy {
            version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
            qualified_id: "local:os-local.conf".into(),
            source: abi::boot::BlsEntrySource::Local,
            entry_id: "os-local.conf".into(),
            uki_sha384: "aa".repeat(48),
            initrd_sha384: None,
            default_cmdline: Some("root=cowfs:UUID=auto ro systemd.volatile=yes".into()),
            expected_root_sha384: None,
            extra_sidecars: Vec::new(),
            sysext_selectors: Vec::new(),
            confext_selectors: Vec::new(),
            homed_signer_pins: Vec::new(),
            effective_cmdline: "root=cowfs:UUID=auto ro systemd.volatile=yes".into(),
            root_target: RootTarget::CowfsLocal {
                volume_uuid: None,
                subvol: "@".into(),
                read_only: true,
            },
            volatile_mode: true,
            init_path: STAGE2_INIT_PATH.into(),
            locked_at_stage: "stage1".into(),
            attempt_id: None,
        };
        vol_mock.files.insert(
            BOOT_POLICY_PATH.into(),
            serde_json::to_string(&vol_policy).unwrap(),
        );
        let out_vol = run_early_init(&mut vol_mock).unwrap();
        assert_eq!(
            out_vol,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        let tmpfs_idx = vol_mock
            .mounts
            .iter()
            .position(|m| m.0 == "tmpfs:tmpfs" && m.1 == VOLATILE_ETC_DIR)
            .expect("volatile tmpfs mounted");
        let vol_etc_idx = vol_mock
            .mounts
            .iter()
            .position(|m| m.0 == "overlay:overlay" && m.1 == "/sysroot/etc")
            .expect("volatile /sysroot/etc overlay mounted");
        assert!(tmpfs_idx < vol_etc_idx);
        assert_eq!(vol_mock.mounts[tmpfs_idx].3.as_deref(), Some("mode=0700"));
        assert_eq!(vol_mock.mounts[vol_etc_idx].2 & mount_flags::MS_RDONLY, 0);
        assert_eq!(
            vol_mock.mounts[vol_etc_idx].3.as_deref(),
            Some(
                "lowerdir=/sysroot/etc,upperdir=/run/os/etc-volatile/upper,workdir=/run/os/etc-volatile/work"
            )
        );
    }

    #[test]
    fn early_init_volatile_skips_at_home_and_mounts_esp_ro() {
        let mut mock = MockEarlyInit::new(&BootProfile::default());
        mock.home_subvol_errno = Some(Errno::EROFS);
        mock.files.insert(
            format!("{BOOT_ENTRIES_DIR}/os-local.conf"),
            "title Default\nlinux /vmlinuz-os-wasm\noptions root=cowfs:UUID=vol-vol ro systemd.volatile=yes os.usr=current init=/usr/bin/init\n".into(),
        );
        let out = run_early_init(&mut mock).unwrap();
        assert_eq!(
            out,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        assert!(
            !mock.mounts.iter().any(|m| m.1 == "/sysroot/home"),
            "volatile mode must skip persistent @home mount (B7): {:?}",
            mock.mounts
        );
        let esp_m = mock
            .mounts
            .iter()
            .find(|m| m.1 == "/sysroot/boot")
            .expect("ESP mounted at /sysroot/boot");
        // MS_MOVE preserves the already read-only volatile Stage 1 ESP.
        assert_eq!(esp_m.0, ":/boot");
        assert_eq!(esp_m.2, mount_flags::MS_MOVE);
        assert_eq!(esp_m.3, None);
    }

    #[test]
    fn early_init_skips_at_home_when_fstab_overrides_home_and_validates_lower_paths() {
        // 1. Explicit `/home` entry in `/sysroot/etc/fstab` prevents `@home` subvol hijack (H18).
        let mut mock = MockEarlyInit::new(&BootProfile::default());
        mock.home_subvol_errno = None;
        mock.files.insert(
            format!("/sysroot{FSTAB_PATH}"),
            "/dev/mapper/home_enc /home cowfs defaults 0 0\n".into(),
        );
        let out = run_early_init(&mut mock).unwrap();
        assert_eq!(
            out,
            EarlyBootOutcome::SwitchedToStage2 {
                init: STAGE2_INIT_PATH.into()
            }
        );
        assert!(
            !mock.mounts.iter().any(|m| m.1 == "/sysroot/home"),
            "@home must not hijack explicit /etc/fstab /home mount (H18): {:?}",
            mock.mounts
        );

        // 2. Arbitrary or root paths in `/run/os/early-confext-lowers` are rejected (M21).
        assert!(validate_overlay_lower_path("/").is_err());
        assert!(validate_overlay_lower_path("/etc").is_err());
        assert!(validate_overlay_lower_path("/run/os/early-confexts/../etc").is_err());
        assert!(validate_overlay_lower_path("/run/os/early-confexts/").is_err());
        assert_eq!(
            validate_overlay_lower_path("/run/os/early-confexts/10-net/etc").unwrap(),
            "/run/os/early-confexts/10-net/etc"
        );
    }

    #[test]
    fn r2_h10_ephemeral_root_mounted_ro_unless_volatile_in_bls_and_profile() {
        // 1. BLS `root=tmpfs:ephemeral rw` WITHOUT `systemd.volatile=yes` MUST mount RO (`MS_RDONLY`).
        let mut bls_ro = MockEarlyInit::new(&BootProfile::default());
        bls_ro.files.insert(
            format!("{BOOT_ENTRIES_DIR}/os-local.conf"),
            "title Default\nlinux /vmlinuz-os-wasm\noptions root=tmpfs:ephemeral rw os.usr=current init=/usr/bin/init\n".into(),
        );
        let out = run_early_init(&mut bls_ro).unwrap();
        assert!(matches!(out, EarlyBootOutcome::SwitchedToStage2 { .. }));
        let sysroot_m = bls_ro
            .mounts
            .iter()
            .find(|m| m.1 == "/sysroot")
            .expect("sysroot mount");
        assert_eq!(sysroot_m.0, "tmpfs:ephemeral");
        assert_ne!(
            sysroot_m.2 & mount_flags::MS_RDONLY,
            0,
            "non-volatile BLS ephemeral root must enforce MS_RDONLY (R2-H10)"
        );

        // 2. BLS `root=tmpfs:ephemeral rw systemd.volatile=yes` mounts RW (`flags == 0`).
        let mut bls_vol = MockEarlyInit::new(&BootProfile::default());
        bls_vol.files.insert(
            format!("{BOOT_ENTRIES_DIR}/os-local.conf"),
            "title Default\nlinux /vmlinuz-os-wasm\noptions root=tmpfs:ephemeral rw systemd.volatile=yes os.usr=current init=/usr/bin/init\n".into(),
        );
        let out = run_early_init(&mut bls_vol).unwrap();
        assert!(matches!(out, EarlyBootOutcome::SwitchedToStage2 { .. }));
        let sysroot_m = bls_vol
            .mounts
            .iter()
            .find(|m| m.1 == "/sysroot")
            .expect("sysroot mount");
        assert_eq!(sysroot_m.2, 0);

        // 3. Profile-only `RootSpec::Ephemeral` WITH `systemd.volatile=yes` policy mounts RW.
        let eph_profile = BootProfile {
            root: RootSpec::Ephemeral,
            ..BootProfile::default()
        };
        let mut prof_vol = MockEarlyInit::new(&eph_profile);
        prof_vol.files.insert(
            abi::boot::BOOT_POLICY_PATH.into(),
            serde_json::to_string(&abi::boot::LockedBootPolicy {
                version: abi::boot::LOCKED_BOOT_POLICY_VERSION,
                qualified_id: "local:os-local.conf".into(),
                source: abi::boot::BlsEntrySource::Local,
                entry_id: "os-local.conf".into(),
                uki_sha384: "aa".repeat(48),
                initrd_sha384: None,
                default_cmdline: None,
                expected_root_sha384: None,
                extra_sidecars: Vec::new(),
                effective_cmdline: "root=tmpfs:ephemeral rw systemd.volatile=yes".into(),
                root_target: RootTarget::Ephemeral,
                volatile_mode: true,
                init_path: STAGE2_INIT_PATH.into(),
                locked_at_stage: "stage1".into(),
                attempt_id: None,
                sysext_selectors: Vec::new(),
                confext_selectors: Vec::new(),
                homed_signer_pins: Vec::new(),
            })
            .unwrap(),
        );
        let out = run_early_init(&mut prof_vol).unwrap();
        assert!(matches!(out, EarlyBootOutcome::SwitchedToStage2 { .. }));
        let sysroot_m = prof_vol
            .mounts
            .iter()
            .find(|m| m.1 == "/sysroot")
            .expect("sysroot mount");
        assert_eq!(sysroot_m.2, 0);
    }

    #[test]
    fn r2_m25_early_init_bounded_fs_read_enforces_cap_before_string_alloc() {
        let dir = std::env::temp_dir().join(format!(
            "early-init-r2-m25-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("oversized-lowers.txt");
        let mut payload = vec![b'x'; 256];
        payload.extend_from_slice(&[0xff, 0xfe]);
        std::fs::write(&path, &payload).unwrap();

        let err = read_file_bounded_fs(path.to_str().unwrap(), 64)
            .expect_err("oversized file must fail before full alloc / UTF-8 decode");
        assert_eq!(os_posix::errno_of(&err), Some(Errno::EFBIG));

        let ok_path = dir.join("small-lowers.txt");
        std::fs::write(&ok_path, "/run/os/early-confexts/10-net/etc\n").unwrap();
        assert_eq!(
            read_file_bounded_fs(ok_path.to_str().unwrap(), 64).unwrap(),
            "/run/os/early-confexts/10-net/etc\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
