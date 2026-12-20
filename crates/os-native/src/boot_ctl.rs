//! Native per-install boot-attempt persistence (`$STATE/boot-state.json`), out-of-`/var`
//! anti-rollback security floor (`$STATE/security-state.json`), `/dev/boot-ctl`
//! (`0x5457_0601..=0x5457_060a`) ioctl controller, local LUKS2/`CowFs` cryptographic factory
//! reset, and Stage 2 PID 1 `systemd-soft-reboot` helpers (Phase 5 #136).

use crate::dev_backend::{atomic_replace, fill_os_random};
use crate::errno::io_err_to_abi;
use crate::kernel_actor::{NativeCowFs, NativeEspVolume};
use abi::Errno;
use abi::boot::{
    ACTIVE_BOOT_ENTRY_PATH, ActiveBootEntry, BOOT_POLICY_PATH, BlsEntrySource, LockedBootPolicy,
    WasmKernelDescriptor, is_lower_hex_sha384,
};
use abi::boot_ctl::{
    ActiveBootAttempt, BOOT_ATTEMPT_RUNTIME_PATH, BOOT_IOC_ADVANCE_REPO_GENERATION, BOOT_IOC_BLESS,
    BOOT_IOC_FACTORY_RESET, BOOT_IOC_GET_SECURITY_STATE, BOOT_IOC_REGISTER_TRIES,
    BOOT_IOC_SOFT_REBOOT_CHECK, BOOT_IOC_SOFT_REBOOT_EXEC, BOOT_IOC_SOFT_REBOOT_PREPARE,
    BOOT_IOC_STATUS, BOOT_IOC_SYNC_SECURITY_STATE, BootAdvanceRepoGenReq, BootBlessReq,
    BootBlessResp, BootCandidate, BootRegisterTriesReq, BootStateError, BootStateStore,
    BootStatusResp, BootSyncSecurityStateReq, MAX_BOOT_CTL_IOCTL_BYTES,
    SECURITY_STATE_RUNTIME_PATH, SECURITY_STATE_VERSION, SOFT_REBOOT_COUNT_PATH,
    SecurityStateRecord, boot_ctl_ioctl_mutates, is_boot_ctl_ioctl,
};
use abi::fs::{Access, FileType, OpenOptions as VfsOpenOptions, RenameFlags, SetAttr, WriteAt};
use os_image::{Trust, TrustRotationRecord, parse_trust_rotations};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use vfs::{Cred, Filesystem, StartAnchor, Vfs};

/// Character device `rdev` string registered by `DevTmpFs` for `/dev/boot-ctl`.
pub const BOOT_CTL_RDEV: &str = "boot-ctl";

/// Host-side atomic per-install boot-attempt store file inside `$STATE`.
pub const HOST_BOOT_STATE_FILE: &str = "boot-state.json";
/// Host-side `flock(2)` lock file serializing `$STATE/boot-state.json`.
pub const HOST_BOOT_STATE_LOCK: &str = ".boot-state.lock";
/// Host-side atomic out-of-`/var` security-floor store file inside `$STATE`.
pub const HOST_SECURITY_STATE_FILE: &str = "security-state.json";
/// Host-side `flock(2)` lock file serializing `$STATE/security-state.json` and trust anchor.
pub const HOST_SECURITY_STATE_LOCK: &str = ".security-state.lock";
/// Host-side atomic persisted raw verified `Trust` anchor JSON inside `$STATE`.
pub const HOST_TRUST_ANCHOR_FILE: &str = "trust-anchor.json";

/// Runtime marker written when `BOOT_IOC_FACTORY_RESET(..., reboot: true)` arms a post-reset reboot.
pub const REBOOT_FACTORY_RESET_MARKER_PATH: &str = "/run/os/reboot-factory-reset";

/// Preserved mount paths moved onto `/run/nextroot` during Stage 2 PID 1 `systemd-soft-reboot`.
pub const SOFT_REBOOT_PRESERVE_MOUNTS: &[&str] = &[
    "/proc", "/dev", "/run", "/sys", "/boot", "/var", "/home", "/tmp",
];

/// Fallback wipe window (`2 MiB`) when a LUKS2 header is already damaged or unreadable during
/// cryptographic factory reset (`primary + secondary headers + keyslot area`).
const DEFAULT_LUKS2_SHRED_BYTES: u64 = 2 * 1024 * 1024;
/// Upper bound on host JSON state files read from `$STATE`.
const MAX_HOST_STATE_FILE_BYTES: usize = 2 * 1024 * 1024;

// ============================================================================
// Exclusive Host `flock(2)` Guard + Atomic `$STATE` Persistence
// ============================================================================

/// RAII exclusive `flock(2)` lock over a lockfile in `$STATE`.
struct HostFlockGuard {
    file: File,
}

impl HostFlockGuard {
    fn lock_exclusive(state_dir: &Path, lock_name: &str) -> Result<Self, Errno> {
        fs::create_dir_all(state_dir).map_err(|e| io_err_to_abi(&e))?;
        let lock_path = state_dir.join(lock_name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .map_err(|e| io_err_to_abi(&e))?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                return Ok(Self { file });
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(io_err_to_abi(&err));
        }
    }
}

impl Drop for HostFlockGuard {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            let _ = libc::flock(fd, libc::LOCK_UN);
        }
    }
}

fn read_host_regular_bounded(path: &Path) -> Result<Option<Vec<u8>>, Errno> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err_to_abi(&e)),
    };
    if !meta.file_type().is_file() {
        return Err(Errno::ELOOP);
    }
    if meta.len() > MAX_HOST_STATE_FILE_BYTES as u64 {
        return Err(Errno::EFBIG);
    }
    let bytes = fs::read(path).map_err(|e| io_err_to_abi(&e))?;
    if bytes.len() > MAX_HOST_STATE_FILE_BYTES {
        return Err(Errno::EFBIG);
    }
    Ok(Some(bytes))
}

fn load_boot_state_unlocked(state_dir: &Path) -> Result<BootStateStore, abi::Error> {
    let path = state_dir.join(HOST_BOOT_STATE_FILE);
    let Some(bytes) = read_host_regular_bounded(&path).map_err(abi::Error::from)? else {
        return Ok(BootStateStore::new());
    };
    let store: BootStateStore = serde_json::from_slice(&bytes)
        .map_err(|e| abi::Error::because(Errno::EINVAL, format!("parse {}: {e}", path.display())))?;
    store
        .validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, format!("validate {}: {e}", path.display())))?;
    Ok(store)
}

fn save_boot_state_unlocked(state_dir: &Path, store: &BootStateStore) -> Result<(), abi::Error> {
    store
        .validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
    let bytes = serde_json::to_vec_pretty(store)
        .map_err(|e| abi::Error::because(Errno::EIO, format!("encode boot-state.json: {e}")))?;
    atomic_replace(&state_dir.join(HOST_BOOT_STATE_FILE), &bytes).map_err(abi::Error::from)
}

/// Load and validate `$STATE/boot-state.json` under exclusive `flock` (returns fresh default
/// [`BootStateStore`] if absent).
pub fn load_host_boot_state(state_dir: &Path) -> Result<BootStateStore, String> {
    let _guard = HostFlockGuard::lock_exclusive(state_dir, HOST_BOOT_STATE_LOCK)
        .map_err(|e| format!("lock {}: {e:?}", state_dir.join(HOST_BOOT_STATE_LOCK).display()))?;
    load_boot_state_unlocked(state_dir).map_err(|e| e.to_string())
}

/// Atomically persist `$STATE/boot-state.json` under exclusive `flock` via temp-file + `fsync` +
/// `renameat` + dir `fsync`.
pub fn save_host_boot_state(state_dir: &Path, store: &BootStateStore) -> Result<(), abi::Error> {
    let _guard = HostFlockGuard::lock_exclusive(state_dir, HOST_BOOT_STATE_LOCK)
        .map_err(abi::Error::from)?;
    save_boot_state_unlocked(state_dir, store)
}

/// Atomically read-modify-write `$STATE/boot-state.json` under exclusive `flock`.
pub fn update_host_boot_state<T, F>(
    state_dir: &Path,
    mutate: F,
) -> Result<(BootStateStore, T), abi::Error>
where
    F: FnOnce(&mut BootStateStore) -> Result<T, abi::Error>,
{
    let _guard = HostFlockGuard::lock_exclusive(state_dir, HOST_BOOT_STATE_LOCK)
        .map_err(abi::Error::from)?;
    let mut store = load_boot_state_unlocked(state_dir)?;
    let out = mutate(&mut store)?;
    save_boot_state_unlocked(state_dir, &store)?;
    Ok((store, out))
}

fn load_security_state_unlocked(state_dir: &Path) -> Result<SecurityStateRecord, abi::Error> {
    let path = state_dir.join(HOST_SECURITY_STATE_FILE);
    let Some(bytes) = read_host_regular_bounded(&path).map_err(abi::Error::from)? else {
        return Ok(SecurityStateRecord::new());
    };
    let rec: SecurityStateRecord = serde_json::from_slice(&bytes)
        .map_err(|e| abi::Error::because(Errno::EINVAL, format!("parse {}: {e}", path.display())))?;
    rec.validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, format!("validate {}: {e}", path.display())))?;
    Ok(rec)
}

fn save_security_state_unlocked(
    state_dir: &Path,
    rec: &SecurityStateRecord,
) -> Result<(), abi::Error> {
    rec.validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
    let bytes = serde_json::to_vec_pretty(rec).map_err(|e| {
        abi::Error::because(Errno::EIO, format!("encode security-state.json: {e}"))
    })?;
    atomic_replace(&state_dir.join(HOST_SECURITY_STATE_FILE), &bytes).map_err(abi::Error::from)
}

/// Load and validate `$STATE/security-state.json` under exclusive `flock` (returns fresh default
/// [`SecurityStateRecord`] if absent).
pub fn load_host_security_state(state_dir: &Path) -> Result<SecurityStateRecord, String> {
    let _guard = HostFlockGuard::lock_exclusive(state_dir, HOST_SECURITY_STATE_LOCK).map_err(
        |e| {
            format!(
                "lock {}: {e:?}",
                state_dir.join(HOST_SECURITY_STATE_LOCK).display()
            )
        },
    )?;
    load_security_state_unlocked(state_dir).map_err(|e| e.to_string())
}

/// Monotonically merge `incoming` into `$STATE/security-state.json` under exclusive `flock` and
/// atomically persist the merged record outside `/var`.
pub fn merge_and_save_host_security_state(
    state_dir: &Path,
    incoming: &SecurityStateRecord,
) -> Result<SecurityStateRecord, abi::Error> {
    incoming
        .validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
    let _guard = HostFlockGuard::lock_exclusive(state_dir, HOST_SECURITY_STATE_LOCK)
        .map_err(abi::Error::from)?;
    let mut current = load_security_state_unlocked(state_dir)?;
    current.merge_monotonic(incoming);
    save_security_state_unlocked(state_dir, &current)?;
    Ok(current)
}

/// Load the persisted raw verified `Trust` anchor from `$STATE/trust-anchor.json` (if present).
pub fn load_host_trust_anchor(state_dir: &Path) -> Result<Option<(Trust, Vec<u8>)>, String> {
    let _guard = HostFlockGuard::lock_exclusive(state_dir, HOST_SECURITY_STATE_LOCK).map_err(
        |e| {
            format!(
                "lock {}: {e:?}",
                state_dir.join(HOST_SECURITY_STATE_LOCK).display()
            )
        },
    )?;
    let path = state_dir.join(HOST_TRUST_ANCHOR_FILE);
    let Some(bytes) =
        read_host_regular_bounded(&path).map_err(|e| format!("read {}: {e:?}", path.display()))?
    else {
        return Ok(None);
    };
    let trust = Trust::parse(&bytes).map_err(|e| format!("parse {}: {e}", path.display()))?;
    Ok(Some((trust, bytes)))
}

/// Atomically persist a verified `Trust` anchor + monotonically merged [`SecurityStateRecord`]
/// under `$STATE/.security-state.lock`.
pub fn save_host_trust_and_security_state(
    state_dir: &Path,
    trust: &Trust,
    trust_raw: &[u8],
    incoming_sec: &SecurityStateRecord,
) -> Result<SecurityStateRecord, abi::Error> {
    incoming_sec
        .validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
    let _guard = HostFlockGuard::lock_exclusive(state_dir, HOST_SECURITY_STATE_LOCK)
        .map_err(abi::Error::from)?;
    let mut current = load_security_state_unlocked(state_dir)?;
    current.merge_monotonic(incoming_sec);
    let parsed_check = Trust::parse(trust_raw)
        .map_err(|e| abi::Error::because(Errno::EINVAL, format!("invalid trust anchor: {e}")))?;
    if parsed_check != *trust {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "trust anchor bytes diverge from parsed Trust",
        ));
    }
    atomic_replace(&state_dir.join(HOST_TRUST_ANCHOR_FILE), trust_raw)
        .map_err(abi::Error::from)?;
    save_security_state_unlocked(state_dir, &current)?;
    Ok(current)
}

/// Construct a [`SecurityStateRecord`] capturing `min_release_seq`, delegation revocation floor,
/// `trust_epoch`, and key/delegation revocations from a verified [`os_image::Trust`].
pub fn security_state_from_trust(
    trust: &Trust,
    trust_raw: Option<&[u8]>,
    now_sec: u64,
) -> SecurityStateRecord {
    let revoked_keys: BTreeSet<String> = trust
        .revoked
        .iter()
        .filter(|k| is_lower_hex_sha384(k))
        .cloned()
        .collect();
    let revoked_delegations = trust.revoked_delegations.clone();
    SecurityStateRecord {
        version: SECURITY_STATE_VERSION,
        min_release_seq: trust.min_release_seq,
        min_delegation_revocation_seq: trust.min_delegation_revocation_seq,
        trust_epoch: trust.epoch,
        revoked_keys,
        revoked_delegations,
        committed_trust_sha384: trust_raw.map(os_image::digest),
        updated_at_sec: now_sec,
        min_repo_generation: std::collections::BTreeMap::new(),
    }
}

/// Return a cloned [`Trust`] enforcing at least the monotonic floors and revocations recorded in
/// `sec` (persisted outside `/var`).
pub fn apply_security_state_to_trust(trust: &Trust, sec: &SecurityStateRecord) -> Trust {
    let mut effective = trust.clone();
    effective.min_release_seq = effective.min_release_seq.max(sec.min_release_seq);
    effective.min_delegation_revocation_seq = effective
        .min_delegation_revocation_seq
        .max(sec.min_delegation_revocation_seq);
    effective.revoked.extend(sec.revoked_keys.iter().cloned());
    effective
        .revoked_delegations
        .extend(sec.revoked_delegations.iter().cloned());
    effective
}

/// Merge an ESP mirror [`BootStateStore`] into the authoritative host store without ever
/// decreasing `next_attempt_id` or overwriting existing host-tracked entries.
pub fn merge_boot_state_with_esp(host: &mut BootStateStore, esp: &BootStateStore) {
    if host.next_attempt_id < esp.next_attempt_id {
        host.next_attempt_id = esp.next_attempt_id;
    }
    for (qid, rec) in &esp.entries {
        host.entries.entry(qid.clone()).or_insert_with(|| rec.clone());
    }
    if host.active_attempt.is_none()
        && let Some(ref active) = esp.active_attempt
        && active.attempt_id < host.next_attempt_id
    {
        host.active_attempt = Some(active.clone());
    }
}

// ============================================================================
// Best-Effort ESP Write-Through & Read Helpers (`EROFS` / `EBUSY` Non-Fatal)
// ============================================================================

async fn read_esp_file_bounded(
    esp: &dyn Filesystem,
    rel_parts: &[&str],
    max_bytes: usize,
) -> Option<Vec<u8>> {
    let cred = Cred::root();
    let mut cur = esp.root();
    for seg in rel_parts {
        let e = esp.lookup(&cred, &cur, seg).await.ok()?;
        if e.metadata.file_type == FileType::Symlink {
            return None;
        }
        cur = e.handle;
    }
    let mut ro = VfsOpenOptions::new();
    ro.read(true);
    let open = esp.open(&cred, &cur, &ro).await.ok()?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 16_384];
    loop {
        match esp.read_at(&open, &mut buf, off).await {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > max_bytes {
                    let _ = esp.release(&open).await;
                    return None;
                }
                out.extend_from_slice(&buf[..n]);
                off += n as u64;
            }
            Err(_) => {
                let _ = esp.release(&open).await;
                return None;
            }
        }
    }
    let _ = esp.release(&open).await;
    Some(out)
}

async fn write_esp_file_best_effort(
    esp_vol: &NativeEspVolume,
    parent_parts: &[&str],
    name: &str,
    bytes: &[u8],
) {
    if esp_vol.is_read_only() {
        return;
    }
    let esp = esp_vol.as_fs();
    let mut cred = Cred::root();
    cred.umask = 0;
    let mut dir = esp.root();
    for seg in parent_parts {
        match esp.lookup(&cred, &dir, seg).await {
            Ok(e) if e.metadata.file_type == FileType::Dir => dir = e.handle,
            Err(Errno::ENOENT) => match esp.mkdir(&cred, &dir, seg, 0o755).await {
                Ok(e) => dir = e.handle,
                Err(_) => return,
            },
            _ => return,
        }
    }
    let Ok(uid) = crate::dev_backend::try_new_uuid_v4() else {
        return;
    };
    let tmp = format!(".{name}.{uid}.tmp");
    let mut opts = VfsOpenOptions::new();
    opts.write(true).create(true).create_new(true);
    let Ok((_, open)) = esp.create(&cred, &dir, &tmp, 0o644, &opts).await else {
        return;
    };
    let mut off = 0usize;
    let mut write_ok = true;
    while off < bytes.len() {
        match esp
            .write_at(&open, &bytes[off..], WriteAt::Offset(off as u64))
            .await
        {
            Ok(w) if w.len > 0 => off += w.len,
            _ => {
                write_ok = false;
                break;
            }
        }
    }
    let rel_ok = esp.release(&open).await.is_ok();
    if write_ok
        && rel_ok
        && esp
            .rename(&cred, &dir, &tmp, &dir, name, RenameFlags::empty())
            .await
            .is_ok()
    {
        let _ = esp_vol.commit().await;
        return;
    }
    let _ = esp.unlink(&cred, &dir, &tmp).await;
}

/// Best-effort read of `/boot/loader/boot-state.json` from the native ESP (returns `None` if
/// absent or invalid).
pub async fn read_esp_boot_state(esp: &dyn Filesystem) -> Option<BootStateStore> {
    let raw = read_esp_file_bounded(esp, &["loader", "boot-state.json"], MAX_BOOT_CTL_IOCTL_BYTES)
        .await?;
    let store: BootStateStore = serde_json::from_slice(&raw).ok()?;
    store.validate().ok()?;
    Some(store)
}

/// Best-effort read of `/boot/os-security-state.json` from the native ESP (returns `None` if
/// absent or invalid).
pub async fn read_esp_security_state(esp: &dyn Filesystem) -> Option<SecurityStateRecord> {
    let raw =
        read_esp_file_bounded(esp, &["os-security-state.json"], MAX_BOOT_CTL_IOCTL_BYTES).await?;
    let rec: SecurityStateRecord = serde_json::from_slice(&raw).ok()?;
    rec.validate().ok()?;
    Some(rec)
}

/// Best-effort write-through of `BootStateStore` to `/boot/loader/boot-state.json` when local ESP
/// is writable and not in volatile mode (`EROFS` / `EBUSY` strictly non-fatal).
pub async fn try_write_esp_boot_state(
    esp: &NativeEspVolume,
    store: &BootStateStore,
    volatile_mode: bool,
) {
    if volatile_mode || esp.is_read_only() {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(store) {
        write_esp_file_best_effort(esp, &["loader"], "boot-state.json", &bytes).await;
    }
}

/// Best-effort write-through of `SecurityStateRecord` to `/boot/os-security-state.json` when local
/// ESP is writable and not in volatile mode (`EROFS` / `EBUSY` strictly non-fatal).
pub async fn try_write_esp_security_state(
    esp: &NativeEspVolume,
    rec: &SecurityStateRecord,
    volatile_mode: bool,
) {
    if volatile_mode || esp.is_read_only() {
        return;
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(rec) {
        write_esp_file_best_effort(esp, &[], "os-security-state.json", &bytes).await;
    }
}

// ============================================================================
// Runtime `/run/os/*` Read-Only (`0444`) VFS Projections
// ============================================================================

async fn write_run_os_file(vfs: &Vfs, path: &str, bytes: &[u8], mode: u16) -> vfs::Result<()> {
    let _ = vfs.mkdirat(1, StartAnchor::Root, "/run/os", 0o755).await;
    let tmp = format!("{path}.tmp-{}", crate::dev_backend::try_random_hex(8)?);
    let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp, false).await;
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            &tmp,
            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY | abi::O_NOFOLLOW,
            mode,
        )
        .await?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let n = match vfs.pwrite(1, fd, &bytes[off as usize..], off).await {
            Ok(n) => n,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp, false).await;
                return Err(e);
            }
        };
        if n == 0 {
            let _ = vfs.close(1, fd).await;
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp, false).await;
            return Err(Errno::EIO);
        }
        off += n as u64;
    }
    vfs.close(1, fd).await?;
    let _ = vfs
        .setattrat(
            1,
            StartAnchor::Root,
            &tmp,
            &SetAttr {
                mode: Some(mode),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
            false,
        )
        .await;
    if let Err(e) = vfs
        .renameat(
            1,
            StartAnchor::Root,
            &tmp,
            StartAnchor::Root,
            path,
            vfs::RenameFlags::empty(),
        )
        .await
    {
        let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp, false).await;
        return Err(e);
    }
    Ok(())
}

/// Atomically publish `/run/os/boot-attempt.json` (`0444`).
pub async fn project_boot_attempt_json(
    vfs: &Vfs,
    attempt: &ActiveBootAttempt,
) -> vfs::Result<()> {
    let bytes = serde_json::to_vec_pretty(attempt).map_err(|_| Errno::EIO)?;
    write_run_os_file(vfs, BOOT_ATTEMPT_RUNTIME_PATH, &bytes, 0o444).await
}

/// Atomically publish `/run/os/security-state.json` (`0444`).
pub async fn project_security_state_json(
    vfs: &Vfs,
    sec: &SecurityStateRecord,
) -> vfs::Result<()> {
    let bytes = serde_json::to_vec_pretty(sec).map_err(|_| Errno::EIO)?;
    write_run_os_file(vfs, SECURITY_STATE_RUNTIME_PATH, &bytes, 0o444).await
}

/// Atomically publish `/run/os/soft-reboot-count` (`0444`, decimal count + newline).
pub async fn project_soft_reboot_count(vfs: &Vfs, count: u64) -> vfs::Result<()> {
    let text = format!("{count}\n");
    write_run_os_file(vfs, SOFT_REBOOT_COUNT_PATH, text.as_bytes(), 0o444).await
}

/// Atomically publish `/run/os/boot-policy.json` and `/run/os/boot-entry.json` (`0444`).
pub async fn project_boot_policy_and_entry(
    vfs: &Vfs,
    policy: &LockedBootPolicy,
    entry: &ActiveBootEntry,
) -> vfs::Result<()> {
    let policy_bytes = serde_json::to_vec_pretty(policy).map_err(|_| Errno::EIO)?;
    let entry_bytes = serde_json::to_vec_pretty(entry).map_err(|_| Errno::EIO)?;
    write_run_os_file(vfs, BOOT_POLICY_PATH, &policy_bytes, 0o444).await?;
    write_run_os_file(vfs, ACTIVE_BOOT_ENTRY_PATH, &entry_bytes, 0o444).await
}

/// Atomically publish `/run/os/reboot-factory-reset` (`0400`) when factory reset arms a reboot.
pub async fn write_factory_reset_reboot_marker(vfs: &Vfs) -> vfs::Result<()> {
    write_run_os_file(vfs, REBOOT_FACTORY_RESET_MARKER_PATH, b"1\n", 0o400).await
}

// ============================================================================
// Dual-Signed `BOOT_IOC_SYNC_SECURITY_STATE` Verification
// ============================================================================

fn parse_rotation_records(raw: &str) -> Result<Vec<TrustRotationRecord>, abi::Error> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let recs = parse_trust_rotations(trimmed.as_bytes()).map_err(|e| {
            abi::Error::because(Errno::EINVAL, format!("invalid trust rotation list: {e}"))
        })?;
        if recs.is_empty() {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "rotation_json array must not be empty",
            ));
        }
        Ok(recs)
    } else {
        let rec: TrustRotationRecord = serde_json::from_str(trimmed).map_err(|e| {
            abi::Error::because(Errno::EINVAL, format!("invalid trust rotation record: {e}"))
        })?;
        rec.validate_and_decode().map_err(|e| {
            abi::Error::because(Errno::EINVAL, format!("invalid trust rotation record: {e}"))
        })?;
        Ok(vec![rec])
    }
}

/// Cryptographically verify a [`BootSyncSecurityStateReq`] using dual PQC signatures
/// (`ML-DSA-87 + SLH-DSA-SHA2-256s`) via [`os_image::Trust::verify_rotation`], rejecting unsigned
/// updates and any attempt to lower `min_release_seq`, `min_delegation_revocation_seq`,
/// `trust_epoch`, or drop existing revocations.
pub fn verify_sync_security_state(
    req: &BootSyncSecurityStateReq,
    current_anchor_raw: Option<&[u8]>,
    current_security: &SecurityStateRecord,
    now_sec: u64,
) -> Result<(Trust, Vec<u8>, SecurityStateRecord), abi::Error> {
    req.validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
    let incoming_trust = Trust::parse(req.trust_json.as_bytes()).map_err(|e| {
        abi::Error::because(Errno::EINVAL, format!("invalid trust_json: {e}"))
    })?;
    let Some(anchor_raw) = current_anchor_raw else {
        return Err(abi::Error::because(
            Errno::EACCES,
            "cannot sync security state without a pinned external trust anchor",
        ));
    };

    let (verified_raw, verified_trust) = if let Some(ref rot_json) = req.rotation_json {
        let records = parse_rotation_records(rot_json)?;
        let mut cur_raw = anchor_raw.to_vec();
        let mut cur_trust = Trust::parse(&cur_raw).map_err(|e| {
            abi::Error::because(Errno::EACCES, format!("pinned trust anchor invalid: {e}"))
        })?;
        for rec in &records {
            let (raw_payload, _rot, _next) = rec.validate_and_decode().map_err(|e| {
                abi::Error::because(Errno::EACCES, format!("trust rotation decode failed: {e}"))
            })?;
            let raw_sig = serde_json::to_vec(&rec.signature).map_err(|e| {
                abi::Error::because(Errno::EINVAL, format!("encode rotation sig: {e}"))
            })?;
            let (next_raw, next_trust) = Trust::verify_rotation(&cur_raw, &raw_payload, &raw_sig)
                .map_err(|e| {
                    abi::Error::because(
                        Errno::EACCES,
                        format!("dual-sig trust rotation verification failed: {e}"),
                    )
                })?;
            cur_raw = next_raw;
            cur_trust = next_trust;
        }
        if cur_trust != incoming_trust {
            return Err(abi::Error::because(
                Errno::EACCES,
                "trust_json does not match dual-signature verified rotation target",
            ));
        }
        (cur_raw, cur_trust)
    } else {
        // Without a signed rotation chain, only idempotent re-sync of the exact pinned anchor is
        // permitted — unsigned modifications fail closed with `EACCES`.
        let cur_trust = Trust::parse(anchor_raw).map_err(|e| {
            abi::Error::because(Errno::EACCES, format!("pinned trust anchor invalid: {e}"))
        })?;
        if os_image::digest(req.trust_json.as_bytes()) != os_image::digest(anchor_raw)
            || cur_trust != incoming_trust
        {
            return Err(abi::Error::because(
                Errno::EACCES,
                "updating security state requires a dual-signed TrustRotation",
            ));
        }
        (anchor_raw.to_vec(), cur_trust)
    };

    // Explicitly reject any attempt to lower monotonic floors or drop prior revocations.
    if verified_trust.min_release_seq < current_security.min_release_seq {
        return Err(abi::Error::because(
            Errno::EINVAL,
            format!(
                "min_release_seq rollback rejected ({} < {})",
                verified_trust.min_release_seq, current_security.min_release_seq
            ),
        ));
    }
    if verified_trust.min_delegation_revocation_seq
        < current_security.min_delegation_revocation_seq
    {
        return Err(abi::Error::because(
            Errno::EINVAL,
            format!(
                "min_delegation_revocation_seq rollback rejected ({} < {})",
                verified_trust.min_delegation_revocation_seq,
                current_security.min_delegation_revocation_seq
            ),
        ));
    }
    if verified_trust.epoch < current_security.trust_epoch {
        return Err(abi::Error::because(
            Errno::EINVAL,
            format!(
                "trust_epoch rollback rejected ({} < {})",
                verified_trust.epoch, current_security.trust_epoch
            ),
        ));
    }
    if !current_security
        .revoked_keys
        .is_subset(&verified_trust.revoked)
    {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "verified trust dropped previously revoked keys",
        ));
    }
    if !current_security
        .revoked_delegations
        .is_subset(&verified_trust.revoked_delegations)
    {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "verified trust dropped previously revoked delegations",
        ));
    }

    let sec = security_state_from_trust(&verified_trust, Some(&verified_raw), now_sec);
    sec.validate()
        .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
    Ok((verified_trust, verified_raw, sec))
}

// ============================================================================
// Cryptographic LUKS2 Header + Keyslot CSPRNG Shredding Helpers
// ============================================================================

/// Cryptographically shred a host-side LUKS2 backing file by overwriting its primary header,
/// secondary header, and all keyslot areas (`[0..wipe_len)`) with OS CSPRNG bytes and calling
/// `sync_all()`. Returns the number of overwritten bytes.
pub fn crypto_shred_luks2_host_file(path: &Path) -> Result<u64, Errno> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_err_to_abi(&e))?;
    if !meta.file_type().is_file() {
        return Err(Errno::EINVAL);
    }
    let file_len = meta.len();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| io_err_to_abi(&e))?;
    let detected_offset = os_luks2::inspect_from_reader(&mut file)
        .ok()
        .map(|info| info.data_offset);
    let wipe_len = match detected_offset {
        Some(off) if off > 0 => off.min(file_len),
        _ => DEFAULT_LUKS2_SHRED_BYTES.min(file_len),
    };
    file.seek(SeekFrom::Start(0))
        .map_err(|e| io_err_to_abi(&e))?;
    let mut buf = vec![0u8; 65_536];
    let mut written = 0u64;
    while written < wipe_len {
        let take = ((wipe_len - written) as usize).min(buf.len());
        fill_os_random(&mut buf[..take])?;
        file.write_all(&buf[..take])
            .map_err(|e| io_err_to_abi(&e))?;
        written += take as u64;
    }
    file.sync_all().map_err(|e| io_err_to_abi(&e))?;
    Ok(written)
}

/// Cryptographically shred a VFS LUKS2 backing file or `/dev/loopN` device by overwriting
/// `[0..wipe_len)` (primary header + secondary header + keyslot area) with CSPRNG bytes followed
/// by `fsync`.
pub async fn crypto_shred_vfs_luks2_backing(
    vfs: &Vfs,
    backing_path: &str,
    data_offset: u64,
) -> Result<u64, Errno> {
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            backing_path,
            abi::O_RDWR | abi::O_NOFOLLOW,
            0,
        )
        .await?;
    let shred_res: Result<u64, Errno> = async {
        let st = vfs.fstat(1, fd).await?;
        let total_len = st.size;
        if total_len == 0 {
            return Err(Errno::EINVAL);
        }
        let target_span = if data_offset > 0 {
            data_offset
        } else {
            DEFAULT_LUKS2_SHRED_BYTES
        };
        let wipe_len = target_span.min(total_len);
        let mut buf = vec![0u8; 65_536];
        let mut off = 0u64;
        while off < wipe_len {
            let take = ((wipe_len - off) as usize).min(buf.len());
            fill_os_random(&mut buf[..take])?;
            let mut sent = 0usize;
            while sent < take {
                let n = vfs
                    .pwrite(1, fd, &buf[sent..take], off + sent as u64)
                    .await?;
                if n == 0 {
                    return Err(Errno::EIO);
                }
                sent += n;
            }
            off += take as u64;
        }
        vfs.fsync(1, fd).await?;
        Ok(off)
    }
    .await;
    let _ = vfs.close(1, fd).await;
    shred_res
}

// ============================================================================
// Stage 2 Soft-Reboot Plan & Controller State
// ============================================================================

/// Staged and verified Stage 2 PID 1 `systemd-soft-reboot` cutover plan held inside
/// [`NativeBootCtlController`] between `BOOT_IOC_SOFT_REBOOT_PREPARE` and
/// `BOOT_IOC_SOFT_REBOOT_EXEC`.
pub struct NativeSoftRebootPlan {
    pub nextroot_path: String,
    pub target_qualified_id: String,
    pub candidate: BootCandidate,
    pub attempt_id: u64,
    pub init_path: String,
    pub init_sha384: Option<String>,
    pub new_policy: LockedBootPolicy,
    pub new_active_entry: ActiveBootEntry,
    pub staged_cowfs: Option<NativeCowFs>,
    pub staged_volume_uuid: Option<String>,
}

/// Complete native `/dev/boot-ctl` state owned by `KernelActor`.
pub struct NativeBootCtlController {
    pub state_dir: PathBuf,
    pub boot_state: BootStateStore,
    pub security_state: SecurityStateRecord,
    pub trusted_anchor: Option<Trust>,
    pub trusted_anchor_raw: Option<Vec<u8>>,
    pub esp_fs: Option<NativeEspVolume>,
    pub soft_reboot_count: u64,
    pub factory_reset_pending: bool,
    pub soft_reboot_plan: Option<NativeSoftRebootPlan>,
    pub active_boot_entry: Option<ActiveBootEntry>,
}

impl NativeBootCtlController {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            boot_state: BootStateStore::new(),
            security_state: SecurityStateRecord::new(),
            trusted_anchor: None,
            trusted_anchor_raw: None,
            esp_fs: None,
            soft_reboot_count: 0,
            factory_reset_pending: false,
            soft_reboot_plan: None,
            active_boot_entry: None,
        }
    }

    /// Verify common `/dev/boot-ctl` device node, `O_PATH`, fd access, `uid == 0`, and `pid == 1`
    /// security gates before dispatching any `BOOT_IOC_*` request.
    pub async fn check_ioctl_gate(
        vfs: &Vfs,
        pid: u32,
        kfd: u32,
        request: u32,
    ) -> Result<(), abi::Error> {
        let file = vfs.get_file(pid, kfd).map_err(abi::Error::from)?;
        if file.access() == Access::Path {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let stat = vfs.fstat(pid, kfd).await.map_err(abi::Error::from)?;
        if (stat.mode & abi::S_IFMT) != abi::S_IFCHR || stat.rdev.as_deref() != Some(BOOT_CTL_RDEV)
        {
            return Err(abi::Error::new(Errno::ENOTTY));
        }
        let Some(mutates) = boot_ctl_ioctl_mutates(request) else {
            return Err(abi::Error::new(Errno::ENOTTY));
        };
        let cred = vfs.process_cred(pid).map_err(abi::Error::from)?;
        if mutates {
            if !file.access().writes() {
                return Err(abi::Error::new(Errno::EBADF));
            }
            if cred.identity.id != 0 {
                return Err(abi::Error::new(Errno::EPERM));
            }
        }
        if request == BOOT_IOC_SOFT_REBOOT_EXEC && (pid != 1 || cred.identity.id != 0) {
            return Err(abi::Error::because(
                Errno::EPERM,
                "BOOT_IOC_SOFT_REBOOT_EXEC requires PID 1 and uid 0",
            ));
        }
        Ok(())
    }

    /// Decode a bounded JSON ioctl request payload (`<= MAX_BOOT_CTL_IOCTL_BYTES`).
    pub fn decode_ioctl_arg_bytes(arg: &Value) -> Result<Vec<u8>, abi::Error> {
        let bytes = match arg {
            Value::Null => b"{}".to_vec(),
            Value::String(s) => s.as_bytes().to_vec(),
            other => serde_json::to_vec(other).map_err(|_| abi::Error::new(Errno::EINVAL))?,
        };
        if bytes.len() > MAX_BOOT_CTL_IOCTL_BYTES {
            return Err(abi::Error::new(Errno::EFBIG));
        }
        Ok(bytes)
    }

    /// Handle `BOOT_IOC_STATUS` (`0x5457_0601`).
    pub fn handle_status(&self) -> BootStatusResp {
        BootStatusResp {
            active_attempt: self.boot_state.active_attempt.clone(),
            entries: self.boot_state.entries.clone(),
            soft_reboot_count: self.soft_reboot_count,
            factory_reset_pending: self.factory_reset_pending,
        }
    }

    /// Handle `BOOT_IOC_BLESS` (`0x5457_0602`): strictly verify `expected_attempt_id` against the
    /// live locked boot policy's `attempt_id`, durably update `$STATE/boot-state.json`, mirror to
    /// writable ESP (best-effort), and refresh `/run/os/boot-attempt.json`.
    pub async fn handle_bless(
        &mut self,
        vfs: &Vfs,
        arg: &Value,
        locked_attempt_id: Option<u64>,
        volatile_mode: bool,
        now_sec: u64,
    ) -> Result<BootBlessResp, abi::Error> {
        let raw = Self::decode_ioctl_arg_bytes(arg)?;
        let req: BootBlessReq = serde_json::from_slice(&raw)
            .map_err(|e| abi::Error::because(Errno::EINVAL, format!("invalid BootBlessReq: {e}")))?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        let live_attempt_id = locked_attempt_id
            .or_else(|| self.boot_state.active_attempt.as_ref().map(|a| a.attempt_id))
            .ok_or_else(|| {
                abi::Error::because(
                    BootStateError::NoActiveAttempt.to_errno(),
                    BootStateError::NoActiveAttempt.to_string(),
                )
            })?;
        if let Some(expected) = req.expected_attempt_id
            && expected != live_attempt_id
        {
            let err = BootStateError::AttemptIdMismatch {
                expected,
                active: live_attempt_id,
            };
            return Err(abi::Error::because(err.to_errno(), err.to_string()));
        }

        let target_id = req.expected_attempt_id.unwrap_or(live_attempt_id);
        let action = req.action;
        let (updated_store, (attempt, entry)) =
            update_host_boot_state(&self.state_dir, |store| {
                // Keep in-memory active attempt synchronized if disk was initialized cleanly.
                if store.active_attempt.is_none()
                    && let Some(ref cur) = self.boot_state.active_attempt
                {
                    if store.next_attempt_id <= cur.attempt_id {
                        store.next_attempt_id = cur.attempt_id + 1;
                    }
                    store.active_attempt = Some(cur.clone());
                }
                store
                    .bless_attempt(action, target_id, now_sec)
                    .map_err(|e| abi::Error::because(e.to_errno(), e.to_string()))
            })?;
        self.boot_state = updated_store;
        if let Some(ref esp) = self.esp_fs {
            try_write_esp_boot_state(esp, &self.boot_state, volatile_mode).await;
        }
        let _ = project_boot_attempt_json(vfs, &attempt).await;
        Ok(BootBlessResp { attempt, entry })
    }

    /// Handle `BOOT_IOC_REGISTER_TRIES` (`0x5457_0603`).
    pub async fn handle_register_tries(
        &mut self,
        arg: &Value,
        volatile_mode: bool,
        now_sec: u64,
    ) -> Result<abi::boot_ctl::BootEntryAttemptRecord, abi::Error> {
        let raw = Self::decode_ioctl_arg_bytes(arg)?;
        let req: BootRegisterTriesReq = serde_json::from_slice(&raw).map_err(|e| {
            abi::Error::because(Errno::EINVAL, format!("invalid BootRegisterTriesReq: {e}"))
        })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;

        let qid = req.qualified_id.clone();
        let tries_left = req.tries_left;
        let release_seq = req.release_seq;
        let (updated_store, record) = update_host_boot_state(&self.state_dir, |store| {
            store
                .register_tries(&qid, tries_left, release_seq, now_sec)
                .map_err(|e| abi::Error::because(e.to_errno(), e.to_string()))
        })?;
        self.boot_state = updated_store;
        if let Some(ref esp) = self.esp_fs {
            try_write_esp_boot_state(esp, &self.boot_state, volatile_mode).await;
        }
        Ok(record)
    }

    /// Handle `BOOT_IOC_GET_SECURITY_STATE` (`0x5457_0604`).
    pub fn handle_get_security_state(&self) -> SecurityStateRecord {
        self.security_state.clone()
    }

    /// Handle `BOOT_IOC_SYNC_SECURITY_STATE` (`0x5457_0605`): dual-signature verify and
    /// monotonically advance `$STATE/security-state.json` outside `/var`, updating
    /// `/run/os/security-state.json` and best-effort ESP mirror.
    pub async fn handle_sync_security_state(
        &mut self,
        vfs: &Vfs,
        arg: &Value,
        volatile_mode: bool,
        now_sec: u64,
    ) -> Result<(Trust, SecurityStateRecord), abi::Error> {
        let raw = Self::decode_ioctl_arg_bytes(arg)?;
        let req: BootSyncSecurityStateReq = serde_json::from_slice(&raw).map_err(|e| {
            abi::Error::because(
                Errno::EINVAL,
                format!("invalid BootSyncSecurityStateReq: {e}"),
            )
        })?;
        let (verified_trust, verified_raw, incoming_sec) = verify_sync_security_state(
            &req,
            self.trusted_anchor_raw.as_deref(),
            &self.security_state,
            now_sec,
        )?;
        let merged = save_host_trust_and_security_state(
            &self.state_dir,
            &verified_trust,
            &verified_raw,
            &incoming_sec,
        )?;
        self.trusted_anchor = Some(verified_trust.clone());
        self.trusted_anchor_raw = Some(verified_raw);
        self.security_state = merged.clone();
        if let Some(ref esp) = self.esp_fs {
            try_write_esp_security_state(esp, &merged, volatile_mode).await;
        }
        let _ = project_security_state_json(vfs, &merged).await;
        Ok((verified_trust, merged))
    }

    /// Handle `BOOT_IOC_ADVANCE_REPO_GENERATION` (`0x5457_060a`): monotonically advance
    /// out-of-`/var` `min_repo_generation` inside `$STATE/security-state.json`, updating
    /// `/run/os/security-state.json` and best-effort ESP mirror.
    pub async fn handle_advance_repo_generation(
        &mut self,
        vfs: &Vfs,
        arg: &Value,
        volatile_mode: bool,
        now_sec: u64,
    ) -> Result<SecurityStateRecord, abi::Error> {
        let raw = Self::decode_ioctl_arg_bytes(arg)?;
        let req: BootAdvanceRepoGenReq = serde_json::from_slice(&raw).map_err(|e| {
            abi::Error::because(
                Errno::EINVAL,
                format!("invalid BootAdvanceRepoGenReq: {e}"),
            )
        })?;
        req.validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        let mut candidate = self.security_state.clone();
        candidate
            .advance_repo_generation(&req.repo_id, req.repo_generation, now_sec)
            .map_err(|e| abi::Error::because(Errno::EPERM, e))?;
        let merged = merge_and_save_host_security_state(&self.state_dir, &candidate)?;
        self.security_state = merged.clone();
        if let Some(ref esp) = self.esp_fs {
            try_write_esp_security_state(esp, &merged, volatile_mode).await;
        }
        let _ = project_security_state_json(vfs, &merged).await;
        Ok(merged)
    }

    /// Validate `candidate` and preview the next monotonic `attempt_id` for a staged
    /// `BOOT_IOC_SOFT_REBOOT_PREPARE` plan WITHOUT mutating `$STATE/boot-state.json`,
    /// `active_attempt`, or entry try counters.
    pub fn preview_soft_reboot_attempt_id(
        &self,
        candidate: &BootCandidate,
    ) -> Result<u64, abi::Error> {
        candidate
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        let disk_store = load_host_boot_state(&self.state_dir)
            .map_err(|e| abi::Error::because(Errno::EIO, e))?;
        disk_store
            .validate()
            .map_err(|e| abi::Error::because(Errno::EINVAL, e))?;
        if !disk_store.entries.contains_key(&candidate.qualified_id)
            && disk_store.entries.len() >= abi::boot_ctl::MAX_BOOT_ENTRIES_TRACKED
        {
            return Err(abi::Error::because(
                Errno::EINVAL,
                format!(
                    "boot state entry limit ({}) reached",
                    abi::boot_ctl::MAX_BOOT_ENTRIES_TRACKED
                ),
            ));
        }
        let next_id = self
            .boot_state
            .next_attempt_id
            .max(disk_store.next_attempt_id);
        if next_id == 0 {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "next_attempt_id must be >= 1",
            ));
        }
        next_id
            .checked_add(1)
            .ok_or_else(|| abi::Error::because(Errno::EINVAL, "next_attempt_id overflow"))?;
        Ok(next_id)
    }

    /// Record a freshly allocated soft-reboot attempt in `$STATE/boot-state.json` strictly at
    /// `BOOT_IOC_SOFT_REBOOT_EXEC` cutover and mirror to writable ESP (best-effort).
    pub async fn record_soft_reboot_attempt(
        &mut self,
        candidate: &BootCandidate,
        volatile_mode: bool,
        now_sec: u64,
    ) -> Result<ActiveBootAttempt, abi::Error> {
        let cand = candidate.clone();
        let mem_next = self.boot_state.next_attempt_id;
        let (updated_store, attempt) = update_host_boot_state(&self.state_dir, |store| {
            if store.next_attempt_id < mem_next {
                store.next_attempt_id = mem_next;
            }
            store
                .record_soft_reboot_attempt(&cand, now_sec)
                .map_err(|e| abi::Error::because(e.to_errno(), e.to_string()))
        })?;
        self.boot_state = updated_store;
        if let Some(ref esp) = self.esp_fs {
            try_write_esp_boot_state(esp, &self.boot_state, volatile_mode).await;
        }
        Ok(attempt)
    }

    /// Returns `true` if `request` belongs to `/dev/boot-ctl`.
    pub const fn is_boot_ctl_request(request: u32) -> bool {
        is_boot_ctl_ioctl(request)
    }
}

/// Extract an optional `release_seq` hint from a BLS/UKI command line (`os.release_seq=<N>`) or
/// previously tracked [`BootStateStore`] record.
pub fn resolve_candidate_release_seq(
    store: &BootStateStore,
    qualified_id: &str,
    cmdline: &str,
    uki_default_cmdline: Option<&str>,
    fallback_bundle_seq: Option<u64>,
) -> Option<u64> {
    if let Some(uki_cmd) = uki_default_cmdline
        && let Some(raw) = abi::boot::cmdline_param(uki_cmd, "os.release_seq")
        && let Ok(seq) = raw.parse::<u64>()
        && seq > 0
    {
        return Some(seq);
    }
    if let Some(seq) = store.entries.get(qualified_id).and_then(|r| r.release_seq) {
        return Some(seq);
    }
    if let Some(raw) = abi::boot::cmdline_param(cmdline, "os.release_seq")
        && let Ok(seq) = raw.parse::<u64>()
        && seq > 0
    {
        return Some(seq);
    }
    fallback_bundle_seq
}

/// Extract an optional `release_seq` for a boot candidate, preferring signed
/// [`WasmKernelDescriptor::effective_release_seq`] (`release_seq` field or signed UKI
/// `default_cmdline` `os.release_seq=<N>`) before `boot_state`, BLS options, or primary bundle seq.
pub fn resolve_candidate_release_seq_for_descriptor(
    store: &BootStateStore,
    qualified_id: &str,
    cmdline: &str,
    kdesc: Option<&WasmKernelDescriptor>,
    fallback_bundle_seq: Option<u64>,
) -> Option<u64> {
    if let Some(seq) = kdesc.and_then(|k| k.effective_release_seq()) {
        return Some(seq);
    }
    // P1 #7: Alternative non-bundled kernels (ESP-resident or staged) MUST carry authenticated
    // sequence evidence directly inside their signed descriptor; never inherit an unrelated slot's
    // previous boot-state record, unsigned BLS options, or the active release bundle sequence.
    if let Some(k) = kdesc
        && !abi::boot::is_bundled_kernel_wasm_path(&k.wasm_path)
    {
        return None;
    }
    resolve_candidate_release_seq(
        store,
        qualified_id,
        cmdline,
        kdesc.and_then(|k| k.default_cmdline.as_deref()),
        fallback_bundle_seq,
    )
}

/// Stage 1 automatic fallback retry context carried across a native host retry so fallback
/// selects from live, verified, BLS-ordered ESP entries and preserves `fallback_used = true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeStage1FallbackCtx {
    pub failed_qualified_id: String,
    pub reason: String,
}

/// Inspect `$STATE/boot-state.json` after a failed `NativeOsHost::boot_once`: strictly verify that
/// `active_attempt` was allocated by THIS boot (`attempt_id >= min_attempt_id`), is not already a
/// fallback attempt, and targets an unblessed entry. Marks the entry `Bad` if `tries_left == 0`
/// and returns its `qualified_id` so the retry selects a live blessed candidate from the ESP.
pub fn detect_stage1_failure_for_attempt(
    state_dir: &Path,
    min_attempt_id: u64,
) -> Result<Option<String>, String> {
    let mut store = load_host_boot_state(state_dir)?;
    let Some(active) = store.active_attempt.clone() else {
        return Ok(None);
    };
    if active.attempt_id < min_attempt_id || active.fallback_used {
        return Ok(None);
    }
    let failed_qid = active.qualified_id.clone();
    if let Some(rec) = store.entries.get_mut(&failed_qid) {
        if rec.status.is_good() {
            return Ok(None);
        }
        if rec.tries_left == 0 {
            rec.status = abi::boot_ctl::BootAttemptStatus::Bad;
        }
    }
    save_host_boot_state(state_dir, &store).map_err(|e| e.to_string())?;
    Ok(Some(failed_qid))
}

/// Inspect an optional kernel descriptor staged inside `/run/nextroot` (checking
/// `/run/nextroot/usr/lib/os-kernel.json` and `/run/nextroot/boot/vmlinuz-os-wasm`).
pub async fn read_staged_nextroot_kernel_descriptor(
    vfs: &Vfs,
    nextroot_path: &str,
) -> Result<Option<(WasmKernelDescriptor, Vec<u8>, Option<Vec<u8>>)>, abi::Error> {
    for rel in ["usr/lib/os-kernel.json", "boot/vmlinuz-os-wasm"] {
        let full = format!("{nextroot_path}/{rel}");
        match read_vfs_file_bounded(vfs, &full, MAX_BOOT_CTL_IOCTL_BYTES).await {
            Ok(raw) => {
                let desc = abi::boot::parse_kernel_descriptor(&raw).map_err(|e| {
                    abi::Error::because(
                        Errno::EINVAL,
                        format!("invalid staged kernel descriptor {full}: {e}"),
                    )
                })?;
                let sig_path = format!("{full}.sig");
                let sig = match read_vfs_file_bounded(vfs, &sig_path, MAX_BOOT_CTL_IOCTL_BYTES)
                    .await
                {
                    Ok(s) => Some(s),
                    Err(Errno::ENOENT | Errno::ENOTDIR) => None,
                    Err(e) => return Err(abi::Error::from(e)),
                };
                return Ok(Some((desc, raw, sig)));
            }
            Err(Errno::ENOENT | Errno::ENOTDIR) => continue,
            Err(e) => return Err(abi::Error::from(e)),
        }
    }
    Ok(None)
}

/// Check that a staged init binary under `nextroot_path` exists as a regular file and begins with
/// WebAssembly magic `\0asm`, returning its SHA-384 digest.
pub async fn validate_staged_nextroot_init(
    vfs: &Vfs,
    nextroot_path: &str,
    init_path: &str,
) -> Result<String, abi::Error> {
    if !init_path.starts_with('/')
        || init_path.contains('\0')
        || init_path.split('/').any(|s| s == "..")
    {
        return Err(abi::Error::because(
            Errno::EINVAL,
            format!("invalid soft-reboot init path '{init_path}'"),
        ));
    }
    let full = format!("{nextroot_path}{init_path}");
    let fd = vfs
        .openat(1, StartAnchor::Root, &full, abi::O_RDONLY, 0)
        .await
        .map_err(|e| {
            abi::Error::because(e, format!("open staged init '{full}': {e:?}"))
        })?;
    let res: Result<String, abi::Error> = async {
        let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
        if !st.is_file() || st.size < 8 {
            return Err(abi::Error::because(
                Errno::ENOEXEC,
                format!("staged init '{full}' is not a valid Wasm executable"),
            ));
        }
        let mut magic = [0u8; 4];
        let n = vfs
            .pread(1, fd, &mut magic, 0)
            .await
            .map_err(abi::Error::from)?;
        if n < 4 || &magic != b"\0asm" {
            return Err(abi::Error::because(
                Errno::ENOEXEC,
                format!("staged init '{full}' does not start with \\0asm Wasm magic"),
            ));
        }
        use sha2::{Digest, Sha384};
        let mut hasher = Sha384::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; 65_536];
        loop {
            let r = vfs
                .pread(1, fd, &mut buf, off)
                .await
                .map_err(abi::Error::from)?;
            if r == 0 {
                break;
            }
            hasher.update(&buf[..r]);
            off += r as u64;
        }
        Ok(os_image::hex(&hasher.finalize()))
    }
    .await;
    let _ = vfs.close(1, fd).await;
    res
}

async fn read_vfs_file_bounded(vfs: &Vfs, path: &str, max_bytes: usize) -> Result<Vec<u8>, Errno> {
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            path,
            abi::O_RDONLY | abi::O_NOFOLLOW,
            0,
        )
        .await?;
    let res = async {
        let st = vfs.fstat(1, fd).await?;
        if !st.is_file() {
            return Err(Errno::EINVAL);
        }
        if st.size > max_bytes as u64 {
            return Err(Errno::EFBIG);
        }
        let mut out = Vec::new();
        let mut off = 0u64;
        let mut buf = vec![0u8; 32_768];
        loop {
            let n = vfs.pread(1, fd, &mut buf, off).await?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(Errno::EFBIG);
            }
            out.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        Ok(out)
    }
    .await;
    let _ = vfs.close(1, fd).await;
    res
}

/// Reference unused ioctl constants in documentation / compile checks so every `0x5457_06xx`
/// variant is accounted for.
#[allow(dead_code)]
const _ALL_BOOT_CTL_IOCTLS: &[u32] = &[
    BOOT_IOC_STATUS,
    BOOT_IOC_BLESS,
    BOOT_IOC_REGISTER_TRIES,
    BOOT_IOC_GET_SECURITY_STATE,
    BOOT_IOC_SYNC_SECURITY_STATE,
    BOOT_IOC_FACTORY_RESET,
    BOOT_IOC_SOFT_REBOOT_CHECK,
    BOOT_IOC_SOFT_REBOOT_PREPARE,
    BOOT_IOC_SOFT_REBOOT_EXEC,
    BOOT_IOC_ADVANCE_REPO_GENERATION,
];

/// Ensure a valid `BootCandidate` can be built for a soft-reboot target when reusing active policy
/// digests.
pub fn candidate_from_active_policy(
    policy: &LockedBootPolicy,
    qualified_id: String,
    source: BlsEntrySource,
    release_seq: Option<u64>,
) -> BootCandidate {
    BootCandidate {
        qualified_id,
        source,
        release_seq,
        uki_sha384: policy.uki_sha384.clone(),
        initrd_sha384: policy.initrd_sha384.clone(),
        signature_valid: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::boot_ctl::{BootAttemptStatus, BootBlessAction, DEFAULT_BOOT_TRIES};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use os_image::{
        ROTATION_VERSION, RotationSignatures, SIGNING_DOMAIN_TRUST_ROTATION_V3, TrustRotation,
    };

    fn temp_state_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "os-native-boot-ctl-{tag}-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn host_boot_and_security_state_persist_atomically_under_flock() {
        let dir = temp_state_dir("flock");
        let loaded = load_host_boot_state(&dir).unwrap();
        assert_eq!(loaded.next_attempt_id, 1);

        let (updated, rec) = update_host_boot_state(&dir, |store| {
            store
                .register_tries("local:os-v2.conf", DEFAULT_BOOT_TRIES, Some(2), 100)
                .map_err(|e| abi::Error::because(e.to_errno(), e.to_string()))
        })
        .unwrap();
        assert_eq!(rec.tries_left, 3);
        assert_eq!(updated.entries["local:os-v2.conf"].release_seq, Some(2));
        assert!(dir.join(HOST_BOOT_STATE_FILE).is_file());
        assert!(dir.join(HOST_BOOT_STATE_LOCK).is_file());

        let reloaded = load_host_boot_state(&dir).unwrap();
        assert_eq!(reloaded, updated);

        let k1 = os_image::digest(b"revoked-key-1");
        let sec1 = SecurityStateRecord {
            version: SECURITY_STATE_VERSION,
            min_release_seq: 5,
            min_delegation_revocation_seq: 2,
            trust_epoch: 3,
            revoked_keys: BTreeSet::from([k1.clone()]),
            revoked_delegations: BTreeSet::from(["del-old".into()]),
            committed_trust_sha384: Some(os_image::digest(b"trust-v3")),
            updated_at_sec: 500,
            min_repo_generation: std::collections::BTreeMap::new(),
        };
        let saved1 = merge_and_save_host_security_state(&dir, &sec1).unwrap();
        assert_eq!(saved1.min_release_seq, 5);

        // Merging a lower record MUST NOT lower any floor or drop revocations.
        let lower = SecurityStateRecord {
            version: SECURITY_STATE_VERSION,
            min_release_seq: 1,
            min_delegation_revocation_seq: 0,
            trust_epoch: 1,
            revoked_keys: BTreeSet::new(),
            revoked_delegations: BTreeSet::new(),
            committed_trust_sha384: Some(os_image::digest(b"trust-v1")),
            updated_at_sec: 100,
            min_repo_generation: std::collections::BTreeMap::new(),
        };
        let merged = merge_and_save_host_security_state(&dir, &lower).unwrap();
        assert_eq!(merged.min_release_seq, 5);
        assert_eq!(merged.min_delegation_revocation_seq, 2);
        assert_eq!(merged.trust_epoch, 3);
        assert!(merged.is_key_revoked(&k1));
        assert!(merged.is_delegation_revoked("del-old"));

        let reloaded_sec = load_host_security_state(&dir).unwrap();
        assert_eq!(reloaded_sec, merged);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_sync_security_state_requires_dual_sig_rotation_and_rejects_rollback() {
        let root_seed = [0x11u8; 32];
        let root_slh_sk = crate::release::test_slh_secret_key(0x22);
        let root_pk = os_image::mldsa87_public_key_from_seed(&root_seed);
        let root_slh_pk = os_image::slh_dsa_public_key_from_secret(&root_slh_sk).unwrap();
        let rel_seed = [0x33u8; 32];
        let rel_slh_sk = crate::release::test_slh_secret_key(0x44);
        let rel_pk = os_image::mldsa87_public_key_from_seed(&rel_seed);
        let rel_slh_pk = os_image::slh_dsa_public_key_from_secret(&rel_slh_sk).unwrap();

        let mut t1 = Trust {
            epoch: 1,
            min_release_seq: 2,
            ..Trust::default()
        };
        t1.add_root_mldsa_key(&root_pk).unwrap();
        t1.add_root_slh_key(&root_slh_pk).unwrap();
        let rel_kid = t1.add_release_key(&rel_pk).unwrap();
        t1.add_release_slh_key(&rel_slh_pk).unwrap();
        let raw_t1 = serde_json::to_vec(&t1).unwrap();
        let cur_sec = security_state_from_trust(&t1, Some(&raw_t1), 1000);

        let mut t2 = t1.clone();
        t2.epoch = 2;
        t2.min_release_seq = 5;
        t2.min_delegation_revocation_seq = 1;
        t2.revoked.insert(rel_kid.clone());
        t2.revoked_delegations.insert("del-revoked".into());
        let raw_t2 = serde_json::to_vec(&t2).unwrap();

        // Unsigned update (rotation_json = None) MUST fail closed with EACCES.
        let unsigned_req = BootSyncSecurityStateReq {
            trust_json: String::from_utf8(raw_t2.clone()).unwrap(),
            rotation_json: None,
        };
        assert_eq!(
            verify_sync_security_state(&unsigned_req, Some(&raw_t1), &cur_sec, 2000)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );

        // Dual-signed TrustRotationRecord advances security floor and revocations.
        let rot = TrustRotation {
            format: "os.trust.rotation".into(),
            version: ROTATION_VERSION,
            epoch: 2,
            previous_trust_sha384: os_image::digest(&raw_t1),
            trust_b64: URL_SAFE_NO_PAD.encode(&raw_t2),
            min_delegation_revocation_seq: Some(1),
            revoked_delegations: vec!["del-revoked".into()],
        };
        let raw_rot = serde_json::to_vec(&rot).unwrap();
        let sig_mldsa =
            os_image::sign_mldsa87(SIGNING_DOMAIN_TRUST_ROTATION_V3, &raw_rot, &root_seed)
                .unwrap();
        let sig_slh = os_image::sign_slh_dsa(
            SIGNING_DOMAIN_TRUST_ROTATION_V3,
            &raw_rot,
            &root_slh_sk,
        )
        .unwrap();
        let record = TrustRotationRecord {
            payload_b64: URL_SAFE_NO_PAD.encode(&raw_rot),
            signature: RotationSignatures {
                format: "os.rotation-signatures".into(),
                version: ROTATION_VERSION,
                mldsa: sig_mldsa,
                slh: sig_slh,
            },
        };
        let signed_req = BootSyncSecurityStateReq {
            trust_json: String::from_utf8(raw_t2.clone()).unwrap(),
            rotation_json: Some(serde_json::to_string(&record).unwrap()),
        };
        let (verified_t2, verified_raw, sec2) =
            verify_sync_security_state(&signed_req, Some(&raw_t1), &cur_sec, 2000).unwrap();
        assert_eq!(verified_t2, t2);
        assert_eq!(verified_raw, raw_t2);
        assert_eq!(sec2.min_release_seq, 5);
        assert_eq!(sec2.trust_epoch, 2);
        assert!(sec2.is_key_revoked(&rel_kid));
        assert!(sec2.is_delegation_revoked("del-revoked"));

        // Replaying epoch 1->2 against already-advanced security_state (min_release_seq=6) fails.
        let mut higher_sec = sec2.clone();
        higher_sec.min_release_seq = 6;
        assert_eq!(
            verify_sync_security_state(&signed_req, Some(&raw_t1), &higher_sec, 2001)
                .unwrap_err()
                .errno,
            Errno::EINVAL
        );

        // Tampered rotation signature fails closed with EACCES.
        let mut bad_record = record;
        bad_record.signature.mldsa.signature =
            URL_SAFE_NO_PAD.encode(vec![0xAAu8; os_image::ML_DSA_87_SIGNATURE_LEN]);
        let bad_req = BootSyncSecurityStateReq {
            trust_json: String::from_utf8(raw_t2).unwrap(),
            rotation_json: Some(serde_json::to_string(&bad_record).unwrap()),
        };
        assert_eq!(
            verify_sync_security_state(&bad_req, Some(&raw_t1), &cur_sec, 2002)
                .unwrap_err()
                .errno,
            Errno::EACCES
        );
    }

    #[test]
    fn crypto_shred_luks2_host_file_destroys_headers_and_keyslots() {
        let dir = temp_state_dir("luks-shred");
        let img_path = dir.join("var-luks2.img");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&img_path)
            .unwrap();
        file.set_len(2 * 1024 * 1024).unwrap();
        let params = os_luks2::FormatOptions {
            label: "os-var".into(),
            uuid: Some("11111111-2222-4333-8444-555555555555".into()),
            sector_size: 512,
            kdf: os_luks2::kdf::KdfParams::Pbkdf2 {
                hash: "sha512".into(),
                iterations: 1_000,
            },
            digest_iterations: 1_000,
            hdr_size: Some(16_384),
            keyslots_size: Some(524_288),
            data_offset: Some(1024 * 1024),
            ..os_luks2::FormatOptions::default()
        };
        os_luks2::format_to_writer(&mut file, b"test-passphrase-123", &params).unwrap();
        file.sync_all().unwrap();
        assert!(os_luks2::is_luks2(&mut file).unwrap());
        drop(file);

        let wiped = crypto_shred_luks2_host_file(&img_path).unwrap();
        assert_eq!(wiped, 1024 * 1024);

        let mut verify = File::open(&img_path).unwrap();
        assert!(
            !os_luks2::is_luks2(&mut verify).unwrap(),
            "LUKS2 header must be unreadable after CSPRNG shred"
        );
        assert!(
            os_luks2::open_from_reader(
                &mut verify,
                b"test-passphrase-123",
                &os_luks2::kdf::KdfLimits::default(),
            )
            .is_err(),
            "old passphrase must fail after LUKS2 shred"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bless_attempt_rejects_stale_attempt_id_and_tracks_status() {
        let dir = temp_state_dir("bless");
        let mut store = BootStateStore::new();
        let cand = BootCandidate {
            qualified_id: "local:os-v1.conf".into(),
            source: BlsEntrySource::Local,
            release_seq: Some(1),
            uki_sha384: os_image::digest(b"uki-1"),
            initrd_sha384: Some(os_image::digest(b"initrd-1")),
            signature_valid: true,
        };
        let sel = store
            .begin_attempt_or_fallback(&cand.qualified_id, std::slice::from_ref(&cand), 1, 100)
            .unwrap();
        save_host_boot_state(&dir, &store).unwrap();

        let err = store
            .bless_attempt(BootBlessAction::Good, sel.attempt.attempt_id + 1, 101)
            .unwrap_err();
        assert_eq!(err.to_errno(), Errno::ESTALE);

        let (attempt, entry) = store
            .bless_attempt(BootBlessAction::Good, sel.attempt.attempt_id, 102)
            .unwrap();
        assert_eq!(attempt.status, BootAttemptStatus::Good);
        assert_eq!(entry.last_blessed_attempt_id, Some(sel.attempt.attempt_id));
        let _ = fs::remove_dir_all(&dir);
    }
}
