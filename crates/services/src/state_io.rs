//! Atomic, schema-version-checked persistence helpers for user state files (Contract v2 §2.12).
//!
//! Enforces two invariants across all versioned user state files (`desktop-layout.json`,
//! `places.json`, `settings.json`, `files.json`, recovery drafts):
//! 1. Schema versions are inspected as full `u64` integers (never narrowed via `as u32` or
//!    `u32::try_from`, which would misclassify versions > `u32::MAX` as older/corrupt).
//! 2. Saves acquire a per-file lock, recheck the on-disk schema version immediately before
//!    `rename`, and fail with `ErrorKind::InvalidData` instead of clobbering a newer schema.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LOCK_MAX_ATTEMPTS: usize = 30;
const LOCK_RETRY_DELAY: Duration = Duration::from_millis(10);
const LOCK_STALE_AGE_MS: u64 = 30_000;
const LOCK_MAX_RECLAIM_ROUNDS: usize = 2;

static STALE_SEQ: AtomicU64 = AtomicU64::new(1);

fn current_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
}

/// WASI-safe process ID lookup (NEVER calls `std::process::id()` on `wasm32-wasip1`, where it traps).
pub(crate) fn current_pid() -> u32 {
    #[cfg(target_os = "wasi")]
    {
        #[link(wasm_import_module = "wasix_32v1")]
        unsafe extern "C" {
            fn proc_id(pid: *mut u32) -> u32;
        }
        let mut pid = 0u32;
        // SAFETY: scalar out-pointer valid for the duration of the import call.
        if unsafe { proc_id(&mut pid) } == 0 && pid != 0 {
            return pid;
        }
        if let Ok(reply) = os_posix::batch(&[abi::Call::Getpid])
            && let Some(Ok(val)) = reply.results.into_iter().next().map(|r| r.into_result())
            && let Some(p) = val
                .as_u64()
                .or_else(|| val.get("pid").and_then(|v| v.as_u64()))
                .and_then(|v| u32::try_from(v).ok())
            && p != 0
        {
            return p;
        }
        0
    }
    #[cfg(not(target_os = "wasi"))]
    {
        std::process::id()
    }
}

fn parse_lock_metadata(text: &str) -> Option<(u32, u64)> {
    let mut parts = text.split_whitespace();
    let pid = parts.next()?.parse::<u32>().ok()?;
    let epoch_ms = parts.next()?.parse::<u64>().ok()?;
    Some((pid, epoch_ms))
}

fn lock_is_stale(lock_path: &Path, now_ms: u64) -> bool {
    let text = match fs::read_to_string(lock_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(_) => return false,
    };
    if let Some((pid, epoch_ms)) = parse_lock_metadata(&text) {
        if epoch_ms > 0 && now_ms.saturating_sub(epoch_ms) > LOCK_STALE_AGE_MS {
            return true;
        }
        if pid > 0 && Path::new("/proc").is_dir() {
            match fs::metadata(format!("/proc/{pid}/status")) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return true,
                _ => {}
            }
        }
        return false;
    }
    // Unparseable or empty lockfile (e.g. crash between O_CREAT|O_EXCL and write):
    // reclaim once its file mtime age exceeds the stale threshold.
    if let Ok(meta) = fs::metadata(lock_path)
        && let Ok(mtime) = meta.modified()
        && let Ok(mtime_dur) = mtime.duration_since(UNIX_EPOCH)
    {
        let mtime_ms = mtime_dur.as_millis().min(u64::MAX as u128) as u64;
        if now_ms.saturating_sub(mtime_ms) > LOCK_STALE_AGE_MS {
            return true;
        }
    }
    false
}

fn try_reclaim_stale_lock(lock_path: &Path, my_pid: u32, now_ms: u64) -> bool {
    if !lock_is_stale(lock_path, now_ms) {
        return false;
    }
    let Some(parent) = lock_path.parent() else {
        return false;
    };
    let base = lock_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(".state.lock");
    let seq = STALE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stale_path = parent.join(format!("{base}.stale.{my_pid}.{now_ms:x}.{seq}"));
    match fs::rename(lock_path, &stale_path) {
        Ok(()) => {
            let _ = fs::remove_file(&stale_path);
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

struct StateLockGuard {
    path: PathBuf,
}

impl StateLockGuard {
    fn acquire(target: &Path) -> io::Result<Self> {
        let parent = target
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent dir"))?;
        let base = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json");
        let lock_path = parent.join(format!(".{base}.lock"));
        let my_pid = current_pid();
        for round in 0..=LOCK_MAX_RECLAIM_ROUNDS {
            for attempt in 0..LOCK_MAX_ATTEMPTS {
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(all(unix, not(target_os = "wasi")))]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o600);
                }
                match opts.open(&lock_path) {
                    Ok(mut f) => {
                        set_mode(&lock_path, 0o600);
                        let _ = writeln!(f, "{} {}", my_pid, current_epoch_ms());
                        let _ = f.sync_all();
                        return Ok(Self { path: lock_path });
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        if attempt + 1 < LOCK_MAX_ATTEMPTS {
                            std::thread::sleep(LOCK_RETRY_DELAY);
                            continue;
                        }
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            if round < LOCK_MAX_RECLAIM_ROUNDS
                && try_reclaim_stale_lock(&lock_path, my_pid, current_epoch_ms())
            {
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("{} is locked by another writer", target.display()),
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("{} is locked by another writer", target.display()),
        ))
    }
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) fn set_mode(path: &Path, mode: u16) {
    #[cfg(target_os = "wasi")]
    {
        let _ = os_posix::chmod(path, u32::from(mode));
    }
    #[cfg(all(unix, not(target_os = "wasi")))]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(u32::from(mode)));
    }
    #[cfg(not(any(unix, target_os = "wasi")))]
    {
        let _ = (path, mode);
    }
}

/// Extract the full `u64` `"version"` field from a JSON document without narrowing to `u32`.
pub(crate) fn parse_json_schema_version(bytes: &[u8]) -> Option<u64> {
    let raw: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    raw.get("version").and_then(serde_json::Value::as_u64)
}

/// Read the current on-disk schema version of `path`, distinguishing `NotFound` (`Ok(None)`)
/// from real I/O errors (`Err`).
pub(crate) fn read_on_disk_schema_version(path: &Path) -> io::Result<Option<u64>> {
    match fs::read(path) {
        Ok(bytes) => Ok(parse_json_schema_version(&bytes)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Atomically write `bytes` to `path` (`0600` temp file + `fsync` + lock-protected on-disk
/// version recheck + `rename`), refusing to overwrite any on-disk file whose `version` exceeds
/// `supported_version`.
pub(crate) fn atomic_write_versioned_json(
    path: &Path,
    bytes: &[u8],
    supported_version: u64,
    label: &str,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent dir"))?;
    fs::create_dir_all(parent)?;
    set_mode(parent, 0o700);
    if let Some(grandparent) = parent.parent()
        && grandparent.file_name().and_then(|n| n.to_str()) == Some(".config")
    {
        set_mode(grandparent, 0o700);
    }

    let _lock = StateLockGuard::acquire(path)?;

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let tmp_seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let base = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let tmp_path = parent.join(format!(".{base}.tmp.{tmp_stamp:x}.{tmp_seq}"));

    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(all(unix, not(target_os = "wasi")))]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        set_mode(&tmp_path, 0o600);
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        // Recheck on-disk schema version immediately before rename under lock (Contract §2.12).
        if let Some(on_disk_version) = read_on_disk_schema_version(path)?
            && on_disk_version > supported_version
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{label} uses newer version {on_disk_version} (supported {supported_version})"
                ),
            ));
        }

        fs::rename(&tmp_path, path)?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        if let Ok(committed) = fs::File::open(path) {
            let _ = committed.sync_all();
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_lock_recovery_reclaims_dead_pid_and_expired_timestamp_but_preserves_live_lock() {
        let dir = std::env::temp_dir().join(format!("os-state-io-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("settings.json");
        let lock_path = dir.join(".settings.json.lock");

        // 1. Dead PID lockfile is reclaimed atomically.
        fs::write(&lock_path, format!("999999999 {}\n", current_epoch_ms())).unwrap();
        atomic_write_versioned_json(&target, br#"{"version":1}"#, 1, "settings").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), r#"{"version":1}"#);
        assert!(!lock_path.exists());

        // 2. Expired timestamp (>30s old, even with live PID) is reclaimed atomically.
        let old_ts = current_epoch_ms().saturating_sub(LOCK_STALE_AGE_MS + 5_000);
        fs::write(&lock_path, format!("{} {}\n", current_pid(), old_ts)).unwrap();
        atomic_write_versioned_json(&target, br#"{"version":1,"ok":true}"#, 1, "settings").unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            r#"{"version":1,"ok":true}"#
        );
        assert!(!lock_path.exists());

        // 3. Fresh lock held by live PID MUST NOT be stolen (fails WouldBlock).
        fs::write(
            &lock_path,
            format!("{} {}\n", current_pid(), current_epoch_ms()),
        )
        .unwrap();
        let err = atomic_write_versioned_json(&target, br#"{"version":1,"bad":true}"#, 1, "settings")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert!(lock_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
