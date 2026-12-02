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
                    let _ = writeln!(f, "{}", std::process::id());
                    return Ok(Self { path: lock_path });
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    if attempt + 1 < LOCK_MAX_ATTEMPTS {
                        std::thread::sleep(LOCK_RETRY_DELAY);
                        continue;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        format!("{} is locked by another writer", target.display()),
                    ));
                }
                Err(e) => return Err(e),
            }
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
