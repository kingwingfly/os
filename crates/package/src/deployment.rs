//! Crash-safe transactional deployment journal (`Prepared -> Verified -> Staged -> Published ->
//! Activated -> Blessed`) shared across `pacman`, `pacstrap`, and `updatectl`.
//!
//! Guarantees that interrupted installs, upgrades, or removals never leave partially written
//! DDIs in active search directories (`/var/lib/{extensions,confexts,apps}`) or corrupted DBs:
//! - Staging always writes into a hidden transaction staging directory outside search paths.
//! - Publishing backs up any overwritten target before atomic swap.
//! - Rollback and crash recovery restore backups and delete uncommitted staged/published artifacts.

use crate::error::{PackageError, Result};
use crate::resolver::InstallScope;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Lifecycle state of one atomic deployment transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentState {
    Prepared,
    Verified,
    Staged,
    Published,
    Activated,
    Blessed,
    RollingBack,
    RolledBack,
    Failed,
}

impl DeploymentState {
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Activated | Self::Blessed | Self::RolledBack | Self::Failed
        )
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        match (self, next) {
            (
                Self::Prepared,
                Self::Verified | Self::RollingBack | Self::RolledBack | Self::Failed,
            ) => true,
            (
                Self::Verified,
                Self::Staged | Self::RollingBack | Self::RolledBack | Self::Failed,
            ) => true,
            (
                Self::Staged,
                Self::Published | Self::RollingBack | Self::RolledBack | Self::Failed,
            ) => true,
            (
                Self::Published,
                Self::Activated | Self::RollingBack | Self::RolledBack | Self::Failed,
            ) => true,
            (Self::Activated, Self::Blessed | Self::RollingBack | Self::RolledBack) => true,
            (Self::RollingBack, Self::RolledBack | Self::Failed) => true,
            (a, b) if a == b => true,
            _ => false,
        }
    }
}

/// One published target artifact recorded in the journal with optional backup of prior content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublishedArtifact {
    pub target_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
}

/// One removed artifact recorded in the journal with its rollback backup path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovedArtifact {
    pub original_path: String,
    pub backup_path: String,
}

/// Persistent crash-recovery journal entry for a single transactional deployment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeploymentJournalEntry {
    pub tx_id: String,
    pub initiator: String,
    pub scope: InstallScope,
    pub state: DeploymentState,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub staged_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub published_files: Vec<PublishedArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_files: Vec<RemovedArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bls_entries: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Exclusive process-lifetime advisory lock guard serializing concurrent deployment transactions.
///
/// Backed by OS `File::try_lock()` (automatically released by the kernel on process exit or crash),
/// with a PID-liveness fallback strictly for environments where `try_lock` reports `Unsupported`.
pub struct DeploymentLockGuard {
    _file: Option<File>,
    fallback_unlink_path: Option<PathBuf>,
}

impl Drop for DeploymentLockGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.fallback_unlink_path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Best-effort parent directory `fsync` after rename/unlink for crash durability.
fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
}

/// Atomically write `bytes` to `path` via a unique sibling temp file + `sync_all` + `rename` +
/// parent directory sync.
pub fn write_atomic_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| PackageError::Journal(format!("path '{}' has no parent", path.display())))?;
    fs::create_dir_all(parent)
        .map_err(|e| PackageError::Journal(format!("mkdir {}: {e}", parent.display())))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!(".{file_name}.tmp-{seq}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(PackageError::Journal(format!(
            "write temp {}: {e}",
            tmp.display()
        )));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(PackageError::Journal(format!(
            "rename {} -> {}: {e}",
            tmp.display(),
            path.display()
        )));
    }
    sync_parent_dir(path);
    Ok(())
}

/// Crash-recoverable transactional deployment journal store rooted at `journal_dir`.
#[derive(Clone, Debug)]
pub struct DeploymentJournalStore {
    journal_dir: PathBuf,
}

impl DeploymentJournalStore {
    pub fn new(journal_dir: impl Into<PathBuf>) -> Self {
        Self {
            journal_dir: journal_dir.into(),
        }
    }

    pub fn journal_dir(&self) -> &Path {
        &self.journal_dir
    }

    pub fn staging_dir(&self, tx_id: &str) -> PathBuf {
        self.journal_dir.join(format!(".staging-{tx_id}"))
    }

    pub fn backup_dir(&self, tx_id: &str) -> PathBuf {
        self.journal_dir.join(format!(".backup-{tx_id}"))
    }

    fn tx_file(&self, tx_id: &str) -> PathBuf {
        self.journal_dir.join(format!("{tx_id}.journal.json"))
    }

    /// Acquire the exclusive process-lifetime deployment lock so concurrent writers are serialized
    /// while crashed processes never permanently wedge crash recovery.
    pub fn acquire_lock(&self, initiator: &str, now_sec: u64) -> Result<DeploymentLockGuard> {
        fs::create_dir_all(&self.journal_dir).map_err(|e| {
            PackageError::Journal(format!("mkdir {}: {e}", self.journal_dir.display()))
        })?;
        let lock_path = self.journal_dir.join(".deploy.lock");
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| {
                PackageError::Journal(format!("open lock '{}': {e}", lock_path.display()))
            })?;
        match f.try_lock() {
            Ok(()) => {
                let _ = f.set_len(0);
                let _ = f.seek(SeekFrom::Start(0));
                let _ = writeln!(
                    f,
                    "initiator={initiator} pid={} started_at={now_sec}",
                    std::process::id()
                );
                let _ = f.sync_all();
                Ok(DeploymentLockGuard {
                    _file: Some(f),
                    fallback_unlink_path: None,
                })
            }
            Err(TryLockError::WouldBlock) => Err(PackageError::Journal(format!(
                "deployment lock '{}' is busy (another transaction is active)",
                lock_path.display()
            ))),
            Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Unsupported => {
                // Fallback for WASI hosts without `flock`: store PID and reclaim stale locks whose
                // owning `/proc/<pid>` is no longer alive after a crash.
                drop(f);
                let pid_lock = self.journal_dir.join(".deploy.pidlock");
                if pid_lock.exists()
                    && let Ok(text) = fs::read_to_string(&pid_lock)
                {
                    let holder_pid = text
                        .split_whitespace()
                        .find_map(|tok| tok.strip_prefix("pid="))
                        .and_then(|v| v.parse::<u32>().ok());
                    let holder_alive = match holder_pid {
                        Some(pid) if pid == std::process::id() => true,
                        Some(pid) if Path::new("/proc").is_dir() => {
                            Path::new(&format!("/proc/{pid}")).exists()
                        }
                        _ => false,
                    };
                    if holder_alive {
                        return Err(PackageError::Journal(format!(
                            "deployment lock '{}' is busy (active pid {:?})",
                            pid_lock.display(),
                            holder_pid
                        )));
                    }
                    // Stale lock left by a dead process: reclaim it so crash recovery can proceed.
                    let _ = fs::remove_file(&pid_lock);
                }
                let mut pf = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&pid_lock)
                    .map_err(|err| {
                        PackageError::Journal(format!(
                            "deployment lock '{}' is busy ({err})",
                            pid_lock.display()
                        ))
                    })?;
                let _ = writeln!(
                    pf,
                    "initiator={initiator} pid={} started_at={now_sec}",
                    std::process::id()
                );
                let _ = pf.sync_all();
                Ok(DeploymentLockGuard {
                    _file: None,
                    fallback_unlink_path: Some(pid_lock),
                })
            }
            Err(TryLockError::Error(e)) => Err(PackageError::Journal(format!(
                "lock '{}': {e}",
                lock_path.display()
            ))),
        }
    }

    /// Start a fresh transaction in `DeploymentState::Prepared`.
    pub fn begin_tx(
        &self,
        tx_id: impl Into<String>,
        initiator: impl Into<String>,
        scope: InstallScope,
        now_sec: u64,
    ) -> Result<DeploymentJournalEntry> {
        let tx_id = tx_id.into();
        if tx_id.is_empty()
            || tx_id.len() > 128
            || tx_id.contains(['/', '\\', '\0'])
            || tx_id.contains("..")
        {
            return Err(PackageError::Journal(format!("invalid tx_id '{tx_id}'")));
        }
        let entry = DeploymentJournalEntry {
            tx_id,
            initiator: initiator.into(),
            scope,
            state: DeploymentState::Prepared,
            created_at: now_sec,
            updated_at: now_sec,
            staged_files: Vec::new(),
            published_files: Vec::new(),
            removed_files: Vec::new(),
            bls_entries: Vec::new(),
            error: None,
        };
        self.save(&entry)?;
        Ok(entry)
    }

    pub fn save(&self, entry: &DeploymentJournalEntry) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(entry)
            .map_err(|e| PackageError::Journal(format!("encode journal: {e}")))?;
        write_atomic_file(&self.tx_file(&entry.tx_id), &bytes)
    }

    pub fn load(&self, tx_id: &str) -> Result<DeploymentJournalEntry> {
        let path = self.tx_file(tx_id);
        let bytes = fs::read(&path)
            .map_err(|e| PackageError::Journal(format!("read {}: {e}", path.display())))?;
        serde_json::from_slice(&bytes)
            .map_err(|e| PackageError::Journal(format!("parse {}: {e}", path.display())))
    }

    pub fn advance(
        &self,
        entry: &mut DeploymentJournalEntry,
        next: DeploymentState,
        now_sec: u64,
    ) -> Result<()> {
        if !entry.state.can_transition_to(next) {
            return Err(PackageError::Journal(format!(
                "invalid journal state transition {:?} -> {:?}",
                entry.state, next
            )));
        }
        entry.state = next;
        entry.updated_at = now_sec;
        self.save(entry)
    }

    /// Stage `bytes` into the hidden transaction staging area outside active DDI search dirs.
    pub fn stage_file(
        &self,
        entry: &mut DeploymentJournalEntry,
        rel_name: &str,
        bytes: &[u8],
        now_sec: u64,
    ) -> Result<PathBuf> {
        if rel_name.is_empty() || rel_name.contains(['/', '\\', '\0']) || rel_name.contains("..") {
            return Err(PackageError::Journal(format!(
                "invalid staged filename '{rel_name}'"
            )));
        }
        let staged = self.staging_dir(&entry.tx_id).join(rel_name);
        write_atomic_file(&staged, bytes)?;
        entry.staged_files.push(staged.display().to_string());
        entry.updated_at = now_sec;
        self.save(entry)?;
        Ok(staged)
    }

    /// Atomically publish `staged_path` to `target_path`, backing up any existing target into
    /// the transaction backup directory so rollback can restore the exact prior file.
    pub fn publish_staged(
        &self,
        entry: &mut DeploymentJournalEntry,
        staged_path: &Path,
        target_path: &Path,
        now_sec: u64,
    ) -> Result<()> {
        let backup_path = if target_path.exists() {
            let bdir = self.backup_dir(&entry.tx_id);
            fs::create_dir_all(&bdir)
                .map_err(|e| PackageError::Journal(format!("mkdir {}: {e}", bdir.display())))?;
            let bname = format!("pub-bak-{}", entry.published_files.len());
            let bpath = bdir.join(bname);
            let existing = fs::read(target_path).map_err(|e| {
                PackageError::Journal(format!("backup read {}: {e}", target_path.display()))
            })?;
            write_atomic_file(&bpath, &existing)?;
            Some(bpath.display().to_string())
        } else {
            None
        };

        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| PackageError::Journal(format!("mkdir {}: {e}", parent.display())))?;
        }
        entry.published_files.push(PublishedArtifact {
            target_path: target_path.display().to_string(),
            backup_path,
        });
        entry.updated_at = now_sec;
        self.save(entry)?;

        if fs::rename(staged_path, target_path).is_err() {
            // Cross-filesystem fallback: atomic write + unlink staged copy.
            let bytes = fs::read(staged_path).map_err(|e| {
                PackageError::Journal(format!("read staged {}: {e}", staged_path.display()))
            })?;
            write_atomic_file(target_path, &bytes)?;
            let _ = fs::remove_file(staged_path);
        } else {
            sync_parent_dir(target_path);
        }
        Ok(())
    }

    /// Transactionally remove `target_path` after backing up its contents for rollback.
    pub fn remove_with_backup(
        &self,
        entry: &mut DeploymentJournalEntry,
        target_path: &Path,
        now_sec: u64,
    ) -> Result<()> {
        if !target_path.exists() {
            return Ok(());
        }
        let bdir = self.backup_dir(&entry.tx_id);
        fs::create_dir_all(&bdir)
            .map_err(|e| PackageError::Journal(format!("mkdir {}: {e}", bdir.display())))?;
        let bpath = bdir.join(format!("rem-bak-{}", entry.removed_files.len()));
        let existing = fs::read(target_path).map_err(|e| {
            PackageError::Journal(format!("backup read {}: {e}", target_path.display()))
        })?;
        write_atomic_file(&bpath, &existing)?;

        entry.removed_files.push(RemovedArtifact {
            original_path: target_path.display().to_string(),
            backup_path: bpath.display().to_string(),
        });
        entry.updated_at = now_sec;
        self.save(entry)?;

        fs::remove_file(target_path).map_err(|e| {
            PackageError::Journal(format!("remove {}: {e}", target_path.display()))
        })?;
        sync_parent_dir(target_path);
        Ok(())
    }

    /// Clean up staging and backup directories after the transaction reaches `Activated`/`Blessed`.
    pub fn finalize_committed(
        &self,
        entry: &mut DeploymentJournalEntry,
        final_state: DeploymentState,
        now_sec: u64,
    ) -> Result<()> {
        self.advance(entry, final_state, now_sec)?;
        let _ = fs::remove_dir_all(self.staging_dir(&entry.tx_id));
        let _ = fs::remove_dir_all(self.backup_dir(&entry.tx_id));
        Ok(())
    }

    /// Roll back an incomplete or failed transaction fail-closed:
    /// 1. Mark `DeploymentState::RollingBack` (non-terminal) before restoring.
    /// 2. Restore every removed file from backup (in reverse order); missing backups are hard errors.
    /// 3. Undo every published file (restore backup if overwritten, otherwise delete).
    /// 4. If ANY restoration/cleanup step fails, RETAIN the backup directory and `RollingBack`
    ///    journal state and return `Err` so a later recovery pass can retry without data loss.
    /// 5. Only once EVERY restoration succeeds, delete staging/backup dirs and persist `RolledBack`.
    pub fn rollback(
        &self,
        entry: &mut DeploymentJournalEntry,
        reason: impl Into<String>,
        now_sec: u64,
    ) -> Result<()> {
        let reason_str = reason.into();
        if entry.state != DeploymentState::RollingBack {
            entry.state = DeploymentState::RollingBack;
            entry.updated_at = now_sec;
            let _ = self.save(entry);
        }
        let mut rollback_errs: Vec<String> = Vec::new();

        for rem in entry.removed_files.iter().rev() {
            let orig = Path::new(&rem.original_path);
            let bak = Path::new(&rem.backup_path);
            if !bak.exists() {
                rollback_errs.push(format!(
                    "missing rollback backup '{}' for removed '{}'",
                    bak.display(),
                    orig.display()
                ));
                continue;
            }
            match fs::read(bak).and_then(|bytes| {
                write_atomic_file(orig, &bytes)
                    .map_err(|e| std::io::Error::other(e.to_string()))
            }) {
                Ok(()) => {}
                Err(e) => rollback_errs.push(format!("restore {}: {e}", orig.display())),
            }
        }

        for pub_art in entry.published_files.iter().rev() {
            let target = Path::new(&pub_art.target_path);
            match &pub_art.backup_path {
                Some(bak_str) => {
                    let bak = Path::new(bak_str);
                    if !bak.exists() {
                        rollback_errs.push(format!(
                            "missing rollback backup '{}' for overwritten '{}'",
                            bak.display(),
                            target.display()
                        ));
                        continue;
                    }
                    match fs::read(bak).and_then(|bytes| {
                        write_atomic_file(target, &bytes)
                            .map_err(|e| std::io::Error::other(e.to_string()))
                    }) {
                        Ok(()) => {}
                        Err(e) => {
                            rollback_errs.push(format!("restore {}: {e}", target.display()))
                        }
                    }
                }
                None => {
                    if target.exists() {
                        match fs::remove_file(target) {
                            Ok(()) => sync_parent_dir(target),
                            Err(e) => {
                                rollback_errs.push(format!("remove {}: {e}", target.display()));
                            }
                        }
                    }
                }
            }
        }

        if !rollback_errs.is_empty() {
            let msg = format!(
                "{reason_str}; incomplete rollback (backup retained for retry): {}",
                rollback_errs.join("; ")
            );
            entry.error = Some(msg.clone());
            entry.state = DeploymentState::RollingBack;
            entry.updated_at = now_sec;
            let _ = self.save(entry);
            return Err(PackageError::Journal(msg));
        }

        for staged in &entry.staged_files {
            let _ = fs::remove_file(staged);
        }
        let _ = fs::remove_dir_all(self.staging_dir(&entry.tx_id));
        let _ = fs::remove_dir_all(self.backup_dir(&entry.tx_id));

        entry.error = Some(reason_str);
        entry.state = DeploymentState::RolledBack;
        entry.updated_at = now_sec;
        self.save(entry)?;
        Ok(())
    }

    /// Scan `journal_dir` for any non-terminal transactions left behind by a crash and roll them
    /// back atomically before starting new work. Fails closed on corrupt journal files or failed
    /// restorations. Returns the list of recovered `tx_id`s.
    pub fn recover_incomplete(&self, now_sec: u64) -> Result<Vec<String>> {
        if !self.journal_dir.is_dir() {
            return Ok(Vec::new());
        }
        let mut recovered = Vec::new();
        let rd = fs::read_dir(&self.journal_dir).map_err(|e| {
            PackageError::Journal(format!("read_dir {}: {e}", self.journal_dir.display()))
        })?;
        let mut tx_ids = Vec::new();
        for item in rd {
            let item = item.map_err(|e| {
                PackageError::Journal(format!("read_dir entry {}: {e}", self.journal_dir.display()))
            })?;
            let name = item.file_name().to_string_lossy().into_owned();
            if let Some(tx_id) = name.strip_suffix(".journal.json") {
                tx_ids.push(tx_id.to_string());
            }
        }
        tx_ids.sort();
        for tx_id in tx_ids {
            let mut entry = self.load(&tx_id)?;
            if !entry.state.is_terminal() {
                self.rollback(
                    &mut entry,
                    "recovered interrupted transaction from prior crash",
                    now_sec,
                )?;
                recovered.push(tx_id);
            }
        }
        Ok(recovered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_rollback_and_crash_recovery_restore_prior_state() {
        let base = std::env::temp_dir().join(format!(
            "os-pkg-journal-test-{}",
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let store = DeploymentJournalStore::new(base.join("journal"));
        let ext_dir = base.join("extensions");
        fs::create_dir_all(&ext_dir).unwrap();
        let existing = ext_dir.join("tools_1.0.raw");
        let brand_new = ext_dir.join("extra_1.0.raw");
        fs::write(&existing, b"original-v1-bytes").unwrap();

        let lock = store.acquire_lock("pacman", 100).unwrap();
        // Second lock attempt fails cleanly while held.
        assert!(store.acquire_lock("pacman", 101).is_err());
        drop(lock);
        // After lock release (or process exit), lock re-acquires cleanly even though file remains.
        let _lock = store.acquire_lock("pacman", 102).unwrap();

        let mut tx = store
            .begin_tx("tx-001", "pacman", InstallScope::System, 100)
            .unwrap();
        store.advance(&mut tx, DeploymentState::Verified, 101).unwrap();
        let s1 = store
            .stage_file(&mut tx, "tools_1.0.raw", b"new-v2-bytes", 102)
            .unwrap();
        let s2 = store
            .stage_file(&mut tx, "extra_1.0.raw", b"brand-new-bytes", 102)
            .unwrap();
        store.advance(&mut tx, DeploymentState::Staged, 102).unwrap();
        store.publish_staged(&mut tx, &s1, &existing, 103).unwrap();
        store.publish_staged(&mut tx, &s2, &brand_new, 103).unwrap();
        store.advance(&mut tx, DeploymentState::Published, 103).unwrap();

        assert_eq!(fs::read(&existing).unwrap(), b"new-v2-bytes");
        assert_eq!(fs::read(&brand_new).unwrap(), b"brand-new-bytes");

        // Simulate crash before `Activated` -> `recover_incomplete` rolls back cleanly!
        let recovered = store.recover_incomplete(200).unwrap();
        assert_eq!(recovered, vec!["tx-001".to_string()]);
        assert_eq!(fs::read(&existing).unwrap(), b"original-v1-bytes");
        assert!(!brand_new.exists());
        assert_eq!(store.load("tx-001").unwrap().state, DeploymentState::RolledBack);

        // Verify failed rollback RETAINS backup material and keeps non-terminal `RollingBack`!
        let mut tx2 = store
            .begin_tx("tx-002", "pacman", InstallScope::System, 210)
            .unwrap();
        let s3 = store
            .stage_file(&mut tx2, "tools_1.0.raw", b"v3-bytes", 211)
            .unwrap();
        store.publish_staged(&mut tx2, &s3, &existing, 212).unwrap();
        let bak_file = PathBuf::from(tx2.published_files[0].backup_path.clone().unwrap());
        let saved_bak = fs::read(&bak_file).unwrap();
        fs::remove_file(&bak_file).unwrap();
        assert!(store.rollback(&mut tx2, "injected failure", 213).is_err());
        assert_eq!(store.load("tx-002").unwrap().state, DeploymentState::RollingBack);
        assert!(store.backup_dir("tx-002").is_dir());
        // Restore backup file -> subsequent crash recovery succeeds and cleans up!
        fs::write(&bak_file, &saved_bak).unwrap();
        let rec2 = store.recover_incomplete(214).unwrap();
        assert_eq!(rec2, vec!["tx-002".to_string()]);
        assert_eq!(fs::read(&existing).unwrap(), b"original-v1-bytes");
        assert_eq!(store.load("tx-002").unwrap().state, DeploymentState::RolledBack);

        let _ = fs::remove_dir_all(&base);
    }
}
