//! CSI v1.9 Identity + Controller plugin (`OsCsiController<C: ClusterStore>`).

use crate::fencing::{
    CsiSnapshotRecord, CsiVolumeKind, CsiVolumeRecord, VolumeAttachmentRecord, VolumeState,
    acquire_volume_publish_lease, csi_attachment_key, csi_fence_key, csi_ro_attachments_prefix,
    csi_snapshot_key, csi_snapshot_name_key, csi_snapshots_prefix, csi_volume_key,
    csi_volume_name_key, csi_volumes_prefix, get_exact_kv, list_prefix_kvs, map_cluster_err,
    release_volume_publish_lease, sha256_hex,
};
use crate::spec::*;
use crate::{CSI_DRIVER_NAME, CSI_DRIVER_VERSION};
use abi::Errno;
use abi::fs::Timespec;
use cowtree::{
    ForkRequest, HeadStore, KeyEpochUpdate, VolumeCryptoContext, VolumeDek, VolumeEncryptionMeta,
    VolumeEncryptionMode, VolumeId,
};
use os_cluster_state::fencing::{decode_record, encode_record};
use os_cluster_state::{
    ClusterCall, ClusterReply, Compare, CompareOp, CompareTarget, RangeEnd, TxnOp,
};
use os_cluster_state::{ClusterGrant, ClusterStore};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, RawBlockVolume};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_VOLUME_CAPACITY_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_BLOCK_SIZE: u32 = 4096;
pub const DEFAULT_PUBLISH_LEASE_TTL_SECS: u64 = 30;
pub const TOPOLOGY_KEY_NODE: &str = "topology.cowfs.csi.os.dev/node";

pub type ClockFn = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock_secs() -> ClockFn {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000)
    })
}

#[derive(Clone)]
pub struct CsiControllerConfig {
    pub tenant: String,
    pub grant: ClusterGrant,
    pub store_dir: PathBuf,
    pub lease_ttl_secs: u64,
    pub enable_controller_capability: bool,
    /// When set, volumes created against this store are node-local to this node ID,
    /// advertised in `accessible_topology`, and enforced at `ControllerPublishVolume` (`CLOUD2-P2-13`).
    pub local_node_topology: Option<String>,
    /// Whether standard CSI `NodePublishVolume` supports `AccessType::Block` (false by default;
    /// userspace NBD block attachments use `/os.csi.NativeNode/PublishForShim`, `CLOUD2-P2-12`).
    pub standard_block_publish: bool,
    /// Path to the `0600` controller PQC key bundle (`ML-KEM-1024` + `ML-DSA-87`) required to
    /// provision `Encrypted` CowFS volumes (the default unless `os.csi/encryption_mode=public_unencrypted`
    /// is explicitly requested). Missing or insecure bundles fail closed with `PermissionDenied`.
    pub key_bundle_path: Option<PathBuf>,
    /// Optional directory where durable `0600` `KeyEpochUpdate` wrap manifests are persisted
    /// (defaults to `<store_dir>/key-wraps`).
    pub key_wrap_dir: Option<PathBuf>,
    pub clock: ClockFn,
}

impl CsiControllerConfig {
    pub fn new(tenant: impl Into<String>, grant: ClusterGrant, store_dir: PathBuf) -> Self {
        Self {
            tenant: tenant.into(),
            grant,
            store_dir,
            lease_ttl_secs: DEFAULT_PUBLISH_LEASE_TTL_SECS,
            enable_controller_capability: true,
            local_node_topology: None,
            standard_block_publish: false,
            key_bundle_path: None,
            key_wrap_dir: None,
            clock: system_clock_secs(),
        }
    }
}

fn encryption_mode_str(mode: VolumeEncryptionMode) -> &'static str {
    match mode {
        VolumeEncryptionMode::Encrypted => "encrypted",
        VolumeEncryptionMode::PublicUnencrypted => "public_unencrypted",
    }
}

fn parse_encryption_mode_param(raw: &str) -> CsiResult<VolumeEncryptionMode> {
    match raw {
        "encrypted" => Ok(VolumeEncryptionMode::Encrypted),
        "public_unencrypted" => Ok(VolumeEncryptionMode::PublicUnencrypted),
        other => Err(CsiError::invalid_argument(format!(
            "unsupported os.csi/encryption_mode '{other}'"
        ))),
    }
}

fn ensure_private_wrap_dir(wrap_path: &Path) -> Result<(), Errno> {
    if let Some(parent) = wrap_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(parent).map_err(|_| Errno::EIO)?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

const MAX_WRAP_MIGRATE_BYTES: usize = 4 * 1024 * 1024;
static MIGRATE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn normalize_wrap_path(path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let parent_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(canon_parent) = std::fs::canonicalize(parent_dir) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

fn wrap_paths_match(a: &Path, b: &Path) -> bool {
    a == b || normalize_wrap_path(a) == normalize_wrap_path(b)
}

fn sync_parent_dir(path: &Path) -> Result<(), Errno> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent)
        .and_then(|d| d.sync_all())
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            _ => Errno::EIO,
        })
}

fn read_regular_wrap_file_0600_bounded(path: &Path) -> Result<Vec<u8>, Errno> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            _ if e.raw_os_error() == Some(libc::ELOOP) => Errno::EACCES,
            _ => Errno::EIO,
        })?;
    let meta = file.metadata().map_err(|_| Errno::EIO)?;
    if !meta.file_type().is_file() || (meta.mode() & 0o077) != 0 {
        return Err(Errno::EACCES);
    }
    if meta.len() > MAX_WRAP_MIGRATE_BYTES as u64 {
        return Err(Errno::EFBIG);
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take((MAX_WRAP_MIGRATE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| Errno::EIO)?;
    if buf.len() > MAX_WRAP_MIGRATE_BYTES {
        return Err(Errno::EFBIG);
    }
    Ok(buf)
}

fn existing_wrap_matches_0600(dst: &Path, expected: &[u8]) -> Result<bool, Errno> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let smeta = match std::fs::symlink_metadata(dst) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(Errno::EACCES),
        Err(_) => return Err(Errno::EIO),
    };
    if smeta.file_type().is_symlink() || !smeta.file_type().is_file() {
        return Err(Errno::EACCES);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dst)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            _ if e.raw_os_error() == Some(libc::ELOOP) => Errno::EACCES,
            _ => Errno::EIO,
        })?;
    let meta = file.metadata().map_err(|_| Errno::EIO)?;
    if !meta.file_type().is_file() || (meta.mode() & 0o777) != 0o600 {
        return Err(Errno::EACCES);
    }
    if meta.len() != expected.len() as u64 {
        return Err(Errno::EEXIST);
    }
    let mut existing = Vec::with_capacity(expected.len());
    (&file)
        .take((MAX_WRAP_MIGRATE_BYTES + 1) as u64)
        .read_to_end(&mut existing)
        .map_err(|_| Errno::EIO)?;
    if existing != expected {
        return Err(Errno::EEXIST);
    }
    file.sync_all().map_err(|_| Errno::EIO)?;
    sync_parent_dir(dst)?;
    Ok(true)
}

/// Atomically copy a private `0600` wrap manifest from `src` to `dst` without overwriting any
/// conflicting existing file: writes a sibling temp file with `0600` + `O_EXCL` + `O_NOFOLLOW`,
/// calls `sync_all()`, publishes via `hard_link` (never clobbering an existing distinct target),
/// removes the temp path, and fsyncs the parent directory.
fn copy_wrap_file_atomic_0600(src: &Path, dst: &Path) -> Result<(), Errno> {
    if wrap_paths_match(src, dst) {
        return Err(Errno::EINVAL);
    }
    let src_bytes = read_regular_wrap_file_0600_bounded(src)?;
    ensure_private_wrap_dir(dst)?;
    if existing_wrap_matches_0600(dst, &src_bytes)? {
        return Ok(());
    }
    let dst_parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("wrap");
    let seq = MIGRATE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = dst_parent.join(format!(
        ".{fname}.migrate-{}-{seq}.tmp",
        std::process::id()
    ));
    os_nbd::volume_crypto::write_private_file_0600_exclusive(&tmp_path, &src_bytes)?;
    match std::fs::hard_link(&tmp_path, dst) {
        Ok(()) => {
            let _ = std::fs::remove_file(&tmp_path);
            sync_parent_dir(dst)?;
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_path);
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                if existing_wrap_matches_0600(dst, &src_bytes)? {
                    return Ok(());
                }
                return Err(Errno::EEXIST);
            }
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                Err(Errno::EACCES)
            } else {
                Err(Errno::EIO)
            }
        }
    }
}

/// Remove a regular `.update.json` wrap file (ignoring `NotFound`) and fsync its parent directory.
/// Refuses symlinks and non-regular files with `Errno::EACCES`.
fn remove_regular_wrap_file(wrap_path: &Path) -> Result<(), Errno> {
    match std::fs::symlink_metadata(wrap_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(Errno::EACCES);
            }
            match std::fs::remove_file(wrap_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(Errno::EACCES);
                }
                Err(_) => return Err(Errno::EIO),
            }
            if let Some(parent) = wrap_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = std::fs::File::open(parent).and_then(|d| d.sync_all());
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(Errno::EACCES),
        Err(_) => Err(Errno::EIO),
    }
}

/// Generate a fresh CSPRNG child DEK and signed `KeyEpochUpdate` at
/// `new_key_epoch = max(key_epoch + 1, min_write_epoch)` for a freshly forked encrypted CSI
/// clone, preserving all inherited parent/ancestor `(lineage, epoch) -> dek` entries inside the
/// child's sealed `COWK` v2 `LineageKeyring`, durably write its `0600` wrap manifest, and clear
/// `rekey_required` on the child SQLite head (Wave E H5-native).
fn seal_forked_child_wrap_and_rotate(
    hs: &NativeSqliteHeadStore,
    vid: &VolumeId,
    fork_meta: &VolumeEncryptionMeta,
    key_bundle_path: &Path,
    src_wrap_path: &Path,
    child_wrap_path: &Path,
) -> Result<(), Errno> {
    if child_wrap_path == src_wrap_path {
        return Err(Errno::EINVAL);
    }
    fork_meta.validate()?;
    if fork_meta.mode != VolumeEncryptionMode::Encrypted {
        return Err(Errno::EINVAL);
    }
    let bundle = os_nbd::volume_crypto::NativeVolumeKeyBundle::load_from_file_0600(key_bundle_path)?;
    let parent_ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
        key_bundle_path,
        src_wrap_path,
        None,
        true,
    )?;
    let parent_kr = parent_ctx.keyring.as_ref().ok_or(Errno::EACCES)?;
    let child_lineage = fork_meta.origin_lineage_id;
    let child_epoch = fork_meta
        .key_epoch
        .checked_add(1)
        .ok_or(Errno::EFBIG)?
        .max(fork_meta.min_write_epoch);

    let child_dek = VolumeDek::generate()?;
    let mut child_kr = (**parent_kr).clone();
    child_kr.insert(child_lineage, child_epoch, child_dek.clone())?;
    let sealed_keyring = child_kr.seal_keyring(child_lineage, child_epoch, &child_dek)?;
    let (stored_wrap, _commit) =
        bundle.wrap_dek(child_lineage, child_epoch, &child_dek, bundle.kem_pk())?;
    drop(child_dek);

    let update = KeyEpochUpdate {
        origin_lineage_id: child_lineage,
        new_key_epoch: child_epoch,
        wraps: vec![stored_wrap],
        sealed_keyring,
    };
    update.validate()?;
    let upd_bytes = serde_json::to_vec_pretty(&update).map_err(|_| Errno::EIO)?;
    ensure_private_wrap_dir(child_wrap_path)?;
    // Caller holds `backing_lock(&volume_id)` and verified the child is either freshly forked from
    // `ENOENT` or resuming an unmodified `rekey_required == true` `Provisioning` reservation.
    remove_regular_wrap_file(child_wrap_path)?;
    os_nbd::volume_crypto::write_private_file_0600_exclusive(child_wrap_path, &upd_bytes)?;
    if let Err(e) = hs.complete_local_key_rotation(vid, child_lineage, child_epoch) {
        let _ = remove_regular_wrap_file(child_wrap_path);
        return Err(e);
    }
    Ok(())
}

/// CSI v1.9 Identity + Controller plugin generic over `ClusterStore`.
pub struct OsCsiController<C: ClusterStore + Send + Sync + 'static> {
    store: Arc<C>,
    cfg: CsiControllerConfig,
}

impl<C: ClusterStore + Send + Sync + 'static> OsCsiController<C> {
    pub fn new(store: Arc<C>, cfg: CsiControllerConfig) -> Self {
        let _ = std::fs::create_dir_all(&cfg.store_dir);
        Self { store, cfg }
    }

    pub fn store_dir(&self) -> &Path {
        &self.cfg.store_dir
    }

    fn volume_wrap_path(&self, volume_id: &str) -> PathBuf {
        let wrap_dir = self
            .cfg
            .key_wrap_dir
            .clone()
            .unwrap_or_else(|| self.cfg.store_dir.join("key-wraps"));
        wrap_dir.join(format!("{}.update.json", sha256_hex(volume_id)))
    }

    fn snapshot_wrap_path(&self, snapshot_id: &str) -> PathBuf {
        let wrap_dir = self
            .cfg
            .key_wrap_dir
            .clone()
            .unwrap_or_else(|| self.cfg.store_dir.join("key-wraps"));
        wrap_dir.join(format!("snap-{}.update.json", sha256_hex(snapshot_id)))
    }

    async fn scan_all_prefix_kvs(
        &self,
        prefix: &str,
    ) -> CsiResult<Vec<os_cluster_state::KeyValue>> {
        let mut out = Vec::new();
        let mut revision = 0u64;
        let mut last: Option<String> = None;
        loop {
            let (pinned, page, more) = os_cluster_state::range::scan_page(
                &*self.store,
                &self.cfg.grant,
                prefix,
                last.as_deref(),
                revision,
                256,
                self.now_secs(),
            )
            .await
            .map_err(map_cluster_err)?;
            revision = pinned;
            for kv in page {
                last = Some(kv.key.clone());
                out.push(kv);
            }
            if !more {
                return Ok(out);
            }
        }
    }

    /// Wave E New High 2: before unlinking or overwriting `target_wrap_path`, inspect every OTHER
    /// persisted CSI volume and snapshot record in this tenant. If any other record still
    /// references `target_wrap_path` (e.g. a legacy pre-upgrade clone or snapshot), atomically copy
    /// the wrap file (`0600`, `sync_all` + parent-dir fsync) to that record's own unique wrap path
    /// and CAS-persist its updated record before returning. Fails closed on any error so a live
    /// shared wrap file is NEVER unlinked or overwritten.
    async fn migrate_shared_wrap_references(
        &self,
        exclude_volume_id: Option<&str>,
        exclude_snapshot_id: Option<&str>,
        target_wrap_path: &Path,
    ) -> CsiResult<()> {
        let vol_prefix = csi_volumes_prefix(&self.cfg.tenant)?;
        let snap_prefix = csi_snapshots_prefix(&self.cfg.tenant)?;
        let mut migrated = 0usize;

        for kv in self.scan_all_prefix_kvs(&vol_prefix).await? {
            let mut other: CsiVolumeRecord = decode_record(&kv).map_err(map_cluster_err)?;
            if exclude_volume_id == Some(other.volume_id.as_str()) {
                continue;
            }
            let Some(ref other_wp) = other.dek_wrap_path else {
                continue;
            };
            if !wrap_paths_match(Path::new(other_wp), target_wrap_path) {
                continue;
            }
            if other.state == VolumeState::Deleting {
                return Err(CsiError::new(
                    CsiStatusCode::Aborted,
                    format!(
                        "wrap file is still referenced by deleting volume {}",
                        other.volume_id
                    ),
                ));
            }
            let dest_wrap = self.volume_wrap_path(&other.volume_id);
            if wrap_paths_match(&dest_wrap, target_wrap_path) {
                return Err(CsiError::failed_precondition(format!(
                    "cannot migrate shared wrap for volume {} onto the same path",
                    other.volume_id
                )));
            }
            let src = target_wrap_path.to_path_buf();
            let dst = dest_wrap.clone();
            tokio::task::spawn_blocking(move || copy_wrap_file_atomic_0600(&src, &dst))
                .await
                .map_err(|e| CsiError::internal(format!("wrap migration task panicked: {e}")))?
                .map_err(map_errno_to_csi)?;
            other.dek_wrap_path = Some(dest_wrap.to_string_lossy().into_owned());
            self.catalog_txn(
                vec![at_revision(&kv.key, kv.mod_revision)],
                vec![put(&kv.key, &other)?],
            )
            .await?;
            migrated += 1;
        }

        for kv in self.scan_all_prefix_kvs(&snap_prefix).await? {
            let mut snap: CsiSnapshotRecord = decode_record(&kv).map_err(map_cluster_err)?;
            if exclude_snapshot_id == Some(snap.snapshot_id.as_str()) {
                continue;
            }
            let matches_explicit = snap
                .dek_wrap_path
                .as_deref()
                .is_some_and(|wp| wrap_paths_match(Path::new(wp), target_wrap_path));
            let matches_legacy_implicit = snap.dek_wrap_path.is_none()
                && exclude_volume_id == Some(snap.source_volume_id.as_str())
                && snap.encryption_mode == Some(VolumeEncryptionMode::Encrypted);
            if !matches_explicit && !matches_legacy_implicit {
                continue;
            }
            if snap.state == VolumeState::Deleting {
                return Err(CsiError::new(
                    CsiStatusCode::Aborted,
                    format!(
                        "wrap file is still referenced by deleting snapshot {}",
                        snap.snapshot_id
                    ),
                ));
            }
            let dest_wrap = self.snapshot_wrap_path(&snap.snapshot_id);
            if wrap_paths_match(&dest_wrap, target_wrap_path) {
                return Err(CsiError::failed_precondition(format!(
                    "cannot migrate shared wrap for snapshot {} onto the same path",
                    snap.snapshot_id
                )));
            }
            let src = target_wrap_path.to_path_buf();
            let dst = dest_wrap.clone();
            tokio::task::spawn_blocking(move || copy_wrap_file_atomic_0600(&src, &dst))
                .await
                .map_err(|e| CsiError::internal(format!("wrap migration task panicked: {e}")))?
                .map_err(map_errno_to_csi)?;
            snap.dek_wrap_path = Some(dest_wrap.to_string_lossy().into_owned());
            self.catalog_txn(
                vec![at_revision(&kv.key, kv.mod_revision)],
                vec![put(&kv.key, &snap)?],
            )
            .await?;
            migrated += 1;
        }

        if migrated > 0 {
            for kv in self.scan_all_prefix_kvs(&vol_prefix).await? {
                let other: CsiVolumeRecord = decode_record(&kv).map_err(map_cluster_err)?;
                if exclude_volume_id != Some(other.volume_id.as_str())
                    && other
                        .dek_wrap_path
                        .as_deref()
                        .is_some_and(|wp| wrap_paths_match(Path::new(wp), target_wrap_path))
                {
                    return Err(CsiError::new(
                        CsiStatusCode::Aborted,
                        format!(
                            "wrap file concurrently referenced by volume {}",
                            other.volume_id
                        ),
                    ));
                }
            }
            for kv in self.scan_all_prefix_kvs(&snap_prefix).await? {
                let snap: CsiSnapshotRecord = decode_record(&kv).map_err(map_cluster_err)?;
                if exclude_snapshot_id != Some(snap.snapshot_id.as_str())
                    && snap
                        .dek_wrap_path
                        .as_deref()
                        .is_some_and(|wp| wrap_paths_match(Path::new(wp), target_wrap_path))
                {
                    return Err(CsiError::new(
                        CsiStatusCode::Aborted,
                        format!(
                            "wrap file concurrently referenced by snapshot {}",
                            snap.snapshot_id
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    fn now_secs(&self) -> u64 {
        (self.cfg.clock)()
    }

    fn now_timespec(&self) -> Timespec {
        Timespec {
            sec: self.now_secs(),
            nsec: 0,
        }
    }

    async fn catalog_txn(&self, compare: Vec<Compare>, success: Vec<TxnOp>) -> CsiResult<u64> {
        match self
            .store
            .rpc(
                &self.cfg.grant,
                ClusterCall::Txn {
                    compare,
                    success,
                    failure: vec![],
                },
                self.now_secs(),
            )
            .await
            .map_err(map_cluster_err)?
        {
            ClusterReply::Txn {
                succeeded: true,
                revision,
                ..
            } => Ok(revision),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Err(CsiError::new(
                CsiStatusCode::Aborted,
                "catalog changed concurrently",
            )),
            _ => Err(CsiError::internal("unexpected catalog transaction reply")),
        }
    }

    async fn backing_lock(&self, volume: &str) -> CsiResult<std::fs::File> {
        let dir = self.cfg.store_dir.join("csi-locks");
        let name = sha256_hex(volume);
        tokio::task::spawn_blocking(move || {
            std::fs::create_dir_all(&dir)?;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(dir.join(name))?;
            file.lock()?;
            Ok::<_, std::io::Error>(file)
        })
        .await
        .map_err(|e| CsiError::internal(e.to_string()))?
        .map_err(|e| CsiError::internal(format!("lock backing volume: {e}")))
    }

    async fn catalog_page<T: serde::de::DeserializeOwned>(
        &self,
        prefix: String,
        filter: &str,
        token: &str,
        max: i32,
        include: impl Fn(&T) -> bool,
    ) -> CsiResult<(Vec<T>, String, u64)> {
        if max < 0 {
            return Err(CsiError::invalid_argument("negative max_entries"));
        }
        let invalid = || CsiError::new(CsiStatusCode::Aborted, "invalid starting_token");
        let (mut revision, mut last) = if token.is_empty() {
            (0, None)
        } else {
            if token.len() > 4096 {
                return Err(invalid());
            }
            let bytes = os_cluster_state::decode_value_b64(token).map_err(|_| invalid())?;
            let (rev, key, query): (u64, String, String) =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if rev == 0
                || !key.starts_with(&prefix)
                || !os_cluster_state::valid_cluster_key(&key)
                || query != filter
            {
                return Err(invalid());
            }
            let reply = self
                .store
                .rpc(
                    &self.cfg.grant,
                    ClusterCall::Range {
                        key: key.clone(),
                        range_end: RangeEnd::Exact,
                        revision: rev,
                        limit: Some(1),
                        keys_only: false,
                        count_only: false,
                    },
                    self.now_secs(),
                )
                .await
                .map_err(|_| invalid())?;
            let ClusterReply::Range {
                kvs,
                revision: head,
                ..
            } = reply
            else {
                return Err(invalid());
            };
            let [row] = kvs.as_slice() else {
                return Err(invalid());
            };
            if rev > head
                || key[prefix.len()..].contains('/')
                || !include(&decode_record::<T>(row).map_err(|_| invalid())?)
            {
                return Err(invalid());
            }
            (rev, Some(key))
        };
        let mut rows = Vec::new();
        let mut emitted = String::new();
        let page_size = if max > 0 {
            (max as u32).saturating_add(1).min(256)
        } else {
            256
        };
        loop {
            let (pinned, page, more) = os_cluster_state::range::scan_page(
                &*self.store,
                &self.cfg.grant,
                &prefix,
                last.as_deref(),
                revision,
                page_size,
                self.now_secs(),
            )
            .await
            .map_err(map_cluster_err)?;
            revision = pinned;
            for kv in page {
                let record = decode_record::<T>(&kv).map_err(map_cluster_err)?;
                last = Some(kv.key.clone());
                if !include(&record) {
                    continue;
                }
                if max > 0 && rows.len() == max as usize {
                    let bytes =
                        serde_json::to_vec(&(revision, emitted, filter)).map_err(|_| invalid())?;
                    return Ok((
                        rows,
                        os_cluster_state::encode_value_b64(&bytes).map_err(map_cluster_err)?,
                        revision,
                    ));
                }
                emitted = kv.key;
                rows.push(record);
            }
            if !more {
                return Ok((rows, String::new(), revision));
            }
        }
    }

    fn record_to_volume(&self, rec: &CsiVolumeRecord) -> Volume {
        let mut ctx = BTreeMap::new();
        ctx.insert("os.csi/volume_kind".into(), rec.kind.as_str().into());
        ctx.insert("os.csi/block_size".into(), rec.block_size.to_string());
        ctx.insert(
            "os.csi/capacity_bytes".into(),
            rec.capacity_bytes.to_string(),
        );
        ctx.insert(
            "os.csi/store_dir".into(),
            self.cfg.store_dir.to_string_lossy().into_owned(),
        );
        if let Some(mode) = rec.encryption_mode {
            ctx.insert(
                "os.csi/encryption_mode".into(),
                encryption_mode_str(mode).into(),
            );
        }
        if let Some(ref wp) = rec.dek_wrap_path {
            ctx.insert("os.csi/dek_wrap_path".into(), wp.clone());
        }
        let content_source = if let Some(ref sid) = rec.source_snapshot_id {
            Some(VolumeContentSource::Snapshot {
                snapshot_id: sid.clone(),
            })
        } else {
            rec.source_volume_id
                .as_ref()
                .map(|vid| VolumeContentSource::Volume {
                    volume_id: vid.clone(),
                })
        };
        let accessible_topology = rec
            .topology_node
            .as_ref()
            .map(|nid| {
                let mut segments = BTreeMap::new();
                segments.insert(TOPOLOGY_KEY_NODE.into(), nid.clone());
                vec![Topology { segments }]
            })
            .unwrap_or_default();
        Volume {
            capacity_bytes: rec.capacity_bytes as i64,
            volume_id: rec.volume_id.clone(),
            volume_context: ctx,
            content_source,
            accessible_topology,
        }
    }

    fn record_to_snapshot(rec: &CsiSnapshotRecord) -> Snapshot {
        Snapshot {
            size_bytes: rec.size_bytes as i64,
            snapshot_id: rec.snapshot_id.clone(),
            source_volume_id: rec.source_volume_id.clone(),
            creation_time: Some(Timestamp {
                seconds: rec.created_at as i64,
                nanos: 0,
            }),
            ready_to_use: rec.state == VolumeState::Ready,
        }
    }

    fn validate_capabilities_list(
        caps: &[VolumeCapability],
        expected_kind: Option<CsiVolumeKind>,
    ) -> CsiResult<CsiVolumeKind> {
        if caps.is_empty() {
            return Err(CsiError::invalid_argument(
                "volume_capabilities must not be empty",
            ));
        }
        let mut detected_kind = expected_kind;
        for cap in caps {
            if cap.access_mode.is_multi_node_multi_writer() {
                return Err(CsiError::invalid_argument(
                    "MULTI_NODE_MULTI_WRITER is not supported (single-writer fenced storage)",
                ));
            }
            if cap.access_mode == AccessMode::Unknown {
                return Err(CsiError::invalid_argument("access_mode must be specified"));
            }
            if let AccessType::Mount { mount_flags, .. } = &cap.access_type
                && os_nbd::volume_crypto::has_public_unencrypted_flag(mount_flags)
                && !cap.access_mode.is_read_only()
            {
                return Err(CsiError::permission_denied(
                    "public_unencrypted mount option requires a read-only access mode (EACCES)",
                ));
            }
            let cap_kind = match &cap.access_type {
                AccessType::Block => CsiVolumeKind::Block,
                AccessType::Mount { fs_type, .. } => {
                    if !fs_type.is_empty() && fs_type != "cowfs" {
                        return Err(CsiError::invalid_argument(format!(
                            "unsupported mount fs_type '{fs_type}' (expected 'cowfs')"
                        )));
                    }
                    CsiVolumeKind::Cowfs
                }
            };
            if let Some(prev) = detected_kind
                && prev != cap_kind
            {
                return Err(CsiError::invalid_argument(
                    "conflicting block and mount volume capabilities",
                ));
            }
            detected_kind = Some(cap_kind);
        }
        Ok(detected_kind.unwrap_or(CsiVolumeKind::Cowfs))
    }
}

fn normalized_spec(req: &CreateVolumeRequest) -> String {
    let mut capabilities: Vec<_> = req
        .volume_capabilities
        .iter()
        .map(|cap| {
            let mut flags = match &cap.access_type {
                AccessType::Mount { mount_flags, .. } => mount_flags.clone(),
                AccessType::Block => Vec::new(),
            };
            flags.sort();
            flags.dedup();
            (cap.access_mode.as_u32(), flags)
        })
        .collect();
    capabilities.sort();
    capabilities.dedup();
    let mut parameters = req.parameters.clone();
    parameters.remove("volume_kind");
    parameters.remove("block_size");
    sha256_hex(&serde_json::to_string(&(capabilities, parameters)).expect("string map"))
}

fn absent(key: &str) -> Compare {
    Compare {
        key: key.into(),
        op: CompareOp::Equal,
        target: CompareTarget::Version(0),
    }
}
fn at_revision(key: &str, rev: u64) -> Compare {
    Compare {
        key: key.into(),
        op: CompareOp::Equal,
        target: CompareTarget::ModRevision(rev),
    }
}
fn put(key: &str, record: &impl serde::Serialize) -> CsiResult<TxnOp> {
    Ok(TxnOp::Put {
        key: key.into(),
        value_b64: encode_record(record).map_err(map_cluster_err)?,
        lease_id: 0,
        prev_kv: false,
    })
}

async fn run_local_storage<T, F>(store_dir: PathBuf, f: F) -> CsiResult<T>
where
    T: Send + 'static,
    F: FnOnce(NativeSqliteHeadStore, NativePackStore) -> Result<T, Errno> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&store_dir).map_err(|_| Errno::EIO)?;
        let hs = NativeSqliteHeadStore::open(&store_dir)?;
        let ps = NativePackStore::open(&store_dir)?;
        f(hs, ps)
    })
    .await
    .map_err(|e| CsiError::internal(format!("storage worker panicked: {e}")))?
    .map_err(map_errno_to_csi)
}

fn map_errno_to_csi(e: Errno) -> CsiError {
    match e {
        Errno::EINVAL => CsiError::invalid_argument("invalid argument"),
        Errno::ENOENT => CsiError::not_found("not found"),
        Errno::EEXIST => CsiError::already_exists("already exists"),
        Errno::EBUSY | Errno::ESTALE => CsiError::failed_precondition(format!("{e:?}")),
        Errno::ENOSPC | Errno::EFBIG | Errno::E2BIG => {
            CsiError::resource_exhausted(format!("{e:?}"))
        }
        Errno::EPERM | Errno::EACCES => CsiError::permission_denied(format!("{e:?}")),
        Errno::EOPNOTSUPP => CsiError::unimplemented("operation not supported"),
        other => CsiError::internal(format!("storage error: {other:?}")),
    }
}

fn block_on_local<F: std::future::Future>(fut: F) -> F::Output {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio current_thread runtime");
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, fut)
}

impl<C: ClusterStore + Send + Sync + 'static> CsiIdentity for OsCsiController<C> {
    fn get_plugin_info<'a>(
        &'a self,
        _req: GetPluginInfoRequest,
    ) -> BoxFuture<'a, CsiResult<GetPluginInfoResponse>> {
        Box::pin(async move {
            let mut manifest = BTreeMap::new();
            manifest.insert("storage".into(), "os-cowfs".into());
            manifest.insert("raw_block".into(), "os-nbd".into());
            Ok(GetPluginInfoResponse {
                name: CSI_DRIVER_NAME.to_string(),
                vendor_version: CSI_DRIVER_VERSION.to_string(),
                manifest,
            })
        })
    }

    fn get_plugin_capabilities<'a>(
        &'a self,
        _req: GetPluginCapabilitiesRequest,
    ) -> BoxFuture<'a, CsiResult<GetPluginCapabilitiesResponse>> {
        Box::pin(async move {
            let mut service_capabilities = Vec::new();
            if self.cfg.enable_controller_capability {
                service_capabilities.push(PluginServiceCapability::ControllerService);
            }
            if self.cfg.local_node_topology.is_some() {
                service_capabilities
                    .push(PluginServiceCapability::VolumeAccessibilityConstraints);
            }
            Ok(GetPluginCapabilitiesResponse {
                service_capabilities,
            })
        })
    }

    fn probe<'a>(&'a self, _req: ProbeRequest) -> BoxFuture<'a, CsiResult<ProbeResponse>> {
        Box::pin(async move { Ok(ProbeResponse { ready: Some(true) }) })
    }
}

impl<C: ClusterStore + Send + Sync + 'static> CsiController for OsCsiController<C> {
    fn create_volume<'a>(
        &'a self,
        req: CreateVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<CreateVolumeResponse>> {
        Box::pin(async move {
            if req.name.trim().is_empty() {
                return Err(CsiError::invalid_argument("volume name must not be empty"));
            }
            let param_kind = req
                .parameters
                .get("volume_kind")
                .map(|s| {
                    CsiVolumeKind::parse(s).ok_or_else(|| {
                        CsiError::invalid_argument(format!("invalid volume_kind '{s}'"))
                    })
                })
                .transpose()?;
            let kind = Self::validate_capabilities_list(&req.volume_capabilities, param_kind)?;
            let req_enc_mode = req
                .parameters
                .get("os.csi/encryption_mode")
                .map(|s| parse_encryption_mode_param(s))
                .transpose()?;
            if kind == CsiVolumeKind::Block && req_enc_mode == Some(VolumeEncryptionMode::Encrypted)
            {
                return Err(CsiError::permission_denied(
                    "encrypted raw block CSI volumes are not supported; refusing plaintext fallback (EACCES)",
                ));
            }
            let block_size = req
                .parameters
                .get("block_size")
                .map(|s| {
                    s.parse::<u32>()
                        .map_err(|_| CsiError::invalid_argument("invalid block_size"))
                })
                .transpose()?
                .unwrap_or(DEFAULT_BLOCK_SIZE);
            if !(cowtree::RAW_VOLUME_MIN_BLOCK_SIZE..=cowtree::RAW_VOLUME_MAX_BLOCK_SIZE)
                .contains(&block_size)
                || !block_size.is_power_of_two()
            {
                return Err(CsiError::invalid_argument(
                    "block_size must be a power of 2 in 512..=65536",
                ));
            }

            let req_bytes = req
                .capacity_range
                .as_ref()
                .map(|c| {
                    if c.required_bytes < 0 || c.limit_bytes < 0 {
                        return Err(CsiError::invalid_argument("negative capacity_range"));
                    }
                    if c.limit_bytes > 0 && c.required_bytes > c.limit_bytes {
                        return Err(CsiError::invalid_argument(
                            "required_bytes exceeds limit_bytes",
                        ));
                    }
                    let wanted = if c.required_bytes > 0 {
                        c.required_bytes as u64
                    } else if c.limit_bytes > 0 {
                        (c.limit_bytes as u64).min(DEFAULT_VOLUME_CAPACITY_BYTES)
                    } else {
                        DEFAULT_VOLUME_CAPACITY_BYTES
                    };
                    Ok(wanted)
                })
                .transpose()?
                .unwrap_or(DEFAULT_VOLUME_CAPACITY_BYTES);

            let required = req
                .capacity_range
                .as_ref()
                .map_or(0, |r| r.required_bytes as u64);
            let limit = req
                .capacity_range
                .as_ref()
                .map_or(0, |r| r.limit_bytes as u64);
            let fits = |size: u64| {
                size >= required && size <= i64::MAX as u64 && (limit == 0 || size <= limit)
            };
            let now = self.now_secs();
            let now_ts = self.now_timespec();
            let tenant = &self.cfg.tenant;
            let name_hash = sha256_hex(&req.name);
            let name_key = csi_volume_name_key(tenant, &name_hash)?;
            let spec_hash = normalized_spec(&req);
            let existing_id = get_exact_kv(&*self.store, &self.cfg.grant, name_key.clone(), now)
                .await?
                .map(|kv| decode_record::<String>(&kv))
                .transpose()
                .map_err(map_cluster_err)?;
            let volume_id = existing_id.clone().unwrap_or_else(|| {
                format!(
                    "vol-{}",
                    &sha256_hex(&format!("{tenant}/{}", req.name))[..32]
                )
            });
            let vol_key = csi_volume_key(tenant, &volume_id)?;
            let (mut rec, reservation) = if existing_id.is_some() {
                let kv = get_exact_kv(&*self.store, &self.cfg.grant, vol_key.clone(), now)
                    .await?
                    .ok_or_else(|| {
                        CsiError::new(CsiStatusCode::Aborted, "volume name changed concurrently")
                    })?;
                let rec: CsiVolumeRecord = decode_record(&kv).map_err(map_cluster_err)?;
                if rec.name != req.name
                    || rec.kind != kind
                    || !fits(rec.capacity_bytes)
                    || rec.spec_hash.as_ref().is_some_and(|h| h != &spec_hash)
                    || ((req.volume_content_source.is_none()
                        || req.parameters.contains_key("block_size"))
                        && rec.block_size != block_size)
                    || self.record_to_volume(&rec).content_source != req.volume_content_source
                {
                    return Err(CsiError::already_exists(
                        "volume name has an incompatible specification",
                    ));
                }
                match rec.state {
                    VolumeState::Ready => {
                        return Ok(CreateVolumeResponse {
                            volume: self.record_to_volume(&rec),
                        });
                    }
                    VolumeState::Deleting => {
                        return Err(CsiError::new(
                            CsiStatusCode::Aborted,
                            "volume is being deleted",
                        ));
                    }
                    VolumeState::Provisioning => (rec, kv.mod_revision),
                }
            } else {
                let bs = u64::from(block_size);
                let mut size = if required == 0 && limit > 0 {
                    (req_bytes / bs * bs).max(bs)
                } else {
                    req_bytes.max(bs).div_ceil(bs) * bs
                };
                let mut effective_bs = block_size;
                let mut source_snapshot_id = None;
                let mut source_volume_id = None;
                let mut inherited_enc_mode: Option<VolumeEncryptionMode> = None;
                let mut inherited_wrap_path: Option<String> = None;
                if let Some(source) = &req.volume_content_source {
                    let (src_kind, src_size, src_bs, src_enc, src_wrap) = match source {
                        VolumeContentSource::Snapshot { snapshot_id } => {
                            let kv = get_exact_kv(
                                &*self.store,
                                &self.cfg.grant,
                                csi_snapshot_key(tenant, snapshot_id)?,
                                now,
                            )
                            .await?
                            .ok_or_else(|| CsiError::not_found("source snapshot missing"))?;
                            let src: CsiSnapshotRecord =
                                decode_record(&kv).map_err(map_cluster_err)?;
                            if src.state != VolumeState::Ready {
                                return Err(CsiError::failed_precondition(
                                    "source snapshot is not ready",
                                ));
                            }
                            let (enc, wrap) = if src.encryption_mode.is_some()
                                || src.dek_wrap_path.is_some()
                            {
                                (src.encryption_mode, src.dek_wrap_path.clone())
                            } else if let Some(vkv) = get_exact_kv(
                                &*self.store,
                                &self.cfg.grant,
                                csi_volume_key(tenant, &src.source_volume_id)?,
                                now,
                            )
                            .await?
                            {
                                let vrec: CsiVolumeRecord =
                                    decode_record(&vkv).map_err(map_cluster_err)?;
                                (vrec.encryption_mode, vrec.dek_wrap_path)
                            } else {
                                (None, None)
                            };
                            source_snapshot_id = Some(snapshot_id.clone());
                            (
                                src.volume_kind,
                                src.size_bytes,
                                src.block_size.unwrap_or(block_size),
                                enc,
                                wrap,
                            )
                        }
                        VolumeContentSource::Volume { volume_id } => {
                            let kv = get_exact_kv(
                                &*self.store,
                                &self.cfg.grant,
                                csi_volume_key(tenant, volume_id)?,
                                now,
                            )
                            .await?
                            .ok_or_else(|| CsiError::not_found("source volume missing"))?;
                            let src: CsiVolumeRecord =
                                decode_record(&kv).map_err(map_cluster_err)?;
                            if src.state != VolumeState::Ready {
                                return Err(CsiError::failed_precondition(
                                    "source volume is not ready",
                                ));
                            }
                            source_volume_id = Some(volume_id.clone());
                            (
                                src.kind,
                                src.capacity_bytes,
                                src.block_size,
                                src.encryption_mode,
                                src.dek_wrap_path,
                            )
                        }
                    };
                    if src_kind != kind
                        || (req.parameters.contains_key("block_size") && src_bs != block_size)
                    {
                        return Err(CsiError::invalid_argument(
                            "content source has incompatible volume type or block size",
                        ));
                    }
                    if let (Some(req_m), Some(src_m)) = (req_enc_mode, src_enc)
                        && req_m != src_m
                    {
                        return Err(CsiError::permission_denied(format!(
                            "cannot clone {} source volume as {} (EACCES)",
                            encryption_mode_str(src_m),
                            encryption_mode_str(req_m)
                        )));
                    }
                    if req_enc_mode == Some(VolumeEncryptionMode::Encrypted) && src_enc.is_none() {
                        return Err(CsiError::permission_denied(
                            "cannot clone unencrypted source volume as encrypted (EACCES)",
                        ));
                    }
                    inherited_enc_mode = src_enc;
                    inherited_wrap_path = src_wrap;
                    size = if kind == CsiVolumeKind::Block {
                        src_size
                    } else {
                        size.max(src_size)
                    };
                    effective_bs = src_bs;
                }
                if !fits(size) {
                    return Err(CsiError::new(
                        CsiStatusCode::OutOfRange,
                        "provisioned capacity outside requested range",
                    ));
                }
                let (encryption_mode, dek_wrap_path) = match kind {
                    CsiVolumeKind::Cowfs if req.volume_content_source.is_some() => {
                        if inherited_enc_mode == Some(VolumeEncryptionMode::Encrypted) {
                            // Wave E H5-native: encrypted CSI clones MUST mint their own fresh
                            // child DEK + wrap manifest for the child's fresh lineage rather than
                            // reusing the source volume's wrap file!
                            let kp = self.cfg.key_bundle_path.as_ref().ok_or_else(|| {
                                CsiError::permission_denied(
                                    "cloning an encrypted CowFS volume requires a 0600 controller PQC key bundle (EACCES)",
                                )
                            })?;
                            os_nbd::volume_crypto::NativeVolumeKeyBundle::load_from_file_0600(kp)
                                .map_err(|_| {
                                    CsiError::permission_denied(
                                        "invalid or insecure (expected 0600) controller PQC key bundle (EACCES)",
                                    )
                                })?;
                            if inherited_wrap_path.is_none() {
                                return Err(CsiError::permission_denied(
                                    "encrypted source volume/snapshot is missing dek_wrap_path (EACCES)",
                                ));
                            }
                            (
                                inherited_enc_mode,
                                Some(
                                    self.volume_wrap_path(&volume_id)
                                        .to_string_lossy()
                                        .into_owned(),
                                ),
                            )
                        } else {
                            (inherited_enc_mode, None)
                        }
                    }
                    CsiVolumeKind::Cowfs => {
                        // Wave E B4: default to `Encrypted` whenever `os.csi/encryption_mode` is
                        // `encrypted` or omitted; only `public_unencrypted` opts into plaintext.
                        let mode = req_enc_mode.unwrap_or(VolumeEncryptionMode::Encrypted);
                        let wrap_path = if mode == VolumeEncryptionMode::Encrypted {
                            let kp = self.cfg.key_bundle_path.as_ref().ok_or_else(|| {
                                CsiError::permission_denied(
                                    "encrypted CowFS provisioning requires a 0600 controller PQC key bundle (EACCES)",
                                )
                            })?;
                            os_nbd::volume_crypto::NativeVolumeKeyBundle::load_from_file_0600(kp)
                                .map_err(|_| {
                                    CsiError::permission_denied(
                                        "invalid or insecure (expected 0600) controller PQC key bundle (EACCES)",
                                    )
                                })?;
                            Some(
                                self.volume_wrap_path(&volume_id)
                                    .to_string_lossy()
                                    .into_owned(),
                            )
                        } else {
                            None
                        };
                        (Some(mode), wrap_path)
                    }
                    CsiVolumeKind::Block => (req_enc_mode, None),
                };
                let rec = CsiVolumeRecord {
                    volume_id: volume_id.clone(),
                    name: req.name.clone(),
                    name_hash,
                    kind,
                    capacity_bytes: size,
                    block_size: effective_bs,
                    source_snapshot_id,
                    source_volume_id,
                    encryption_mode,
                    dek_wrap_path,
                    created_at: now,
                    state: VolumeState::Provisioning,
                    spec_hash: Some(spec_hash),
                    topology_node: self.cfg.local_node_topology.clone(),
                };
                let revision = self
                    .catalog_txn(
                        vec![absent(&name_key), absent(&vol_key)],
                        vec![put(&name_key, &volume_id)?, put(&vol_key, &rec)?],
                    )
                    .await?;
                (rec, revision)
            };

            let _lock = self.backing_lock(&volume_id).await?;
            let kv = get_exact_kv(&*self.store, &self.cfg.grant, vol_key.clone(), now)
                .await?
                .ok_or_else(|| CsiError::new(CsiStatusCode::Aborted, "reservation removed"))?;
            if kv.mod_revision != reservation {
                return Err(CsiError::new(CsiStatusCode::Aborted, "reservation changed"));
            }
            // Wave E New High 2: protect any legacy clone/snapshot record still referencing this
            // deterministic per-volume wrap path BEFORE resolving sources or creating/replacing it.
            if let Some(ref wp) = rec.dek_wrap_path {
                self.migrate_shared_wrap_references(Some(&volume_id), None, Path::new(wp))
                    .await?;
            }
            let source = if let Some(sid) = &rec.source_snapshot_id {
                let kv = get_exact_kv(
                    &*self.store,
                    &self.cfg.grant,
                    csi_snapshot_key(tenant, sid)?,
                    now,
                )
                .await?
                .ok_or_else(|| CsiError::not_found("source snapshot missing"))?;
                let snap: CsiSnapshotRecord = decode_record(&kv).map_err(map_cluster_err)?;
                let src_wrap = if let Some(wp) = snap.dek_wrap_path {
                    Some(PathBuf::from(wp))
                } else if let Some(vkv) = get_exact_kv(
                    &*self.store,
                    &self.cfg.grant,
                    csi_volume_key(tenant, &snap.source_volume_id)?,
                    now,
                )
                .await?
                {
                    let vrec: CsiVolumeRecord = decode_record(&vkv).map_err(map_cluster_err)?;
                    vrec.dek_wrap_path.map(PathBuf::from)
                } else {
                    None
                };
                Some((
                    VolumeId(snap.source_volume_id),
                    Some(snap.cowfs_snapshot_name),
                    src_wrap,
                ))
            } else if let Some(svid) = rec.source_volume_id.clone() {
                let src_wrap = if let Some(vkv) = get_exact_kv(
                    &*self.store,
                    &self.cfg.grant,
                    csi_volume_key(tenant, &svid)?,
                    now,
                )
                .await?
                {
                    let vrec: CsiVolumeRecord = decode_record(&vkv).map_err(map_cluster_err)?;
                    vrec.dek_wrap_path.map(PathBuf::from)
                } else {
                    None
                };
                Some((VolumeId(svid), None, src_wrap))
            } else {
                None
            };
            let vid = VolumeId(volume_id);
            let cap = rec.capacity_bytes;
            let bs = rec.block_size;
            let rec_enc_mode = rec.encryption_mode;
            let rec_wrap_path = rec.dek_wrap_path.clone().map(PathBuf::from);
            let ctrl_key_bundle_path = self.cfg.key_bundle_path.clone();
            run_local_storage(self.cfg.store_dir.clone(), move |hs, ps| {
                block_on_local(async move {
                    // A retry may find the head created before a lost catalog response.
                    // Never overwrite a wrap belonging to an existing live volume head!
                    match hs.read_head(&vid).await {
                        Ok(existing) => {
                            if rec_enc_mode == Some(VolumeEncryptionMode::Encrypted)
                                && existing.encryption.as_ref().map(|m| m.mode)
                                    != Some(VolumeEncryptionMode::Encrypted)
                            {
                                return Err(Errno::EACCES);
                            }
                            // Complete interrupted encrypted clone rotation if we crashed between
                            // `fork_volume` (`rekey_required == true`) and `complete_local_key_rotation`.
                            if let (Some((_, _, src_wrap_opt)), Some(existing_meta)) =
                                (source.as_ref(), existing.encryption.as_ref())
                                && existing_meta.mode == VolumeEncryptionMode::Encrypted
                                && existing_meta.rekey_required
                            {
                                let kp = ctrl_key_bundle_path.as_ref().ok_or(Errno::EACCES)?;
                                let child_wrap = rec_wrap_path.as_ref().ok_or(Errno::EACCES)?;
                                if let Ok(ctx) = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
                                    kp, child_wrap, None, false,
                                ) && let Some((lin, ep)) = ctx.active_write
                                    && lin == existing_meta.origin_lineage_id
                                    && ep >= existing_meta.min_write_epoch
                                {
                                    hs.complete_local_key_rotation(&vid, lin, ep)?;
                                    return Ok(());
                                }
                                if existing.epoch == 0 && !existing.modified {
                                    let src_wrap = src_wrap_opt.as_ref().ok_or(Errno::EACCES)?;
                                    seal_forked_child_wrap_and_rotate(
                                        &hs,
                                        &vid,
                                        existing_meta,
                                        kp,
                                        src_wrap,
                                        child_wrap,
                                    )?;
                                    return Ok(());
                                }
                                return Err(Errno::EACCES);
                            }
                            return Ok(());
                        }
                        Err(Errno::ENOENT) => {}
                        Err(e) => return Err(e),
                    }
                    if let Some((src, snapshot, src_wrap_opt)) = source {
                        let _gc = hs.acquire_gc_lock(false).await?;
                        let root = match &snapshot {
                            Some(name) => hs.get_snapshot(&src, name).await?.root,
                            None => hs.read_head(&src).await?.root,
                        };
                        let forked = hs
                            .fork_volume(&ForkRequest {
                                source_volume: src,
                                source_snapshot: snapshot,
                                source_root: root,
                                new_volume: vid.clone(),
                                ephemeral_if_unmodified: false,
                                created_at: now_ts,
                            })
                            .await?;
                        if rec_enc_mode == Some(VolumeEncryptionMode::Encrypted)
                            && forked.encryption.as_ref().map(|m| m.mode)
                                != Some(VolumeEncryptionMode::Encrypted)
                        {
                            let _ = hs.delete_volume(&vid).await;
                            return Err(Errno::EACCES);
                        }
                        if let Some(ref fork_meta) = forked.encryption
                            && fork_meta.mode == VolumeEncryptionMode::Encrypted
                        {
                            let rotate_res = (|| -> Result<(), Errno> {
                                let kp = ctrl_key_bundle_path.as_ref().ok_or(Errno::EACCES)?;
                                let src_wrap = src_wrap_opt.as_ref().ok_or(Errno::EACCES)?;
                                let child_wrap = rec_wrap_path.as_ref().ok_or(Errno::EACCES)?;
                                seal_forked_child_wrap_and_rotate(
                                    &hs,
                                    &vid,
                                    fork_meta,
                                    kp,
                                    src_wrap,
                                    child_wrap,
                                )
                            })();
                            if let Err(e) = rotate_res {
                                let _ = hs.delete_volume(&vid).await;
                                return Err(e);
                            }
                        }
                    } else {
                        match kind {
                            CsiVolumeKind::Cowfs => {
                                let mode = rec_enc_mode.unwrap_or(VolumeEncryptionMode::Encrypted);
                                match mode {
                                    VolumeEncryptionMode::Encrypted => {
                                        let kp = ctrl_key_bundle_path.ok_or(Errno::EACCES)?;
                                        let wrap_path = rec_wrap_path.ok_or(Errno::EACCES)?;
                                        let bundle = os_nbd::volume_crypto::NativeVolumeKeyBundle::load_from_file_0600(&kp)?;
                                        let (enc_ctx, update) = os_nbd::volume_crypto::provision_local_encrypted_volume_context(&bundle)?;
                                        let upd_bytes = serde_json::to_vec_pretty(&update)
                                            .map_err(|_| Errno::EIO)?;
                                        ensure_private_wrap_dir(&wrap_path)?;
                                        // Safe under `backing_lock(&volume_id)` because
                                        // `hs.read_head(&vid)` returned `ENOENT` above: any
                                        // pre-existing regular wrap file is an orphaned uncommitted
                                        // artifact from an earlier crash between wrap write and
                                        // SQLite format (Wave E New High 2).
                                        remove_regular_wrap_file(&wrap_path)?;
                                        // Durably write and fsync the 0600 KeyEpochUpdate wrap
                                        // manifest BEFORE creating the encrypted volume head.
                                        os_nbd::volume_crypto::write_private_file_0600_exclusive(
                                            &wrap_path, &upd_bytes,
                                        )?;
                                        if let Err(e) = CowFs::format_volume_with_crypto(
                                            &hs,
                                            &ps,
                                            vid,
                                            0,
                                            0,
                                            0o755,
                                            now_ts,
                                            None,
                                            Some(&enc_ctx),
                                        )
                                        .await
                                        {
                                            let _ = remove_regular_wrap_file(&wrap_path);
                                            return Err(e);
                                        }
                                    }
                                    VolumeEncryptionMode::PublicUnencrypted => {
                                        let pub_ctx = VolumeCryptoContext::public_unencrypted();
                                        CowFs::format_volume_with_crypto(
                                            &hs,
                                            &ps,
                                            vid,
                                            0,
                                            0,
                                            0o755,
                                            now_ts,
                                            None,
                                            Some(&pub_ctx),
                                        )
                                        .await?;
                                    }
                                }
                            }
                            CsiVolumeKind::Block => {
                                if rec_enc_mode == Some(VolumeEncryptionMode::Encrypted) {
                                    return Err(Errno::EACCES);
                                }
                                RawBlockVolume::format(&hs, &ps, vid, cap, bs, 0, now_ts).await?;
                            }
                        }
                    }
                    Ok(())
                })
            })
            .await?;
            rec.state = VolumeState::Ready;
            self.catalog_txn(
                vec![at_revision(&vol_key, reservation)],
                vec![put(&vol_key, &rec)?],
            )
            .await?;
            Ok(CreateVolumeResponse {
                volume: self.record_to_volume(&rec),
            })
        })
    }

    fn delete_volume<'a>(
        &'a self,
        req: DeleteVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<DeleteVolumeResponse>> {
        Box::pin(async move {
            if req.volume_id.is_empty() {
                return Err(CsiError::invalid_argument("volume_id must not be empty"));
            }
            let now = self.now_secs();
            let vol_key = csi_volume_key(&self.cfg.tenant, &req.volume_id)?;
            let Some(vol_kv) =
                get_exact_kv(&*self.store, &self.cfg.grant, vol_key.clone(), now).await?
            else {
                // CSI spec: DeleteVolume on non-existent volume succeeds idempotently.
                return Ok(DeleteVolumeResponse {});
            };
            let rec: CsiVolumeRecord = decode_record(&vol_kv).map_err(map_cluster_err)?;

            // Snapshot fence_key BEFORE checking RW & RO attachments so any concurrent RW or RO
            // publish (which bumps fence_epoch or ro_generation on fence_key) aborts the delete Txn.
            let fence_key = csi_fence_key(&self.cfg.tenant, &req.volume_id)?;
            let fence_kv =
                get_exact_kv(&*self.store, &self.cfg.grant, fence_key.clone(), now).await?;
            let fence_cmp = match fence_kv {
                Some(kv) => Compare {
                    key: fence_key,
                    op: CompareOp::Equal,
                    target: CompareTarget::ModRevision(kv.mod_revision),
                },
                None => Compare {
                    key: fence_key,
                    op: CompareOp::Equal,
                    target: CompareTarget::Version(0),
                },
            };

            // Refuse delete while published RW or RO.
            let rw_key = csi_attachment_key(&self.cfg.tenant, &req.volume_id)?;
            if get_exact_kv(&*self.store, &self.cfg.grant, rw_key.clone(), now)
                .await?
                .is_some()
            {
                return Err(CsiError::failed_precondition(format!(
                    "cannot delete volume {} while published RW",
                    req.volume_id
                )));
            }
            let ro_prefix = csi_ro_attachments_prefix(&self.cfg.tenant, &req.volume_id)?;
            let ro_list =
                list_prefix_kvs(&*self.store, &self.cfg.grant, ro_prefix, Some(1), now).await?;
            if !ro_list.is_empty() {
                return Err(CsiError::failed_precondition(format!(
                    "cannot delete volume {} while published RO",
                    req.volume_id
                )));
            }

            let name_key = csi_volume_name_key(&self.cfg.tenant, &rec.name_hash)?;
            let mut rec = rec;
            let deleting_rev = if rec.state == VolumeState::Deleting {
                vol_kv.mod_revision
            } else {
                rec.state = VolumeState::Deleting;
                self.catalog_txn(
                    vec![
                        at_revision(&vol_key, vol_kv.mod_revision),
                        absent(&rw_key),
                        fence_cmp,
                    ],
                    vec![put(&vol_key, &rec)?],
                )
                .await?
            };
            let _lock = self.backing_lock(&req.volume_id).await?;
            let current = get_exact_kv(&*self.store, &self.cfg.grant, vol_key.clone(), now).await?;
            if current.is_none() {
                return Ok(DeleteVolumeResponse {});
            }
            if current.is_none_or(|kv| kv.mod_revision != deleting_rev) {
                return Err(CsiError::new(
                    CsiStatusCode::Aborted,
                    "deletion generation changed",
                ));
            }
            let own_wrap_path = self.volume_wrap_path(&rec.volume_id);
            // Wave E New High 2: migrate any other volume or snapshot record still referencing
            // `own_wrap_path` to its own unique `0600` wrap file BEFORE deleting the head or wrap.
            self.migrate_shared_wrap_references(Some(&rec.volume_id), None, &own_wrap_path)
                .await?;
            let vid = VolumeId(req.volume_id);
            run_local_storage(self.cfg.store_dir.clone(), move |hs, _| {
                block_on_local(async move {
                    match hs.delete_volume(&vid).await {
                        Ok(()) | Err(Errno::ENOENT) => {}
                        Err(e) => return Err(e),
                    }
                    // Wave E New High 2: remove this volume's own `.update.json` wrap sidecar
                    // strictly AFTER the SQLite head is gone so same-name recreation succeeds
                    // cleanly (never touching another volume's wrap path).
                    remove_regular_wrap_file(&own_wrap_path)
                })
            })
            .await?;
            self.catalog_txn(
                vec![at_revision(&vol_key, deleting_rev)],
                [vol_key, name_key]
                    .into_iter()
                    .map(|key| TxnOp::DeleteRange {
                        key,
                        range_end: RangeEnd::Exact,
                        prev_kv: false,
                    })
                    .collect(),
            )
            .await?;
            Ok(DeleteVolumeResponse {})
        })
    }

    fn controller_publish_volume<'a>(
        &'a self,
        req: ControllerPublishVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<ControllerPublishVolumeResponse>> {
        Box::pin(async move {
            if req.volume_id.is_empty() || req.node_id.is_empty() {
                return Err(CsiError::invalid_argument(
                    "volume_id and node_id are required",
                ));
            }
            let cap = req
                .volume_capability
                .as_ref()
                .ok_or_else(|| CsiError::invalid_argument("volume_capability is required"))?;
            let vol_kind = Self::validate_capabilities_list(std::slice::from_ref(cap), None)?;
            let readonly = req.readonly || cap.access_mode.is_read_only();

            let now = self.now_secs();
            let vol_key = csi_volume_key(&self.cfg.tenant, &req.volume_id)?;
            let vol_kv = get_exact_kv(&*self.store, &self.cfg.grant, vol_key, now)
                .await?
                .ok_or_else(|| {
                    CsiError::not_found(format!("volume {} not found", req.volume_id))
                })?;
            let rec: CsiVolumeRecord = decode_record(&vol_kv).map_err(map_cluster_err)?;
            if rec.state != VolumeState::Ready {
                return Err(CsiError::failed_precondition("volume is not ready"));
            }
            if let Some(ref pinned_node) = rec.topology_node
                && pinned_node != &req.node_id
            {
                return Err(CsiError::failed_precondition(format!(
                    "volume {} is node-local to {} and cannot be published on {}",
                    rec.volume_id, pinned_node, req.node_id
                )));
            }
            if rec.kind != vol_kind {
                return Err(CsiError::invalid_argument(
                    "volume_capability access_type mismatches volume kind",
                ));
            }
            if rec.encryption_mode == Some(VolumeEncryptionMode::PublicUnencrypted) && !readonly {
                return Err(CsiError::permission_denied(
                    "public_unencrypted volume requires read-only publish (EACCES)",
                ));
            }

            let att = acquire_volume_publish_lease(
                &*self.store,
                &self.cfg.grant,
                &self.cfg.tenant,
                &req.volume_id,
                &req.node_id,
                readonly,
                self.cfg.lease_ttl_secs,
                now,
            )
            .await?;

            let mut publish_context = BTreeMap::new();
            publish_context.insert("os.csi/volume_kind".into(), rec.kind.as_str().into());
            publish_context.insert("os.csi/fence_epoch".into(), att.fence_epoch.to_string());
            publish_context.insert("os.csi/lease_id".into(), att.lease_id.to_string());
            publish_context.insert(
                "os.csi/lease_ttl_secs".into(),
                att.lease_ttl_secs.to_string(),
            );
            publish_context.insert("os.csi/node_id".into(), att.node_id);
            publish_context.insert("os.csi/readonly".into(), att.readonly.to_string());
            publish_context.insert("os.csi/block_size".into(), rec.block_size.to_string());
            publish_context.insert(
                "os.csi/capacity_bytes".into(),
                rec.capacity_bytes.to_string(),
            );
            publish_context.insert(
                "os.csi/store_dir".into(),
                self.cfg.store_dir.to_string_lossy().into_owned(),
            );
            if let Some(mode) = rec.encryption_mode {
                publish_context.insert(
                    "os.csi/encryption_mode".into(),
                    encryption_mode_str(mode).into(),
                );
            }
            if let Some(ref wp) = rec.dek_wrap_path {
                publish_context.insert("os.csi/dek_wrap_path".into(), wp.clone());
            }
            Ok(ControllerPublishVolumeResponse { publish_context })
        })
    }

    fn controller_unpublish_volume<'a>(
        &'a self,
        req: ControllerUnpublishVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<ControllerUnpublishVolumeResponse>> {
        Box::pin(async move {
            if req.volume_id.is_empty() {
                return Err(CsiError::invalid_argument("volume_id is required"));
            }
            let now = self.now_secs();
            release_volume_publish_lease(
                &*self.store,
                &self.cfg.grant,
                &self.cfg.tenant,
                &req.volume_id,
                &req.node_id,
                now,
            )
            .await?;
            Ok(ControllerUnpublishVolumeResponse {})
        })
    }

    fn validate_volume_capabilities<'a>(
        &'a self,
        req: ValidateVolumeCapabilitiesRequest,
    ) -> BoxFuture<'a, CsiResult<ValidateVolumeCapabilitiesResponse>> {
        Box::pin(async move {
            if req.volume_id.is_empty() || req.volume_capabilities.is_empty() {
                return Err(CsiError::invalid_argument(
                    "volume_id and volume_capabilities are required",
                ));
            }
            let now = self.now_secs();
            let vol_key = csi_volume_key(&self.cfg.tenant, &req.volume_id)?;
            let vol_kv = get_exact_kv(&*self.store, &self.cfg.grant, vol_key, now)
                .await?
                .ok_or_else(|| {
                    CsiError::not_found(format!("volume {} not found", req.volume_id))
                })?;
            let rec: CsiVolumeRecord = decode_record(&vol_kv).map_err(map_cluster_err)?;
            if rec.state != VolumeState::Ready {
                return Err(CsiError::failed_precondition("volume is not ready"));
            }

            if !self.cfg.standard_block_publish
                && req.volume_capabilities.iter().any(|c| c.is_block())
            {
                return Ok(ValidateVolumeCapabilitiesResponse {
                    confirmed: None,
                    message: "standard CSI NodePublishVolume does not support AccessType::Block; use /os.csi.NativeNode/PublishForShim for userspace NBD".into(),
                });
            }

            match Self::validate_capabilities_list(&req.volume_capabilities, Some(rec.kind)) {
                Ok(_) => Ok(ValidateVolumeCapabilitiesResponse {
                    confirmed: Some(ValidateVolumeCapabilitiesConfirmed {
                        volume_context: req.volume_context,
                        volume_capabilities: req.volume_capabilities,
                        parameters: req.parameters,
                    }),
                    message: String::new(),
                }),
                Err(e) => Ok(ValidateVolumeCapabilitiesResponse {
                    confirmed: None,
                    message: e.message,
                }),
            }
        })
    }

    fn list_volumes<'a>(
        &'a self,
        req: ListVolumesRequest,
    ) -> BoxFuture<'a, CsiResult<ListVolumesResponse>> {
        Box::pin(async move {
            let now = self.now_secs();
            let prefix = csi_volumes_prefix(&self.cfg.tenant)?;
            let (records, next_token, revision) = self
                .catalog_page(
                    prefix,
                    "",
                    &req.starting_token,
                    req.max_entries,
                    |r: &CsiVolumeRecord| r.state == VolumeState::Ready,
                )
                .await?;
            let mut entries = Vec::new();
            for rec in records {
                let mut published_node_ids = Vec::new();
                if let Some(att_kv) = crate::fencing::get_exact_kv_at(
                    &*self.store,
                    &self.cfg.grant,
                    csi_attachment_key(&self.cfg.tenant, &rec.volume_id)?,
                    revision,
                    now,
                )
                .await?
                {
                    let att: VolumeAttachmentRecord =
                        decode_record(&att_kv).map_err(map_cluster_err)?;
                    published_node_ids.push(att.node_id);
                }
                let (_, ro_kvs) = os_cluster_state::range::scan_prefix_at(
                    &*self.store,
                    &self.cfg.grant,
                    &csi_ro_attachments_prefix(&self.cfg.tenant, &rec.volume_id)?,
                    64,
                    revision,
                    now,
                )
                .await
                .map_err(map_cluster_err)?;
                for ro_kv in ro_kvs {
                    if let Ok(att) = decode_record::<VolumeAttachmentRecord>(&ro_kv)
                        && !published_node_ids.contains(&att.node_id)
                    {
                        published_node_ids.push(att.node_id);
                    }
                }
                entries.push(ListVolumesEntry {
                    volume: self.record_to_volume(&rec),
                    published_node_ids,
                });
            }
            Ok(ListVolumesResponse {
                entries,
                next_token,
            })
        })
    }

    fn controller_get_capabilities<'a>(
        &'a self,
        _req: ControllerGetCapabilitiesRequest,
    ) -> BoxFuture<'a, CsiResult<ControllerGetCapabilitiesResponse>> {
        Box::pin(async move {
            Ok(ControllerGetCapabilitiesResponse {
                capabilities: vec![
                    ControllerRpcCapability::CreateDeleteVolume,
                    ControllerRpcCapability::PublishUnpublishVolume,
                    ControllerRpcCapability::ListVolumes,
                    ControllerRpcCapability::CreateDeleteSnapshot,
                    ControllerRpcCapability::ListSnapshots,
                    ControllerRpcCapability::CloneVolume,
                    ControllerRpcCapability::PublishReadonly,
                ],
            })
        })
    }

    fn create_snapshot<'a>(
        &'a self,
        req: CreateSnapshotRequest,
    ) -> BoxFuture<'a, CsiResult<CreateSnapshotResponse>> {
        Box::pin(async move {
            if req.source_volume_id.is_empty() || req.name.trim().is_empty() {
                return Err(CsiError::invalid_argument(
                    "source_volume_id and snapshot name are required",
                ));
            }
            let now = self.now_secs();
            let now_ts = self.now_timespec();
            let tenant = &self.cfg.tenant;
            let name_hash = sha256_hex(&req.name);
            let sname_key = csi_snapshot_name_key(tenant, &name_hash)?;

            let existing_id = get_exact_kv(&*self.store, &self.cfg.grant, sname_key.clone(), now)
                .await?
                .map(|kv| decode_record::<String>(&kv))
                .transpose()
                .map_err(map_cluster_err)?;
            let snapshot_id = existing_id.clone().unwrap_or_else(|| {
                format!(
                    "snap-{}",
                    &sha256_hex(&format!("{tenant}/{}", req.name))[..24]
                )
            });
            let skey = csi_snapshot_key(tenant, &snapshot_id)?;

            let (mut rec, reservation) = if existing_id.is_some() {
                let skv = get_exact_kv(&*self.store, &self.cfg.grant, skey.clone(), now)
                    .await?
                    .ok_or_else(|| {
                        CsiError::new(
                            CsiStatusCode::Aborted,
                            "snapshot name changed concurrently",
                        )
                    })?;
                let existing: CsiSnapshotRecord = decode_record(&skv).map_err(map_cluster_err)?;
                if existing.source_volume_id != req.source_volume_id || existing.name != req.name {
                    return Err(CsiError::already_exists(
                        "snapshot name already exists for a different source volume",
                    ));
                }
                match existing.state {
                    VolumeState::Ready => {
                        return Ok(CreateSnapshotResponse {
                            snapshot: Self::record_to_snapshot(&existing),
                        });
                    }
                    VolumeState::Deleting => {
                        return Err(CsiError::new(
                            CsiStatusCode::Aborted,
                            "snapshot is being deleted",
                        ));
                    }
                    VolumeState::Provisioning => (existing, skv.mod_revision),
                }
            } else {
                let vol_key = csi_volume_key(tenant, &req.source_volume_id)?;
                let vol_kv = get_exact_kv(&*self.store, &self.cfg.grant, vol_key.clone(), now)
                    .await?
                    .ok_or_else(|| {
                        CsiError::not_found(format!(
                            "source volume {} not found",
                            req.source_volume_id
                        ))
                    })?;
                let vol_rec: CsiVolumeRecord = decode_record(&vol_kv).map_err(map_cluster_err)?;
                if vol_rec.state != VolumeState::Ready {
                    return Err(CsiError::failed_precondition("source volume is not ready"));
                }
                let rec = CsiSnapshotRecord {
                    state: VolumeState::Provisioning,
                    block_size: Some(vol_rec.block_size),
                    snapshot_id: snapshot_id.clone(),
                    name: req.name.clone(),
                    name_hash,
                    source_volume_id: req.source_volume_id.clone(),
                    cowfs_snapshot_name: snapshot_id.clone(),
                    volume_kind: vol_rec.kind,
                    size_bytes: vol_rec.capacity_bytes,
                    encryption_mode: vol_rec.encryption_mode,
                    dek_wrap_path: vol_rec.dek_wrap_path.clone(),
                    created_at: now,
                };
                let rev = self
                    .catalog_txn(
                        vec![
                            absent(&sname_key),
                            absent(&skey),
                            at_revision(&vol_key, vol_kv.mod_revision),
                        ],
                        vec![put(&skey, &rec)?, put(&sname_key, &snapshot_id)?],
                    )
                    .await?;
                (rec, rev)
            };

            let _lock = self.backing_lock(&snapshot_id).await?;
            let skv = get_exact_kv(&*self.store, &self.cfg.grant, skey.clone(), now)
                .await?
                .ok_or_else(|| {
                    CsiError::new(CsiStatusCode::Aborted, "snapshot reservation removed")
                })?;
            if skv.mod_revision != reservation {
                return Err(CsiError::new(
                    CsiStatusCode::Aborted,
                    "snapshot reservation changed",
                ));
            }

            let src_vol_id = VolumeId(rec.source_volume_id.clone());
            let snap_name_for_store = rec.cowfs_snapshot_name.clone();
            run_local_storage(self.cfg.store_dir.clone(), move |hs, _ps| {
                block_on_local(async move {
                    let _gc = hs.acquire_gc_lock(false).await?;
                    // Idempotent resume if backing snapshot was created before a crash.
                    match hs.get_snapshot(&src_vol_id, &snap_name_for_store).await {
                        Ok(_) => return Ok(()),
                        Err(Errno::ENOENT) => {}
                        Err(e) => return Err(e),
                    }
                    let head = hs.read_head(&src_vol_id).await?;
                    hs.create_snapshot(&src_vol_id, &snap_name_for_store, &head, now_ts)
                        .await?;
                    Ok(())
                })
            })
            .await?;

            rec.state = VolumeState::Ready;
            self.catalog_txn(vec![at_revision(&skey, reservation)], vec![put(&skey, &rec)?])
                .await?;
            Ok(CreateSnapshotResponse {
                snapshot: Self::record_to_snapshot(&rec),
            })
        })
    }

    fn delete_snapshot<'a>(
        &'a self,
        req: DeleteSnapshotRequest,
    ) -> BoxFuture<'a, CsiResult<DeleteSnapshotResponse>> {
        Box::pin(async move {
            if req.snapshot_id.is_empty() {
                return Err(CsiError::invalid_argument("snapshot_id is required"));
            }
            let now = self.now_secs();
            let skey = csi_snapshot_key(&self.cfg.tenant, &req.snapshot_id)?;
            let Some(skv) = get_exact_kv(&*self.store, &self.cfg.grant, skey.clone(), now).await?
            else {
                return Ok(DeleteSnapshotResponse {});
            };
            let mut rec: CsiSnapshotRecord = decode_record(&skv).map_err(map_cluster_err)?;
            let sname_key = csi_snapshot_name_key(&self.cfg.tenant, &rec.name_hash)?;

            let deleting_rev = if rec.state == VolumeState::Deleting {
                skv.mod_revision
            } else {
                rec.state = VolumeState::Deleting;
                self.catalog_txn(
                    vec![at_revision(&skey, skv.mod_revision)],
                    vec![put(&skey, &rec)?],
                )
                .await?
            };

            let _lock = self.backing_lock(&req.snapshot_id).await?;
            let current = get_exact_kv(&*self.store, &self.cfg.grant, skey.clone(), now).await?;
            if current.is_none() {
                return Ok(DeleteSnapshotResponse {});
            }
            if current.is_none_or(|kv| kv.mod_revision != deleting_rev) {
                return Err(CsiError::new(
                    CsiStatusCode::Aborted,
                    "snapshot deletion generation changed",
                ));
            }

            let own_snap_wrap = self.snapshot_wrap_path(&rec.snapshot_id);
            self.migrate_shared_wrap_references(None, Some(&rec.snapshot_id), &own_snap_wrap)
                .await?;
            let src_vol = VolumeId(rec.source_volume_id);
            let snap_name = rec.cowfs_snapshot_name;
            run_local_storage(self.cfg.store_dir.clone(), move |hs, _ps| {
                block_on_local(async move {
                    match hs.delete_snapshot(&src_vol, &snap_name).await {
                        Ok(()) | Err(Errno::ENOENT) => {}
                        Err(e) => return Err(e),
                    }
                    remove_regular_wrap_file(&own_snap_wrap)
                })
            })
            .await?;

            self.catalog_txn(
                vec![at_revision(&skey, deleting_rev)],
                [skey, sname_key]
                    .into_iter()
                    .map(|key| TxnOp::DeleteRange {
                        key,
                        range_end: RangeEnd::Exact,
                        prev_kv: false,
                    })
                    .collect(),
            )
            .await?;

            Ok(DeleteSnapshotResponse {})
        })
    }

    fn list_snapshots<'a>(
        &'a self,
        req: ListSnapshotsRequest,
    ) -> BoxFuture<'a, CsiResult<ListSnapshotsResponse>> {
        Box::pin(async move {
            let prefix = csi_snapshots_prefix(&self.cfg.tenant)?;
            let filter = serde_json::to_string(&(&req.snapshot_id, &req.source_volume_id))
                .expect("string pair");
            let (records, next_token, _) = self
                .catalog_page(
                    prefix,
                    &filter,
                    &req.starting_token,
                    req.max_entries,
                    |r: &CsiSnapshotRecord| {
                        r.state == VolumeState::Ready
                            && (req.snapshot_id.is_empty() || r.snapshot_id == req.snapshot_id)
                            && (req.source_volume_id.is_empty()
                                || r.source_volume_id == req.source_volume_id)
                    },
                )
                .await?;
            let entries = records.iter().map(Self::record_to_snapshot).collect();
            Ok(ListSnapshotsResponse {
                entries,
                next_token,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::auth_v2::RemoteScope;
    use base64::Engine as _;
    use os_cluster_state::memory::MemoryClusterStore;
    use std::os::unix::fs::PermissionsExt;

    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "os-csi-ctrl-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_grant(tenant: &str) -> ClusterGrant {
        ClusterGrant {
            owner: "csi-ctrl-test".into(),
            tenant: tenant.into(),
            admin: true,
            scope: RemoteScope {
                cluster_read: true,
                cluster_write: true,
                cluster_watch: true,
                cluster_lease: true,
                ..RemoteScope::default()
            },
        }
    }

    fn write_bundle_0600(dir: &Path) -> PathBuf {
        let bundle = os_nbd::volume_crypto::NativeVolumeKeyBundle::generate().unwrap();
        let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let json = serde_json::json!({
            "ml_kem_1024_seed_b64": enc(bundle.kem_seed()),
            "ml_dsa_87_seed_b64": enc(bundle.dsa_seed()),
            "ml_kem_1024_pk_b64": enc(bundle.kem_pk()),
            "ml_dsa_87_pk_b64": enc(bundle.dsa_pk()),
        });
        let path = dir.join("controller-pqc.key.json");
        os_nbd::volume_crypto::write_private_file_0600_exclusive(
            &path,
            &serde_json::to_vec(&json).unwrap(),
        )
        .unwrap();
        path
    }

    async fn put_volume_record(
        store: &MemoryClusterStore,
        grant: &ClusterGrant,
        tenant: &str,
        rec: &CsiVolumeRecord,
    ) {
        let vkey = csi_volume_key(tenant, &rec.volume_id).unwrap();
        let nkey = csi_volume_name_key(tenant, &rec.name_hash).unwrap();
        let reply = store
            .rpc(
                grant,
                ClusterCall::Txn {
                    compare: vec![],
                    success: vec![
                        TxnOp::Put {
                            key: nkey,
                            value_b64: encode_record(&rec.volume_id).unwrap(),
                            lease_id: 0,
                            prev_kv: false,
                        },
                        TxnOp::Put {
                            key: vkey,
                            value_b64: encode_record(rec).unwrap(),
                            lease_id: 0,
                            prev_kv: false,
                        },
                    ],
                    failure: vec![],
                },
                100,
            )
            .await
            .unwrap();
        assert!(matches!(reply, ClusterReply::Txn { succeeded: true, .. }));
    }

    async fn read_volume_record(
        store: &MemoryClusterStore,
        grant: &ClusterGrant,
        tenant: &str,
        vid: &str,
    ) -> CsiVolumeRecord {
        let kv = get_exact_kv(store, grant, csi_volume_key(tenant, vid).unwrap(), 100)
            .await
            .unwrap()
            .expect("volume record present");
        decode_record(&kv).unwrap()
    }

    #[tokio::test]
    async fn delete_source_migrates_legacy_clone_shared_wrap() {
        let root = test_dir("nh2-del");
        let store_dir = root.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let cluster = Arc::new(MemoryClusterStore::new("default"));
        let grant = test_grant("u0");
        let bundle_path = write_bundle_0600(&root);
        let mut cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
        cfg.key_bundle_path = Some(bundle_path.clone());
        let ctrl = OsCsiController::new(Arc::clone(&cluster), cfg);
        let cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);

        let src = ctrl
            .create_volume(CreateVolumeRequest {
                name: "legacy-src".into(),
                volume_capabilities: vec![cap.clone()],
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        let src_wrap = PathBuf::from(src.volume_context.get("os.csi/dek_wrap_path").unwrap());
        let orig_wrap_bytes = std::fs::read(&src_wrap).unwrap();
        let src_ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
            &bundle_path,
            &src_wrap,
            None,
            false,
        )
        .unwrap();
        let orig_lineage = src_ctx.active_write.unwrap();

        // Simulate a legacy pre-upgrade clone volume whose CsiVolumeRecord points directly at the
        // source volume's wrap file path.
        let clone_vid = "vol-legacyclone00000000000000000001".to_string();
        let clone_rec = CsiVolumeRecord {
            state: VolumeState::Ready,
            spec_hash: None,
            topology_node: None,
            volume_id: clone_vid.clone(),
            name: "legacy-clone".into(),
            name_hash: sha256_hex("legacy-clone"),
            kind: CsiVolumeKind::Cowfs,
            capacity_bytes: DEFAULT_VOLUME_CAPACITY_BYTES,
            block_size: DEFAULT_BLOCK_SIZE,
            source_snapshot_id: None,
            source_volume_id: Some(src.volume_id.clone()),
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            dek_wrap_path: Some(src_wrap.to_string_lossy().into_owned()),
            created_at: 100,
        };
        put_volume_record(&cluster, &grant, "u0", &clone_rec).await;

        // Also fork the underlying SQLite head so the clone mirrors a real pre-upgrade clone.
        let sd = store_dir.clone();
        let src_id = VolumeId(src.volume_id.clone());
        let dst_id = VolumeId(clone_vid.clone());
        tokio::task::spawn_blocking(move || {
            let hs = NativeSqliteHeadStore::open(&sd).unwrap();
            block_on_local(async move {
                let head = hs.read_head(&src_id).await.unwrap();
                hs.fork_volume(&ForkRequest {
                    source_volume: src_id,
                    source_snapshot: None,
                    source_root: head.root,
                    new_volume: dst_id,
                    ephemeral_if_unmodified: false,
                    created_at: Timespec { sec: 100, nsec: 0 },
                })
                .await
                .unwrap();
            });
        })
        .await
        .unwrap();

        ctrl.delete_volume(DeleteVolumeRequest {
            volume_id: src.volume_id.clone(),
            ..Default::default()
        })
        .await
        .unwrap();

        assert!(!src_wrap.exists(), "source wrap should be removed after migration");
        let updated_clone = read_volume_record(&cluster, &grant, "u0", &clone_vid).await;
        let expected_clone_wrap = ctrl.volume_wrap_path(&clone_vid);
        assert_eq!(
            updated_clone.dek_wrap_path.as_deref(),
            Some(expected_clone_wrap.to_string_lossy().as_ref())
        );
        assert_eq!(
            std::fs::metadata(&expected_clone_wrap).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&expected_clone_wrap).unwrap(), orig_wrap_bytes);

        let clone_ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
            &bundle_path,
            &expected_clone_wrap,
            None,
            true,
        )
        .unwrap();
        assert!(clone_ctx.keyring.as_ref().unwrap().get(&orig_lineage.0, orig_lineage.1).is_some());

        // ControllerPublishVolume must now advertise the clone's migrated per-volume wrap path.
        let pub_resp = ctrl
            .controller_publish_volume(ControllerPublishVolumeRequest {
                volume_id: clone_vid.clone(),
                node_id: "node-a".into(),
                volume_capability: Some(VolumeCapability::mount(
                    "cowfs",
                    AccessMode::SingleNodeReaderOnly,
                )),
                readonly: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(
            pub_resp.publish_context.get("os.csi/dek_wrap_path").map(String::as_str),
            Some(expected_clone_wrap.to_string_lossy().as_ref())
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn same_name_recreate_migrates_legacy_clone_shared_wrap_and_fails_closed() {
        let root = test_dir("nh2-recreate");
        let store_dir = root.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let cluster = Arc::new(MemoryClusterStore::new("default"));
        let grant = test_grant("u0");
        let bundle_path = write_bundle_0600(&root);
        let mut cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
        cfg.key_bundle_path = Some(bundle_path.clone());
        let ctrl = OsCsiController::new(Arc::clone(&cluster), cfg);
        let cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);

        // Simulate a source volume deleted pre-upgrade: deterministic wrap file still on disk,
        // source head & catalog record already gone, legacy clone still referencing source wrap.
        let src_name = "recreated-src";
        let src_vid = format!("vol-{}", &sha256_hex(&format!("u0/{src_name}"))[..32]);
        let src_wrap = ctrl.volume_wrap_path(&src_vid);
        ensure_private_wrap_dir(&src_wrap).unwrap();
        let bundle = os_nbd::volume_crypto::NativeVolumeKeyBundle::load_from_file_0600(&bundle_path)
            .unwrap();
        let (_, legacy_update) =
            os_nbd::volume_crypto::provision_local_encrypted_volume_context(&bundle).unwrap();
        let legacy_bytes = serde_json::to_vec_pretty(&legacy_update).unwrap();
        os_nbd::volume_crypto::write_private_file_0600_exclusive(&src_wrap, &legacy_bytes).unwrap();

        let clone_vid = "vol-legacyclone00000000000000000002".to_string();
        let clone_rec = CsiVolumeRecord {
            state: VolumeState::Ready,
            spec_hash: None,
            topology_node: None,
            volume_id: clone_vid.clone(),
            name: "legacy-clone-2".into(),
            name_hash: sha256_hex("legacy-clone-2"),
            kind: CsiVolumeKind::Cowfs,
            capacity_bytes: DEFAULT_VOLUME_CAPACITY_BYTES,
            block_size: DEFAULT_BLOCK_SIZE,
            source_snapshot_id: None,
            source_volume_id: Some(src_vid.clone()),
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            dek_wrap_path: Some(src_wrap.to_string_lossy().into_owned()),
            created_at: 100,
        };
        put_volume_record(&cluster, &grant, "u0", &clone_rec).await;

        // Place a conflicting file at the clone's destination wrap path first to confirm fail-closed.
        let clone_dest_wrap = ctrl.volume_wrap_path(&clone_vid);
        os_nbd::volume_crypto::write_private_file_0600_exclusive(
            &clone_dest_wrap,
            b"conflicting-wrap-bytes",
        )
        .unwrap();
        let err = ctrl
            .create_volume(CreateVolumeRequest {
                name: src_name.into(),
                volume_capabilities: vec![cap.clone()],
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, CsiStatusCode::AlreadyExists);
        assert_eq!(
            std::fs::read(&src_wrap).unwrap(),
            legacy_bytes,
            "source wrap MUST NOT be overwritten when migration fails"
        );
        assert_eq!(
            read_volume_record(&cluster, &grant, "u0", &clone_vid)
                .await
                .dek_wrap_path
                .as_deref(),
            Some(src_wrap.to_string_lossy().as_ref())
        );

        // Remove the conflicting destination file and retry same-name recreation (resuming the
        // Provisioning reservation).
        std::fs::remove_file(&clone_dest_wrap).unwrap();
        let recreated = ctrl
            .create_volume(CreateVolumeRequest {
                name: src_name.into(),
                volume_capabilities: vec![cap.clone()],
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        assert_eq!(recreated.volume_id, src_vid);

        // Clone wrap was migrated atomically with 0600 and still decrypts the legacy lineage.
        let updated_clone = read_volume_record(&cluster, &grant, "u0", &clone_vid).await;
        assert_eq!(
            updated_clone.dek_wrap_path.as_deref(),
            Some(clone_dest_wrap.to_string_lossy().as_ref())
        );
        assert_eq!(
            std::fs::metadata(&clone_dest_wrap).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&clone_dest_wrap).unwrap(), legacy_bytes);
        let clone_ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
            &bundle_path,
            &clone_dest_wrap,
            None,
            true,
        )
        .unwrap();
        assert!(
            clone_ctx
                .keyring
                .as_ref()
                .unwrap()
                .get(&legacy_update.origin_lineage_id, legacy_update.new_key_epoch)
                .is_some()
        );

        // Recreated source volume got a fresh distinct lineage wrap at `src_wrap`.
        let new_ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
            &bundle_path,
            &src_wrap,
            None,
            false,
        )
        .unwrap();
        let (new_lin, _) = new_ctx.active_write.unwrap();
        assert_ne!(new_lin, legacy_update.origin_lineage_id);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn delete_source_fails_closed_when_shared_wrap_migration_fails() {
        let root = test_dir("nh2-del-fail");
        let store_dir = root.join("store");
        std::fs::create_dir_all(&store_dir).unwrap();
        let cluster = Arc::new(MemoryClusterStore::new("default"));
        let grant = test_grant("u0");
        let bundle_path = write_bundle_0600(&root);
        let mut cfg = CsiControllerConfig::new("u0", grant.clone(), store_dir.clone());
        cfg.key_bundle_path = Some(bundle_path.clone());
        let ctrl = OsCsiController::new(Arc::clone(&cluster), cfg);
        let cap = VolumeCapability::mount("cowfs", AccessMode::SingleNodeWriter);

        let src = ctrl
            .create_volume(CreateVolumeRequest {
                name: "fail-src".into(),
                volume_capabilities: vec![cap],
                ..Default::default()
            })
            .await
            .unwrap()
            .volume;
        let src_wrap = PathBuf::from(src.volume_context.get("os.csi/dek_wrap_path").unwrap());
        let orig_bytes = std::fs::read(&src_wrap).unwrap();

        let clone_vid = "vol-legacyclone00000000000000000003".to_string();
        let clone_rec = CsiVolumeRecord {
            state: VolumeState::Ready,
            spec_hash: None,
            topology_node: None,
            volume_id: clone_vid.clone(),
            name: "legacy-clone-3".into(),
            name_hash: sha256_hex("legacy-clone-3"),
            kind: CsiVolumeKind::Cowfs,
            capacity_bytes: DEFAULT_VOLUME_CAPACITY_BYTES,
            block_size: DEFAULT_BLOCK_SIZE,
            source_snapshot_id: None,
            source_volume_id: Some(src.volume_id.clone()),
            encryption_mode: Some(VolumeEncryptionMode::Encrypted),
            dek_wrap_path: Some(src_wrap.to_string_lossy().into_owned()),
            created_at: 100,
        };
        put_volume_record(&cluster, &grant, "u0", &clone_rec).await;

        // Place a symlink at the clone's destination wrap path so migration fails closed with EACCES.
        let clone_dest_wrap = ctrl.volume_wrap_path(&clone_vid);
        std::os::unix::fs::symlink(root.join("elsewhere"), &clone_dest_wrap).unwrap();

        let err = ctrl
            .delete_volume(DeleteVolumeRequest {
                volume_id: src.volume_id.clone(),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.code, CsiStatusCode::PermissionDenied);
        assert_eq!(
            std::fs::read(&src_wrap).unwrap(),
            orig_bytes,
            "source wrap MUST remain intact when delete migration fails"
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
