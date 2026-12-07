//! CSI v1.9 Node plugin (`OsCsiNode<C: ClusterStore>`):
//! - Path confinement, traversal, and symlink-rejection checks on staging & target paths
//! - `ClusterState` publish-context fencing verification BEFORE opening storage
//! - Filesystem volumes (`StageMode::Fuse` / `StageMode::HostSubvol` / `StageMode::Auto`) synced
//!   through a live fenced `CowFs` actor
//! - Raw block volumes exported over per-volume `0600` `os-nbd` Unix sockets (`$NODE_STATE/nbd/<vol>.sock`)
//! - Lease keepalive + local monotonic self-fencing watchdog.

use crate::controller::{ClockFn, system_clock_secs};
use crate::fencing::{CsiVolumeKind, sha256_hex, verify_volume_fence_with_ttl};
use crate::fuse_cowfs::{
    FuseControlCmd, FuseCowFsSession, mount_via_fusermount3_with_options,
    serve_fuse_fd_with_control, unmount_via_fusermount3,
};
use crate::spec::*;
use crate::{CSI_DRIVER_NAME, CSI_DRIVER_VERSION};
use abi::Errno;
use abi::fs::{OpenOptions, Timespec, WriteAt};
use cowtree::{VolumeId, WriterMode};
use os_cluster_state::ClusterCall;
use os_cluster_state::{ClusterGrant, ClusterStore};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::{CowFs, CowFsConfig, CowFsOpenMode, RawBlockOpenMode};
use os_nbd::{NbdExportConfig, NbdServerHandle, bind_unix_socket_0600, ensure_private_runtime_dir};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch};
use vfs::{Cred, Filesystem};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

fn atomic_write_0600(final_path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = final_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = final_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state");
    let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{stem}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, final_path)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;
const ZFS_SUPER_MAGIC: i64 = 0x2fc1_2fc1;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageMode {
    #[default]
    Auto,
    Fuse,
    HostSubvol,
}

impl StageMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "fuse" => Some(Self::Fuse),
            "host-subvol" | "host_subvol" => Some(Self::HostSubvol),
            _ => None,
        }
    }
}

/// Live CSI publish-lease fencing state file stored in `$NODE_STATE/fences/<hash>.json` (`0600`).
/// Updated atomically by `OsCsiNode` whenever a volume is staged, fenced by `ClusterState`
/// keepalive/failover, or unstaged so external processes (`containerd-shim-os-v1`) immediately
/// observe CSI fencing transitions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FenceStateFile {
    pub volume_id: String,
    pub fence_epoch: u64,
    pub lease_id: u64,
    pub node_id: String,
    pub fenced: bool,
}

pub fn write_fence_state_file(path: &Path, state: &FenceStateFile) -> CsiResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| CsiError::internal(format!("create fence dir: {e}")))?;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    let bytes = serde_json::to_vec(state)
        .map_err(|e| CsiError::internal(format!("serialize fence state: {e}")))?;
    atomic_write_0600(path, &bytes)
        .map_err(|e| CsiError::internal(format!("write fence state: {e}")))?;
    Ok(())
}

/// Verify a CSI `FenceStateFile` on disk matches the expected `(fence_epoch, lease_id)` and is
/// not fenced. Returns `Err(Errno::ESTALE)` if missing, symlinked, fenced, or epoch/lease shifted.
pub fn check_fence_state_file(
    path: &Path,
    expected_epoch: u64,
    expected_lease_id: u64,
) -> Result<(), Errno> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| Errno::ESTALE)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(Errno::ESTALE);
    }
    let bytes = std::fs::read(path).map_err(|_| Errno::ESTALE)?;
    let state: FenceStateFile = serde_json::from_slice(&bytes).map_err(|_| Errno::ESTALE)?;
    if state.fenced || state.fence_epoch != expected_epoch || state.lease_id != expected_lease_id {
        return Err(Errno::ESTALE);
    }
    Ok(())
}

/// Monotonic conservative lease deadline shared across the expiry enforcer, keepalive renewer,
/// FUSE3 session, `CowFs` host actor, and `os-nbd` block server (`CLOUD2-P1-13`).
struct LeaseDeadline {
    origin: Instant,
    /// Nanoseconds after `origin` at which the local writer MUST self-fence (`0` = expired).
    deadline_nanos: AtomicU64,
}

impl LeaseDeadline {
    fn conservative_ttl(remaining_ttl_secs: u64) -> Duration {
        let margin = if remaining_ttl_secs >= 10 {
            (remaining_ttl_secs / 4).clamp(2, 5)
        } else if remaining_ttl_secs >= 3 {
            1
        } else {
            0
        };
        Duration::from_secs(remaining_ttl_secs.saturating_sub(margin))
    }

    fn new(rpc_start: Instant, remaining_ttl_secs: u64) -> Self {
        let ttl = Self::conservative_ttl(remaining_ttl_secs);
        let nanos = u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX);
        Self {
            origin: rpc_start,
            deadline_nanos: AtomicU64::new(nanos),
        }
    }

    fn extend(&self, rpc_start: Instant, remaining_ttl_secs: u64) {
        let ttl = Self::conservative_ttl(remaining_ttl_secs);
        let base_nanos = rpc_start
            .checked_duration_since(self.origin)
            .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let next = base_nanos.saturating_add(u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX));
        let _ = self
            .deadline_nanos
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                if cur == 0 { None } else { Some(cur.max(next)) }
            });
    }

    fn expire_now(&self) {
        self.deadline_nanos.store(0, Ordering::SeqCst);
    }

    fn is_expired(&self) -> bool {
        let dl = self.deadline_nanos.load(Ordering::SeqCst);
        if dl == 0 {
            return true;
        }
        let elapsed = u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
        elapsed >= dl
    }

    fn time_until_deadline(&self) -> Option<Duration> {
        let dl = self.deadline_nanos.load(Ordering::SeqCst);
        if dl == 0 {
            return None;
        }
        let elapsed = u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX);
        if elapsed >= dl {
            None
        } else {
            Some(Duration::from_nanos(dl - elapsed))
        }
    }
}

/// Lifecycle state persisted on [`PublishedVolumeDescriptor`] so a mid-publish crash is
/// recoverable on retry or unpublish (`CLOUD2-P1-14`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationState {
    Publishing,
    #[default]
    Published,
}

/// Published volume descriptor stored strictly in `$NODE_STATE/published/<hash>.json` (NEVER in
/// the user volume root) so `containerd-shim-os-v1` and node diagnostics can locate the live
/// fenced backing volume or NBD socket without polluting guest filesystem contents.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedVolumeDescriptor {
    #[serde(default)]
    pub state: PublicationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_id: Option<u64>,
    pub volume_id: String,
    pub volume_kind: CsiVolumeKind,
    pub store_dir: PathBuf,
    pub staging_target_path: PathBuf,
    pub target_path: PathBuf,
    pub readonly: bool,
    pub fence_epoch: u64,
    pub lease_id: u64,
    pub node_id: String,
    pub block_size: u32,
    pub capacity_bytes: u64,
    pub stage_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbd_socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fence_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff_socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_file: Option<PathBuf>,
    /// Authoritative Wave E volume encryption mode observed when staged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_mode: Option<cowtree::VolumeEncryptionMode>,
    /// `true` strictly when an immutable read-only `PublicUnencrypted` mount was explicitly
    /// opted in (e.g. `rootflags=public_unencrypted,ro` signed sysroot).
    #[serde(default)]
    pub public_unencrypted_ro: bool,
    /// Optional path to the `0600` `KeyEpochUpdate` / `DekWrapV2` file used to unwrap the volume's
    /// active DEK (carried into `containerd-shim-os` / `oci_runtime.rs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dek_wrap_path: Option<PathBuf>,
    /// Optional path to a standalone `0600` sealed `COWK` v2 keyring file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring_path: Option<PathBuf>,
}

/// Look up a CSI published volume descriptor from `$NODE_STATE/published/` by target path.
pub fn load_published_descriptor(
    node_state_dir: &Path,
    target_path: &Path,
) -> Option<PublishedVolumeDescriptor> {
    read_published_descriptor(node_state_dir, target_path)
        .ok()
        .flatten()
}

fn read_state<T: serde::de::DeserializeOwned>(path: &Path) -> std::io::Result<Option<T>> {
    use std::io::Read;
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::other("invalid CSI state file type"));
    }
    let mut bytes = Vec::new();
    f.take(65537).read_to_end(&mut bytes)?;
    if bytes.len() > 65536 {
        return Err(std::io::Error::other("CSI descriptor exceeds size limit"));
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

fn descriptor_path(root: &Path, target: &Path) -> PathBuf {
    root.join("published")
        .join(format!("{}.json", sha256_hex(&target.to_string_lossy())))
}

pub fn read_published_descriptor(
    root: &Path,
    target: &Path,
) -> CsiResult<Option<PublishedVolumeDescriptor>> {
    let path = descriptor_path(root, target);
    validate_node_path(&path.to_string_lossy(), Some(root))?;
    let desc: Option<PublishedVolumeDescriptor> =
        read_state(&path).map_err(|e| CsiError::internal(format!("read publication: {e}")))?;
    if let Some(ref d) = desc {
        if d.target_path != target {
            return Err(CsiError::failed_precondition(
                "persisted target path mismatch",
            ));
        }
        if !matches!(d.stage_backend.as_str(), "shim" | "fuse3") {
            return Err(CsiError::failed_precondition(format!(
                "unsupported publication stage_backend '{}'",
                d.stage_backend
            )));
        }
    }
    Ok(desc)
}

pub fn publication_fence(
    root: &Path,
    desc: &PublishedVolumeDescriptor,
) -> CsiResult<FenceStateFile> {
    let path = root
        .join("fences")
        .join(format!("{}.json", &sha256_hex(&desc.volume_id)[..16]));
    if desc.fence_file.as_deref() != Some(&path) {
        return Err(CsiError::failed_precondition("invalid fence path"));
    }
    validate_node_path(&path.to_string_lossy(), Some(root))?;
    let fence: FenceStateFile = read_state(&path)
        .map_err(|e| CsiError::internal(e.to_string()))?
        .ok_or_else(|| CsiError::failed_precondition("missing publication fence"))?;
    if fence.volume_id != desc.volume_id
        || fence.node_id != desc.node_id
        || fence.lease_id != desc.lease_id
        || fence.fence_epoch != desc.fence_epoch
        || desc.lease_id == 0
    {
        return Err(CsiError::failed_precondition(
            "publication generation mismatch",
        ));
    }
    Ok(fence)
}

/// A local stage owns this persistent lock until its storage actor has stopped. The
/// kernel releases it on process death, including when the last JSON fence still says live.
pub fn verify_live_publication(root: &Path, desc: &PublishedVolumeDescriptor) -> CsiResult<()> {
    let fence = publication_fence(root, desc)?;
    if fence.fenced {
        return Err(CsiError::failed_precondition("ESTALE: fenced publication"));
    }
    let hash = sha256_hex(&desc.volume_id);
    let expected_lock = root.join("locks").join(format!("{}.lock", &hash[..16]));
    if desc.lock_file.as_ref() != Some(&expected_lock) {
        return Err(CsiError::failed_precondition("unexpected publication lock"));
    }
    let owner = open_lock(&expected_lock.with_extension("stage"), false)?;
    match owner.try_lock_shared() {
        Err(std::fs::TryLockError::WouldBlock) => Ok(()),
        Err(e) => Err(CsiError::internal(e.to_string())),
        Ok(()) => Err(CsiError::failed_precondition("node stage owner has exited")),
    }
}

fn open_lock(path: &Path, create: bool) -> CsiResult<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .and_then(|f| {
            if f.metadata()?.is_file() {
                Ok(f)
            } else {
                Err(std::io::Error::other("invalid lock file type"))
            }
        })
        .map_err(|e| CsiError::failed_precondition(format!("open publication lock: {e}")))
}

/// Configuration for [`OsCsiNode`].
#[derive(Clone)]
pub struct CsiNodeConfig {
    pub node_id: String,
    pub tenant: String,
    pub grant: ClusterGrant,
    pub state_dir: PathBuf,
    pub default_store_dir: PathBuf,
    pub allowed_mount_root: Option<PathBuf>,
    pub stage_mode: StageMode,
    /// Opt-in `allow_other` for privileged/kubelet FUSE3 CSI mounts (default `false` so
    /// rootless hosts without `/etc/fuse.conf` `user_allow_other` keep working, `CLOUD2-P2-14`).
    pub fuse_allow_other: bool,
    pub max_volumes_per_node: i64,
    pub clock: ClockFn,
    pub keepalive_interval_override: Option<Duration>,
    /// Optional path to `0600` node/SA `ML-KEM-1024` + `ML-DSA-87` key bundle for Wave E
    /// encrypted volume mounting.
    pub key_bundle_path: Option<PathBuf>,
    /// When `true`, reject even unannotated local volumes (`head.encryption == None`) unless
    /// explicitly mounted read-only with `public_unencrypted`.
    pub strict_encryption_policy: bool,
    /// Optional root confining `os.csi/dek_wrap_path` and `os.csi/keyring_path` from
    /// publish/volume context (defaults to the staged volume's `store_dir`).
    pub allowed_key_wrap_root: Option<PathBuf>,
    /// Optional per-volume pre-resolved Wave E [`cowtree::VolumeCryptoContext`] map (e.g. after
    /// calling `os_csi::volume_crypto::resolve_remote_volume_crypto`).
    pub volume_crypto: Arc<std::sync::Mutex<HashMap<String, cowtree::VolumeCryptoContext>>>,
}

impl CsiNodeConfig {
    pub fn new(
        node_id: impl Into<String>,
        tenant: impl Into<String>,
        grant: ClusterGrant,
        state_dir: PathBuf,
        default_store_dir: PathBuf,
    ) -> Self {
        Self {
            node_id: node_id.into(),
            tenant: tenant.into(),
            grant,
            state_dir,
            default_store_dir,
            allowed_mount_root: None,
            stage_mode: StageMode::Auto,
            fuse_allow_other: false,
            max_volumes_per_node: 64,
            clock: system_clock_secs(),
            keepalive_interval_override: None,
            key_bundle_path: None,
            strict_encryption_policy: false,
            allowed_key_wrap_root: None,
            volume_crypto: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }
}

/// Validate a CSI staging/target path: must be absolute, contain no NUL or `..`, have no symlink
/// components along its existing prefix, and stay confined within `allowed_root` if configured.
pub fn validate_node_path(raw: &str, allowed_root: Option<&Path>) -> CsiResult<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(CsiError::invalid_argument("empty or NUL mount path"));
    }
    let path = PathBuf::from(raw);
    if !path.is_absolute() {
        return Err(CsiError::invalid_argument(format!(
            "mount path must be absolute: {raw}"
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CsiError::invalid_argument(format!(
                "mount path must not contain '..': {raw}"
            )));
        }
    }
    // Verify no existing ancestor or final component is a symlink.
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(comp, Component::RootDir) {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(CsiError::permission_denied(format!(
                "refusing symlink component in mount path: {}",
                cur.display()
            )));
        }
    }
    if let Some(root) = allowed_root
        && !path.starts_with(root)
    {
        return Err(CsiError::permission_denied(format!(
            "mount path {} escapes allowed root {}",
            path.display(),
            root.display()
        )));
    }
    Ok(path)
}

fn detect_host_subvol_backend(path: &Path) -> &'static str {
    let Ok(cpath) = CString::new(path.to_string_lossy().as_bytes()) else {
        return "host_subvol_dir";
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } == 0 {
        let magic = st.f_type as i64;
        if magic == BTRFS_SUPER_MAGIC {
            return "host_subvol_btrfs";
        }
        if magic == ZFS_SUPER_MAGIC {
            return "host_subvol_zfs";
        }
    }
    "host_subvol_dir"
}

// ---------------------------------------------------------------------------
// Live fenced CowFs actor (for HostSubvol & direct node-staged FS operations)
// ---------------------------------------------------------------------------

enum CowFsActorCmd {
    WriteFile {
        rel_path: String,
        bytes: Vec<u8>,
        flush: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    ReadFile {
        rel_path: String,
        reply: oneshot::Sender<Result<Vec<u8>, Errno>>,
    },
    Flush {
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Stats {
        reply: oneshot::Sender<Result<(u64, u64, u64), Errno>>,
    },
    HandoffAcquire {
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    HandoffRelease {
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    CloseClean {
        reply: oneshot::Sender<Result<(), Errno>>,
    },
}

struct CowFsActorHandle {
    tx: mpsc::UnboundedSender<CowFsActorCmd>,
    _fence_flag: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl CowFsActorHandle {
    #[allow(clippy::too_many_arguments)]
    fn start(
        store_dir: PathBuf,
        volume_id: VolumeId,
        readonly: bool,
        writer_mode: WriterMode,
        fence_flag: Arc<AtomicBool>,
        lease_deadline: Arc<LeaseDeadline>,
        fence_file: PathBuf,
        fence_state_base: FenceStateFile,
        handoff_socket: Option<PathBuf>,
        encryption_policy: os_nbd::volume_crypto::VolumeMountEncryptionPolicy,
        clock: ClockFn,
    ) -> CsiResult<Self> {
        let (tx, mut rx) = mpsc::unbounded_channel::<CowFsActorCmd>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), Errno>>();
        let actor_fence = Arc::clone(&fence_flag);
        let ho_sock_for_actor = handoff_socket.clone();
        let tx_for_handoff = tx.clone();

        let thread = std::thread::Builder::new()
            .name(format!(
                "os-csi-fs-{}",
                volume_id.0.chars().take(12).collect::<String>()
            ))
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let _ = ready_tx.send(Err(Errno::EIO));
                    return;
                };
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let clk_for_reopen = Arc::clone(&clock);
                    let open_cowfs = |wm: WriterMode| {
                        let store_dir = store_dir.clone();
                        let volume_id = volume_id.clone();
                        let clk_fn = Arc::clone(&clk_for_reopen);
                        let enc_pol = encryption_policy.clone();
                        async move {
                            let hs = Rc::new(NativeSqliteHeadStore::open(&store_dir)?);
                            let ps = Rc::new(NativePackStore::open(&store_dir)?);
                            let head = cowtree::HeadStore::read_head(&*hs, &volume_id).await?;
                            let raw_root = cowtree::HeadStore::get_node(&*hs, &head.root).await?;
                            let resolved_crypto = os_nbd::volume_crypto::enforce_local_head_policy(
                                &head, &raw_root, readonly, &enc_pol,
                            )?;
                            let clk: os_cowfs::CowFsClock = Rc::new(move || Timespec {
                                sec: (clk_fn)(),
                                nsec: 0,
                            });
                            let mode = if readonly {
                                CowFsOpenMode::ReadOnly
                            } else {
                                CowFsOpenMode::ReadWrite(wm)
                            };
                            let mut cfg = CowFsConfig::remote(clk);
                            if let Some(ctx) = resolved_crypto {
                                cfg = cfg.with_crypto(ctx);
                            }
                            let fs = CowFs::open(hs, ps, volume_id, mode, cfg).await?;
                            Ok::<_, Errno>(Rc::new(fs))
                        }
                    };

                    let mut fs_opt: Option<Rc<CowFs<NativeSqliteHeadStore, NativePackStore>>> =
                        match open_cowfs(writer_mode).await {
                            Ok(fs) => Some(fs),
                            Err(e) => {
                                let _ = ready_tx.send(Err(e));
                                return;
                            }
                        };

                    let (ho_stop_tx, mut ho_stop_rx) = watch::channel(false);
                    if let Some(sock_path) = ho_sock_for_actor.clone() {
                        match bind_unix_socket_0600(&sock_path) {
                            Ok(listener) => {
                                let cmd_tx = tx_for_handoff.clone();
                                tokio::task::spawn_local(async move {
                                    loop {
                                        tokio::select! {
                                            changed = ho_stop_rx.changed() => {
                                                if changed.is_err() || *ho_stop_rx.borrow() {
                                                    break;
                                                }
                                            }
                                            acc = listener.accept() => {
                                                let Ok((stream, _)) = acc else {
                                                    break;
                                                };
                                                let c_tx = cmd_tx.clone();
                                                tokio::task::spawn_local(async move {
                                                    let (r, mut w) = stream.into_split();
                                                    let mut br = BufReader::new(r.take(64));
                                                    let mut line = String::new();
                                                    if br.read_line(&mut line).await.is_ok() {
                                                        let trimmed = line.trim();
                                                        let (rep_tx, rep_rx) = oneshot::channel();
                                                        let cmd = match trimmed {
                                                            "ACQUIRE" => Some(CowFsActorCmd::HandoffAcquire { reply: rep_tx }),
                                                            "RELEASE" => Some(CowFsActorCmd::HandoffRelease { reply: rep_tx }),
                                                            _ => None,
                                                        };
                                                        let resp = if let Some(c) = cmd {
                                                            if c_tx.send(c).is_ok() {
                                                                match rep_rx.await {
                                                                    Ok(Ok(())) => "OK\n",
                                                                    Ok(Err(Errno::ESTALE)) => "ESTALE\n",
                                                                    Ok(Err(Errno::EBUSY)) => "EBUSY\n",
                                                                    _ => "ERR\n",
                                                                }
                                                            } else {
                                                                "ERR\n"
                                                            }
                                                        } else {
                                                            "EINVAL\n"
                                                        };
                                                        let _ = w.write_all(resp.as_bytes()).await;
                                                        let _ = w.flush().await;
                                                    }
                                                });
                                            }
                                        }
                                    }
                                });
                            }
                            Err(_) => {
                                if let Some(fs) = fs_opt.take() {
                                    let _ = fs.close_clean().await;
                                }
                                let _ = ready_tx.send(Err(Errno::EIO));
                                return;
                            }
                        }
                    }

                    let _ = ready_tx.send(Ok(()));

                    let trip_fence = || {
                        actor_fence.store(true, Ordering::SeqCst);
                        lease_deadline.expire_now();
                        let mut st = fence_state_base.clone();
                        st.fenced = true;
                        let _ = write_fence_state_file(&fence_file, &st);
                    };
                    let check_fenced = || -> bool {
                        if actor_fence.load(Ordering::SeqCst) {
                            return true;
                        }
                        if lease_deadline.is_expired() {
                            trip_fence();
                            return true;
                        }
                        false
                    };

                    let mut handed_off = false;
                    while let Some(cmd) = rx.recv().await {
                        match cmd {
                            CowFsActorCmd::WriteFile {
                                rel_path,
                                bytes,
                                flush,
                                reply,
                            } => {
                                let res = if readonly {
                                    Err(Errno::EROFS)
                                } else if check_fenced() {
                                    Err(Errno::ESTALE)
                                } else if let Some(ref fs) = fs_opt {
                                    let res = match write_cowfs_rel_file(fs, &rel_path, &bytes)
                                        .await
                                    {
                                        Ok(()) if flush => fs.commit_tx_group().await.map(|_| ()),
                                        other => other,
                                    };
                                    if res == Err(Errno::ESTALE) {
                                        trip_fence();
                                    }
                                    res
                                } else {
                                    Err(Errno::EBUSY)
                                };
                                let _ = reply.send(res);
                            }
                            CowFsActorCmd::ReadFile { rel_path, reply } => {
                                let res = if let Some(ref fs) = fs_opt {
                                    read_cowfs_rel_file(fs, &rel_path).await
                                } else {
                                    Err(Errno::EBUSY)
                                };
                                let _ = reply.send(res);
                            }
                            CowFsActorCmd::Flush { reply } => {
                                let res = if readonly {
                                    Ok(())
                                } else if check_fenced() {
                                    Err(Errno::ESTALE)
                                } else if handed_off {
                                    Err(Errno::EBUSY)
                                } else if let Some(ref fs) = fs_opt {
                                    let cr = fs.commit_tx_group().await.map(|_| ());
                                    if cr == Err(Errno::ESTALE) {
                                        trip_fence();
                                    }
                                    cr
                                } else {
                                    Err(Errno::EBUSY)
                                };
                                let _ = reply.send(res);
                            }
                            CowFsActorCmd::Stats { reply } => {
                                let res = if let Some(ref fs) = fs_opt {
                                    fs.statfs(&Cred::root()).await.map(|st| {
                                        let bsz = st.block_size;
                                        let total = st.blocks.saturating_mul(bsz);
                                        let avail = st.blocks_free.saturating_mul(bsz);
                                        let used = total.saturating_sub(avail);
                                        (total, used, avail)
                                    })
                                } else {
                                    Err(Errno::EBUSY)
                                };
                                let _ = reply.send(res);
                            }
                            CowFsActorCmd::HandoffAcquire { reply } => {
                                let res = if readonly {
                                    Err(Errno::EROFS)
                                } else if check_fenced() {
                                    Err(Errno::ESTALE)
                                } else if handed_off {
                                    Err(Errno::EBUSY)
                                } else if let Some(ref fs) = fs_opt {
                                    let r1 = fs.renew_lease().await;
                                    let r2 = if r1.is_ok() {
                                        fs.commit_tx_group().await.map(|_| ())
                                    } else {
                                        r1
                                    };
                                    if r2 == Err(Errno::ESTALE) {
                                        trip_fence();
                                        if let Some(fs_owned) = fs_opt.take() {
                                            let _ = fs_owned.close_clean().await;
                                        }
                                        Err(Errno::ESTALE)
                                    } else if let Err(e) = r2 {
                                        // Keep `fs_opt` intact on transient errors so the actor
                                        // is never wedged! (P2-3)
                                        Err(e)
                                    } else {
                                        match fs.close_clean().await {
                                            Ok(()) => { fs_opt.take(); handed_off = true; Ok(()) }
                                            Err(e) => Err(e),
                                        }
                                    }
                                } else {
                                    Err(Errno::EBUSY)
                                };
                                let _ = reply.send(res);
                            }
                            CowFsActorCmd::HandoffRelease { reply } => {
                                let res = if actor_fence.load(Ordering::SeqCst) { Err(Errno::ESTALE) }
                                    else if handed_off { open_cowfs(WriterMode::Exclusive).await.map(|fs| {
                                        fs_opt = Some(fs); handed_off = false;
                                    }) } else { Ok(()) };
                                if res == Err(Errno::ESTALE) { trip_fence(); }
                                let _ = reply.send(res);
                            }
                            CowFsActorCmd::CloseClean { reply } => {
                                let _ = ho_stop_tx.send(true);
                                let res = if let Some(fs) = fs_opt.take() {
                                    if !readonly && !actor_fence.load(Ordering::SeqCst) {
                                        let r = fs.commit_tx_group().await.map(|_| ());
                                        let c = fs.close_clean().await;
                                        if r == Err(Errno::ESTALE) {
                                            trip_fence();
                                            Err(Errno::ESTALE)
                                        } else {
                                            r.and(c)
                                        }
                                    } else {
                                        let close = fs.close_clean().await;
                                        if actor_fence.load(Ordering::SeqCst) {
                                            Err(Errno::ESTALE)
                                        } else {
                                            close
                                        }
                                    }
                                } else {
                                    Ok(())
                                };
                                let _ = reply.send(res);
                                break;
                            }
                        }
                    }
                });
            })
            .map_err(|e| CsiError::internal(format!("spawn cowfs actor: {e}")))?;

        ready_rx
            .recv()
            .map_err(|_| CsiError::internal("cowfs actor exited during open"))?
            .map_err(|e| match e {
                Errno::EACCES | Errno::EPERM => CsiError::permission_denied(format!(
                    "open cowfs volume encryption/access denied: {e:?}"
                )),
                Errno::EINVAL => {
                    CsiError::invalid_argument(format!("open cowfs volume failed: {e:?}"))
                }
                Errno::ESTALE => CsiError::failed_precondition(
                    "open cowfs volume failed: ESTALE (fenced or rekey_required)",
                ),
                other => {
                    CsiError::failed_precondition(format!("open cowfs volume failed: {other:?}"))
                }
            })?;

        Ok(Self {
            tx,
            _fence_flag: fence_flag,
            thread: Some(thread),
        })
    }

    async fn write_file(&self, rel_path: String, bytes: Vec<u8>, flush: bool) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(CowFsActorCmd::WriteFile {
                rel_path,
                bytes,
                flush,
                reply,
            })
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    async fn read_file(&self, rel_path: String) -> Result<Vec<u8>, Errno> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(CowFsActorCmd::ReadFile { rel_path, reply })
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    async fn flush(&self) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(CowFsActorCmd::Flush { reply })
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    async fn stats(&self) -> Result<(u64, u64, u64), Errno> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(CowFsActorCmd::Stats { reply })
            .map_err(|_| Errno::EIO)?;
        rx.await.map_err(|_| Errno::EIO)?
    }

    async fn close_clean(&mut self) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        let res = if self.tx.send(CowFsActorCmd::CloseClean { reply }).is_ok() {
            rx.await.unwrap_or(Err(Errno::EIO))
        } else {
            Err(Errno::EIO)
        };
        if let Some(th) = self.thread.take() {
            th.join().map_err(|_| Errno::EIO)?;
        }
        res
    }

    fn shutdown(&mut self) {
        if self.thread.is_none() {
            return;
        }
        let (reply, _rx) = oneshot::channel();
        let _ = self.tx.send(CowFsActorCmd::CloseClean { reply });
        if let Some(th) = self.thread.take() {
            let _ = th.join();
        }
    }
}

impl Drop for CowFsActorHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn write_cowfs_rel_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    rel_path: &str,
    bytes: &[u8],
) -> Result<(), Errno> {
    let mut root_cred = Cred::root();
    root_cred.umask = 0;
    let parts: Vec<&str> = rel_path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|&p| p == "." || p == "..") {
        return Err(Errno::EINVAL);
    }
    let mut dir_h = fs.root();
    for seg in &parts[..parts.len() - 1] {
        dir_h = match fs.lookup(&root_cred, &dir_h, seg).await {
            Ok(e) => e.handle,
            Err(Errno::ENOENT) => fs.mkdir(&root_cred, &dir_h, seg, 0o755).await?.handle,
            Err(e) => return Err(e),
        };
    }
    let fname = parts[parts.len() - 1];
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    let open = match fs.lookup(&root_cred, &dir_h, fname).await {
        Ok(ent) => {
            let o = fs.open(&root_cred, &ent.handle, &opts).await?;
            fs.set_len(&o, 0).await?;
            o
        }
        Err(Errno::ENOENT) => fs.create(&root_cred, &dir_h, fname, 0o644, &opts).await?.1,
        Err(e) => return Err(e),
    };
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        let w = fs
            .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
            .await?;
        if w.len == 0 {
            let _ = fs.release(&open).await;
            return Err(Errno::EIO);
        }
        off += w.len as u64;
    }
    fs.release(&open).await
}

async fn read_cowfs_rel_file(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    rel_path: &str,
) -> Result<Vec<u8>, Errno> {
    let root_cred = Cred::root();
    let parts: Vec<&str> = rel_path.split('/').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|&p| p == "." || p == "..") {
        return Err(Errno::EINVAL);
    }
    let mut cur_h = fs.root();
    for seg in parts {
        cur_h = fs.lookup(&root_cred, &cur_h, seg).await?.handle;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    let open = fs.open(&root_cred, &cur_h, &opts).await?;
    let mut out = Vec::new();
    let mut off = 0u64;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = fs.read_at(&open, &mut buf, off).await?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
    }
    fs.release(&open).await?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Live FUSE3 background handle
// ---------------------------------------------------------------------------

struct FuseDaemonHandle {
    mountpoint: PathBuf,
    ctrl_tx: mpsc::UnboundedSender<FuseControlCmd>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FuseDaemonHandle {
    #[allow(clippy::too_many_arguments)]
    fn start(
        mountpoint: PathBuf,
        store_dir: PathBuf,
        volume_id: VolumeId,
        readonly: bool,
        allow_other: bool,
        writer_mode: WriterMode,
        fence_flag: Arc<AtomicBool>,
        lease_deadline: Arc<LeaseDeadline>,
        fence_file: PathBuf,
        fence_state_base: FenceStateFile,
        handoff_socket: Option<PathBuf>,
        encryption_policy: os_nbd::volume_crypto::VolumeMountEncryptionPolicy,
        clock: ClockFn,
    ) -> std::io::Result<Self> {
        let fd = mount_via_fusermount3_with_options(&mountpoint, &volume_id.0, readonly, allow_other)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel::<FuseControlCmd>();
        let ctrl_tx_for_handoff = ctrl_tx.clone();
        let ho_sock_for_thread = handoff_socket.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let thread = std::thread::Builder::new()
            .name(format!(
                "os-csi-fuse-{}",
                volume_id.0.chars().take(12).collect::<String>()
            ))
            .spawn(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    let _ = ready_tx.send(Err("tokio runtime init failed".into()));
                    return;
                };
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let open_cowfs = |wm: WriterMode| {
                        let store_dir = store_dir.clone();
                        let volume_id = volume_id.clone();
                        let clk_fn = Arc::clone(&clock);
                        let enc_pol = encryption_policy.clone();
                        async move {
                            let hs = NativeSqliteHeadStore::open(&store_dir)?;
                            let ps = NativePackStore::open(&store_dir)?;
                            let head = cowtree::HeadStore::read_head(&hs, &volume_id).await?;
                            let raw_root = cowtree::HeadStore::get_node(&hs, &head.root).await?;
                            let resolved_crypto = os_nbd::volume_crypto::enforce_local_head_policy(
                                &head, &raw_root, readonly, &enc_pol,
                            )?;
                            let clk: os_cowfs::CowFsClock = Rc::new(move || Timespec {
                                sec: (clk_fn)(),
                                nsec: 0,
                            });
                            let mode = if readonly {
                                CowFsOpenMode::ReadOnly
                            } else {
                                CowFsOpenMode::ReadWrite(wm)
                            };
                            let mut cfg = CowFsConfig::remote(clk);
                            if let Some(ctx) = resolved_crypto {
                                cfg = cfg.with_crypto(ctx);
                            }
                            let fs = CowFs::open(Rc::new(hs), Rc::new(ps), volume_id, mode, cfg)
                                .await?;
                            Ok::<_, Errno>(Rc::new(fs))
                        }
                    };

                    let fs = match open_cowfs(writer_mode).await {
                        Ok(fs) => fs,
                        Err(e) => {
                            let _ =
                                ready_tx.send(Err(format!("open cowfs for FUSE failed: {e:?}")));
                            return;
                        }
                    };

                    let (ho_stop_tx, mut ho_stop_rx) = watch::channel(false);
                    if let Some(sock_path) = ho_sock_for_thread.clone() {
                        match bind_unix_socket_0600(&sock_path) {
                            Ok(listener) => {
                                let c_tx = ctrl_tx_for_handoff.clone();
                                tokio::task::spawn_local(async move {
                                    loop {
                                        tokio::select! {
                                            changed = ho_stop_rx.changed() => {
                                                if changed.is_err() || *ho_stop_rx.borrow() {
                                                    break;
                                                }
                                            }
                                            acc = listener.accept() => {
                                                let Ok((stream, _)) = acc else {
                                                    break;
                                                };
                                                let c_tx2 = c_tx.clone();
                                                tokio::task::spawn_local(async move {
                                                    let (r, mut w) = stream.into_split();
                                                    let mut br = BufReader::new(r.take(64));
                                                    let mut line = String::new();
                                                    if br.read_line(&mut line).await.is_ok() {
                                                        let (rep_tx, rep_rx) = oneshot::channel();
                                                        let cmd = match line.trim() {
                                                            "ACQUIRE" => Some(FuseControlCmd::HandoffAcquire { reply: rep_tx }),
                                                            "RELEASE" => Some(FuseControlCmd::HandoffRelease { reply: rep_tx }),
                                                            _ => None,
                                                        };
                                                        let resp = if let Some(c) = cmd {
                                                            if c_tx2.send(c).is_ok() {
                                                                match rep_rx.await {
                                                                    Ok(Ok(())) => "OK\n",
                                                                    Ok(Err(Errno::ESTALE)) => "ESTALE\n",
                                                                    Ok(Err(Errno::EBUSY)) => "EBUSY\n",
                                                                    Ok(Err(Errno::EROFS)) => "EROFS\n",
                                                                    _ => "ERR\n",
                                                                }
                                                            } else {
                                                                "ERR\n"
                                                            }
                                                        } else {
                                                            "EINVAL\n"
                                                        };
                                                        let _ = w.write_all(resp.as_bytes()).await;
                                                        let _ = w.flush().await;
                                                    }
                                                });
                                            }
                                        }
                                    }
                                });
                            }
                            Err(e) => {
                                let _ = fs.close_clean().await;
                                let _ = ready_tx
                                    .send(Err(format!("bind FUSE handoff socket failed: {e}")));
                                return;
                            }
                        }
                    }

                    let _ = ready_tx.send(Ok(()));
                    let ff = fence_file.clone();
                    let fsb = fence_state_base.clone();
                    let dl_for_fuse = Arc::clone(&lease_deadline);
                    let dl_for_cb = Arc::clone(&lease_deadline);
                    let session = FuseCowFsSession::new(fs, fence_flag.clone())
                        .with_fence_validator(Arc::new(move || !dl_for_fuse.is_expired()))
                        .with_on_fenced(Arc::new(move || {
                            dl_for_cb.expire_now();
                            let mut st = fsb.clone();
                            st.fenced = true;
                            let _ = write_fence_state_file(&ff, &st);
                        }));
                    let served = serve_fuse_fd_with_control(
                        fd,
                        session,
                        stop_clone.clone(),
                        ctrl_rx,
                        || open_cowfs(WriterMode::Exclusive),
                    )
                    .await;
                    if let Err(e) = served {
                        fence_flag.store(true, Ordering::SeqCst);
                        let mut st = fence_state_base;
                        st.fenced = true;
                        if let Err(fence_error) = write_fence_state_file(&fence_file, &st) {
                            eprintln!("CSI FUSE channel failed ({e}), persisting fence failed: {fence_error}");
                        }
                    }
                    let _ = ho_stop_tx.send(true);
                });
            })?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                mountpoint,
                ctrl_tx,
                stop,
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                stop.store(true, Ordering::SeqCst);
                let _ = unmount_via_fusermount3(&mountpoint);
                let _ = thread.join();
                Err(std::io::Error::other(e))
            }
            Err(_) => {
                stop.store(true, Ordering::SeqCst);
                let _ = unmount_via_fusermount3(&mountpoint);
                let _ = thread.join();
                Err(std::io::Error::other("FUSE daemon exited during startup"))
            }
        }
    }

    async fn shutdown_checked(&mut self) -> Result<(), Errno> {
        let (reply, rx) = oneshot::channel();
        let res = if self
            .ctrl_tx
            .send(FuseControlCmd::Shutdown { reply })
            .is_ok()
        {
            rx.await.unwrap_or(Err(Errno::EIO))
        } else {
            Err(Errno::EIO)
        };
        self.stop.store(true, Ordering::SeqCst);
        let unmount = unmount_via_fusermount3(&self.mountpoint).map_err(|_| Errno::EIO);
        if let Some(th) = self.thread.take() {
            th.join().map_err(|_| Errno::EIO)?;
        }
        res.and(unmount)
    }

    fn shutdown(&mut self) {
        if self.thread.is_none() {
            return;
        }
        let (reply, _rx) = oneshot::channel();
        let _ = self.ctrl_tx.send(FuseControlCmd::Shutdown { reply });
        self.stop.store(true, Ordering::SeqCst);
        let _ = unmount_via_fusermount3(&self.mountpoint);
        if let Some(th) = self.thread.take() {
            let _ = th.join();
        }
    }
}

impl Drop for FuseDaemonHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Staged Volume Runtime State & Watchdog
// ---------------------------------------------------------------------------

enum StagedBackend {
    Fuse(FuseDaemonHandle),
    HostSubvol {
        actor: Arc<tokio::sync::Mutex<CowFsActorHandle>>,
        backend_label: &'static str,
    },
    NbdBlock(NbdServerHandle),
}

struct StagedVolume {
    volume_id: String,
    volume_kind: CsiVolumeKind,
    store_dir: PathBuf,
    staging_target_path: PathBuf,
    readonly: bool,
    fence_epoch: u64,
    lease_id: u64,
    block_size: u32,
    capacity_bytes: u64,
    fence_flag: Arc<AtomicBool>,
    lease_deadline: Arc<LeaseDeadline>,
    fence_file: PathBuf,
    handoff_socket: Option<PathBuf>,
    lock_file: PathBuf,
    encryption_mode: Option<cowtree::VolumeEncryptionMode>,
    public_unencrypted_ro: bool,
    dek_wrap_path: Option<PathBuf>,
    keyring_path: Option<PathBuf>,
    keepalive_stop: watch::Sender<bool>,
    keepalive_task: Option<tokio::task::JoinHandle<()>>,
    expiry_task: Option<tokio::task::JoinHandle<()>>,
    backend: StagedBackend,
    _stage_owner: std::fs::File,
}

impl StagedVolume {
    fn stage_backend_name(&self) -> String {
        match &self.backend {
            StagedBackend::Fuse(_) => "fuse3".into(),
            StagedBackend::HostSubvol { backend_label, .. } => (*backend_label).into(),
            StagedBackend::NbdBlock(_) => "nbd_unix".into(),
        }
    }

    fn nbd_socket(&self) -> Option<PathBuf> {
        match &self.backend {
            StagedBackend::NbdBlock(h) => Some(h.socket_path().to_path_buf()),
            _ => None,
        }
    }

    async fn close_storage(&mut self) -> Result<(), Errno> {
        match &mut self.backend {
            StagedBackend::HostSubvol { actor, .. } => actor.lock().await.close_clean().await,
            StagedBackend::NbdBlock(nbd) => nbd.shutdown().await,
            StagedBackend::Fuse(fuse) => fuse.shutdown_checked().await,
        }
    }

    fn stop_all(&mut self) {
        let _ = self.keepalive_stop.send(true);
        if let Some(t) = self.keepalive_task.take() {
            t.abort();
        }
        if let Some(t) = self.expiry_task.take() {
            t.abort();
        }
        match &mut self.backend {
            StagedBackend::Fuse(f) => f.shutdown(),
            StagedBackend::HostSubvol { .. } => {}
            StagedBackend::NbdBlock(nbd) => nbd.shutdown_blocking(),
        }
    }
}

fn storage_error(e: Errno) -> CsiError {
    if e == Errno::EACCES || e == Errno::EPERM {
        CsiError::permission_denied(format!("storage encryption/access denied: {e:?}"))
    } else if e == Errno::ESTALE || e == Errno::EBUSY {
        CsiError::failed_precondition(format!("{e:?}"))
    } else if e == Errno::EINVAL {
        CsiError::invalid_argument("invalid storage argument or encryption metadata")
    } else {
        CsiError::internal(format!("storage operation failed: {e:?}"))
    }
}

fn sync_mount(path: &Path) -> CsiResult<()> {
    use std::os::fd::AsRawFd;
    let file = std::fs::File::open(path).map_err(|e| CsiError::internal(e.to_string()))?;
    if unsafe { libc::syncfs(file.as_raw_fd()) } != 0 {
        return Err(CsiError::internal(format!(
            "sync publication: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn fd_mount_id(f: &std::fs::File) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| std::io::Error::other("mount ID unavailable"))
}

fn current_mount_id(path: &Path) -> CsiResult<Option<u64>> {
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        res => res.map_err(|e| CsiError::internal(e.to_string()))?,
    };
    fd_mount_id(&f)
        .map(Some)
        .map_err(|e| CsiError::internal(e.to_string()))
}

fn is_mountpoint(path: &Path) -> CsiResult<bool> {
    let path_file = |p: &Path| {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(p)
    };
    let target = match path_file(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        res => res.map_err(|e| CsiError::internal(e.to_string()))?,
    };
    let parent = path
        .parent()
        .ok_or_else(|| CsiError::invalid_argument("root mount is not a publication"))?;
    let distinct = || Ok::<_, std::io::Error>(fd_mount_id(&target)? != fd_mount_id(&path_file(parent)?)?);
    distinct().map_err(|e| CsiError::internal(e.to_string()))
}

fn same_inode(target: &Path, stage: &Path) -> CsiResult<bool> {
    let dst = match std::fs::metadata(target) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        other => other.map_err(|e| CsiError::internal(e.to_string()))?,
    };
    let src = std::fs::metadata(stage).map_err(|e| CsiError::failed_precondition(e.to_string()))?;
    Ok((dst.dev(), dst.ino()) == (src.dev(), src.ino()))
}

fn tmp_bind_path(state_dir: &Path, target_path: &Path) -> PathBuf {
    state_dir
        .join("tmp-bind")
        .join(sha256_hex(&target_path.to_string_lossy()))
}

/// Fail-closed cleanup of the private staged bind-mount path for `target_path`.
/// Repeatedly unmounts `tmp_mount` while it remains a mountpoint and removes the directory
/// so crash/retry/unpublish never leaks a staged mount or stacks bind mounts on retry.
fn cleanup_tmp_bind(state_dir: &Path, target_path: &Path) -> CsiResult<()> {
    let tmp_mount = tmp_bind_path(state_dir, target_path);
    let tmp_c = CString::new(tmp_mount.as_os_str().as_bytes())
        .map_err(|e| CsiError::invalid_argument(format!("invalid tmp-bind path: {e}")))?;
    const MAX_UNMOUNTS: usize = 64;
    for _ in 0..MAX_UNMOUNTS {
        if !is_mountpoint(&tmp_mount)? {
            break;
        }
        if unsafe { libc::umount(tmp_c.as_ptr()) } != 0 {
            return Err(CsiError::internal(format!(
                "cleanup staged tmp-bind unmount {}: {}",
                tmp_mount.display(),
                std::io::Error::last_os_error()
            )));
        }
    }
    if is_mountpoint(&tmp_mount)? {
        return Err(CsiError::internal(format!(
            "staged tmp-bind mount remained active after unmount: {}",
            tmp_mount.display()
        )));
    }
    match std::fs::remove_dir(&tmp_mount) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(CsiError::internal(format!(
            "remove staged tmp-bind dir {}: {e}",
            tmp_mount.display()
        ))),
    }
}

/// CSI v1.9 Node plugin generic over `ClusterStore`.
pub struct OsCsiNode<C: ClusterStore + Send + Sync + 'static> {
    store: Arc<C>,
    cfg: CsiNodeConfig,
    staged: Mutex<HashMap<String, StagedVolume>>,
    operations: tokio::sync::Mutex<()>,
}

impl<C: ClusterStore + Send + Sync + 'static> OsCsiNode<C> {
    pub fn new(store: Arc<C>, cfg: CsiNodeConfig) -> Self {
        for sub in ["nbd", "published", "fences", "handoff", "locks"] {
            let p = cfg.state_dir.join(sub);
            let _ = std::fs::create_dir_all(&p);
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700));
        }
        Self {
            store,
            cfg,
            staged: Mutex::new(HashMap::new()),
            operations: tokio::sync::Mutex::new(()),
        }
    }

    pub fn state_dir(&self) -> &Path {
        &self.cfg.state_dir
    }

    pub fn nbd_socket_for_volume(&self, volume_id: &str) -> Option<PathBuf> {
        self.staged
            .lock()
            .unwrap()
            .get(volume_id)
            .and_then(StagedVolume::nbd_socket)
    }

    pub fn is_volume_fenced(&self, volume_id: &str) -> bool {
        self.staged
            .lock()
            .unwrap()
            .get(volume_id)
            .is_some_and(|s| s.fence_flag.load(Ordering::SeqCst) || s.lease_deadline.is_expired())
    }

    /// Directly exercise a staged `HostSubvol` volume's live fenced `CowFs` actor: write + commit.
    pub async fn write_staged_file(
        &self,
        volume_id: &str,
        rel_path: &str,
        bytes: &[u8],
        flush: bool,
    ) -> Result<(), Errno> {
        let actor = {
            let guard = self.staged.lock().unwrap();
            let staged = guard.get(volume_id).ok_or(Errno::ENOENT)?;
            match &staged.backend {
                StagedBackend::HostSubvol { actor, .. } => Arc::clone(actor),
                _ => return Err(Errno::EINVAL),
            }
        };
        let a = actor.lock().await;
        a.write_file(rel_path.to_string(), bytes.to_vec(), flush)
            .await
    }

    /// Read a file from a staged `HostSubvol` volume's live `CowFs` actor.
    pub async fn read_staged_file(
        &self,
        volume_id: &str,
        rel_path: &str,
    ) -> Result<Vec<u8>, Errno> {
        let actor = {
            let guard = self.staged.lock().unwrap();
            let staged = guard.get(volume_id).ok_or(Errno::ENOENT)?;
            match &staged.backend {
                StagedBackend::HostSubvol { actor, .. } => Arc::clone(actor),
                _ => return Err(Errno::EINVAL),
            }
        };
        let a = actor.lock().await;
        a.read_file(rel_path.to_string()).await
    }

    /// Host-directory copies cannot represent the live backing filesystem.
    pub async fn sync_staged_host_dir(&self, _volume_id: &str) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// Re-verify a staged volume's fencing lease against `ClusterState`; trips local sticky fence
    /// AND atomically marks the CSI fence state file fenced (`ESTALE`).
    pub async fn check_and_enforce_fence(&self, volume_id: &str) -> Result<(), Errno> {
        let (fence_epoch, lease_id, readonly, fence_flag, lease_deadline, fence_file) = {
            let guard = self.staged.lock().unwrap();
            let staged = guard.get(volume_id).ok_or(Errno::ENOENT)?;
            (
                staged.fence_epoch,
                staged.lease_id,
                staged.readonly,
                Arc::clone(&staged.fence_flag),
                Arc::clone(&staged.lease_deadline),
                staged.fence_file.clone(),
            )
        };
        let now = (self.cfg.clock)();
        let rpc_start = Instant::now();
        match verify_volume_fence_with_ttl(
            &*self.store,
            &self.cfg.grant,
            &self.cfg.tenant,
            volume_id,
            &self.cfg.node_id,
            fence_epoch,
            lease_id,
            readonly,
            now,
        )
        .await
        {
            Ok(verified) => {
                lease_deadline.extend(rpc_start, verified.remaining_ttl_secs);
                Ok(())
            }
            Err(_) => {
                fence_flag.store(true, Ordering::SeqCst);
                lease_deadline.expire_now();
                let _ = write_fence_state_file(
                    &fence_file,
                    &FenceStateFile {
                        volume_id: volume_id.to_string(),
                        fence_epoch,
                        lease_id,
                        node_id: self.cfg.node_id.clone(),
                        fenced: true,
                    },
                );
                Err(Errno::ESTALE)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_keepalive_watchdog(
        &self,
        volume_id: String,
        fence_epoch: u64,
        lease_id: u64,
        lease_ttl_secs: u64,
        readonly: bool,
        fence_flag: Arc<AtomicBool>,
        lease_deadline: Arc<LeaseDeadline>,
        fence_file: PathBuf,
    ) -> (
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let (stop_tx, mut stop_rx_ka) = watch::channel(false);
        let mut stop_rx_exp = stop_tx.subscribe();
        let store = Arc::clone(&self.store);
        let grant = self.cfg.grant.clone();
        let tenant = self.cfg.tenant.clone();
        let node_id = self.cfg.node_id.clone();
        let clock = Arc::clone(&self.cfg.clock);
        let interval = self
            .cfg
            .keepalive_interval_override
            .unwrap_or_else(|| Duration::from_secs((lease_ttl_secs / 3).max(1)));

        // Task 1: Independent monotonic expiry enforcer (NEVER blocks on network RPCs, CLOUD2-P1-13).
        let exp_flag = Arc::clone(&fence_flag);
        let exp_dl = Arc::clone(&lease_deadline);
        let exp_file = fence_file.clone();
        let exp_vid = volume_id.clone();
        let exp_nid = node_id.clone();
        let expiry_task = tokio::spawn(async move {
            loop {
                if exp_flag.load(Ordering::SeqCst) {
                    exp_dl.expire_now();
                    break;
                }
                let Some(wait) = exp_dl.time_until_deadline() else {
                    exp_flag.store(true, Ordering::SeqCst);
                    exp_dl.expire_now();
                    let _ = write_fence_state_file(
                        &exp_file,
                        &FenceStateFile {
                            volume_id: exp_vid.clone(),
                            fence_epoch,
                            lease_id,
                            node_id: exp_nid.clone(),
                            fenced: true,
                        },
                    );
                    break;
                };
                tokio::select! {
                    changed = stop_rx_exp.changed() => {
                        if changed.is_err() || *stop_rx_exp.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        });

        // Task 2: Periodic keepalive + authoritative fence verification.
        let keepalive_task = tokio::spawn(async move {
            let mark_fenced = || {
                fence_flag.store(true, Ordering::SeqCst);
                lease_deadline.expire_now();
                let _ = write_fence_state_file(
                    &fence_file,
                    &FenceStateFile {
                        volume_id: volume_id.clone(),
                        fence_epoch,
                        lease_id,
                        node_id: node_id.clone(),
                        fenced: true,
                    },
                );
            };
            loop {
                tokio::select! {
                    changed = stop_rx_ka.changed() => {
                        if changed.is_err() || *stop_rx_ka.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        if fence_flag.load(Ordering::SeqCst) || lease_deadline.is_expired() {
                            mark_fenced();
                            break;
                        }
                        let now = (clock)();
                        let rpc_start = Instant::now();
                        let ka = store
                            .rpc(&grant, ClusterCall::LeaseKeepAlive { lease_id }, now)
                            .await;
                        if ka.is_err() {
                            mark_fenced();
                            break;
                        }
                        let verified = verify_volume_fence_with_ttl(
                            &*store,
                            &grant,
                            &tenant,
                            &volume_id,
                            &node_id,
                            fence_epoch,
                            lease_id,
                            readonly,
                            now,
                        )
                        .await;
                        match verified {
                            Ok(v) if !fence_flag.load(Ordering::SeqCst) && !lease_deadline.is_expired() => {
                                lease_deadline.extend(rpc_start, v.remaining_ttl_secs);
                            }
                            _ => {
                                mark_fenced();
                                break;
                            }
                        }
                    }
                }
            }
        });
        (stop_tx, keepalive_task, expiry_task)
    }

    fn check_publications(
        &self,
        volume: &str,
        allowed_generation: Option<(u64, u64)>,
    ) -> CsiResult<()> {
        let entries = std::fs::read_dir(self.cfg.state_dir.join("published"))
            .map_err(|e| CsiError::internal(e.to_string()))?;
        for entry in entries {
            let path = entry.map_err(|e| CsiError::internal(e.to_string()))?.path();
            if path.extension().is_some_and(|ext| ext == "json")
                && read_state::<PublishedVolumeDescriptor>(&path)
                    .map_err(|e| CsiError::internal(e.to_string()))?
                    .is_some_and(|d| {
                        d.volume_id == volume
                            && Some((d.fence_epoch, d.lease_id)) != allowed_generation
                    })
            {
                return Err(CsiError::failed_precondition(
                    "volume still has published targets",
                ));
            }
        }
        Ok(())
    }

    fn lock_target(&self, target: &Path) -> CsiResult<std::fs::File> {
        let path = descriptor_path(&self.cfg.state_dir, target).with_extension("lock");
        let file = open_lock(&path, true)?;
        file.try_lock().map_err(|e| {
            CsiError::new(
                CsiStatusCode::Aborted,
                format!("target operation in progress: {e}"),
            )
        })?;
        Ok(file)
    }

    fn persist_published_descriptor(&self, desc: &PublishedVolumeDescriptor) -> CsiResult<()> {
        let dir = self.cfg.state_dir.join("published");
        std::fs::create_dir_all(&dir)
            .map_err(|e| CsiError::internal(format!("create published state dir: {e}")))?;
        let key = sha256_hex(&desc.target_path.to_string_lossy());
        let final_path = dir.join(format!("{key}.json"));
        let bytes = serde_json::to_vec_pretty(desc)
            .map_err(|e| CsiError::internal(format!("serialize descriptor: {e}")))?;
        atomic_write_0600(&final_path, &bytes)
            .map_err(|e| CsiError::internal(format!("write descriptor: {e}")))?;
        Ok(())
    }

    async fn publication(
        &self,
        req: &NodePublishVolumeRequest,
    ) -> CsiResult<(PublishedVolumeDescriptor, bool)> {
        if req.volume_id.is_empty() || req.target_path.is_empty() {
            return Err(CsiError::invalid_argument(
                "volume_id and target_path are required",
            ));
        }
        let target_path =
            validate_node_path(&req.target_path, self.cfg.allowed_mount_root.as_deref())?;
        if !req.staging_target_path.is_empty() {
            let _ = validate_node_path(
                &req.staging_target_path,
                self.cfg.allowed_mount_root.as_deref(),
            )?;
        }

        // Authoritatively verify live ClusterState fence before publishing (P2-2).
        self.check_and_enforce_fence(&req.volume_id)
            .await
            .map_err(|e| match e {
                Errno::ENOENT => CsiError::failed_precondition(format!(
                    "volume {} is not staged on node {}",
                    req.volume_id, self.cfg.node_id
                )),
                _ => CsiError::failed_precondition("ESTALE: staged volume is fenced"),
            })?;

        let (desc, staged_readonly) = {
            let guard = self.staged.lock().unwrap();
            let sv = guard.get(&req.volume_id).ok_or_else(|| {
                CsiError::failed_precondition(format!(
                    "volume {} is not staged on node {}",
                    req.volume_id, self.cfg.node_id
                ))
            })?;
            if sv.fence_flag.load(Ordering::SeqCst) {
                return Err(CsiError::failed_precondition(
                    "ESTALE: staged volume is fenced",
                ));
            }
            if sv.readonly
                && !req.readonly
                && req
                    .volume_capability
                    .as_ref()
                    .is_some_and(|c| !c.access_mode.is_read_only())
            {
                return Err(CsiError::failed_precondition(
                    "writable publication requested from a read-only stage",
                ));
            }
            if (!req.staging_target_path.is_empty()
                && Path::new(&req.staging_target_path) != sv.staging_target_path)
                || req
                    .volume_capability
                    .as_ref()
                    .is_none_or(|cap| cap.is_block() != (sv.volume_kind == CsiVolumeKind::Block))
                || req
                    .publish_context
                    .get("os.csi/fence_epoch")
                    .is_some_and(|v| v.parse().ok() != Some(sv.fence_epoch))
                || req
                    .publish_context
                    .get("os.csi/lease_id")
                    .is_some_and(|v| v.parse().ok() != Some(sv.lease_id))
            {
                return Err(CsiError::failed_precondition(
                    "request does not match staged publication",
                ));
            }
            let effective_ro = sv.readonly
                || req.readonly
                || req
                    .volume_capability
                    .as_ref()
                    .is_some_and(|c| c.access_mode.is_read_only());
            match req
                .publish_context
                .get("os.csi/encryption_mode")
                .or_else(|| req.volume_context.get("os.csi/encryption_mode"))
                .map(String::as_str)
            {
                Some("encrypted")
                    if sv.encryption_mode != Some(cowtree::VolumeEncryptionMode::Encrypted) =>
                {
                    return Err(CsiError::permission_denied(
                        "os.csi/encryption_mode=encrypted requires an encrypted staged volume (EACCES)",
                    ));
                }
                Some("public_unencrypted")
                    if !effective_ro
                        || sv.encryption_mode
                            != Some(cowtree::VolumeEncryptionMode::PublicUnencrypted) =>
                {
                    return Err(CsiError::permission_denied(
                        "os.csi/encryption_mode=public_unencrypted requires a read-only public_unencrypted staged volume (EACCES)",
                    ));
                }
                Some("encrypted" | "public_unencrypted") | None => {}
                Some(other) => {
                    return Err(CsiError::invalid_argument(format!(
                        "unsupported os.csi/encryption_mode '{other}'"
                    )));
                }
            }
            (
                PublishedVolumeDescriptor {
                    state: PublicationState::Published,
                    mount_id: None,
                    volume_id: sv.volume_id.clone(),
                    volume_kind: sv.volume_kind,
                    store_dir: sv.store_dir.clone(),
                    staging_target_path: sv.staging_target_path.clone(),
                    target_path: target_path.clone(),
                    readonly: effective_ro,
                    fence_epoch: sv.fence_epoch,
                    lease_id: sv.lease_id,
                    node_id: self.cfg.node_id.clone(),
                    block_size: sv.block_size,
                    capacity_bytes: sv.capacity_bytes,
                    stage_backend: sv.stage_backend_name(),
                    nbd_socket: sv.nbd_socket(),
                    fence_file: Some(sv.fence_file.clone()),
                    handoff_socket: sv.handoff_socket.clone(),
                    lock_file: Some(sv.lock_file.clone()),
                    encryption_mode: sv.encryption_mode,
                    public_unencrypted_ro: sv.public_unencrypted_ro,
                    dek_wrap_path: sv.dek_wrap_path.clone(),
                    keyring_path: sv.keyring_path.clone(),
                },
                sv.readonly,
            )
        };

        Ok((desc, staged_readonly))
    }
}

impl<C: ClusterStore + Send + Sync + 'static> Drop for OsCsiNode<C> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.staged.lock() {
            for (_, mut sv) in guard.drain() {
                sv.stop_all();
            }
        }
    }
}

impl<C: ClusterStore + Send + Sync + 'static> CsiIdentity for OsCsiNode<C> {
    fn get_plugin_info<'a>(
        &'a self,
        _req: GetPluginInfoRequest,
    ) -> BoxFuture<'a, CsiResult<GetPluginInfoResponse>> {
        Box::pin(async move {
            let mut manifest = BTreeMap::new();
            manifest.insert("node_id".into(), self.cfg.node_id.clone());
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
            Ok(GetPluginCapabilitiesResponse {
                service_capabilities: Vec::new(),
            })
        })
    }

    fn probe<'a>(&'a self, _req: ProbeRequest) -> BoxFuture<'a, CsiResult<ProbeResponse>> {
        Box::pin(async move { Ok(ProbeResponse { ready: Some(true) }) })
    }
}

impl<C: ClusterStore + Send + Sync + 'static> CsiNode for OsCsiNode<C> {
    fn node_stage_volume<'a>(
        &'a self,
        req: NodeStageVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<NodeStageVolumeResponse>> {
        Box::pin(async move {
            let _op = self.operations.lock().await;
            if req.volume_id.is_empty() || req.staging_target_path.is_empty() {
                return Err(CsiError::invalid_argument(
                    "volume_id and staging_target_path are required",
                ));
            }
            let cap = req
                .volume_capability
                .as_ref()
                .ok_or_else(|| CsiError::invalid_argument("volume_capability is required"))?;
            if cap.access_mode.is_multi_node_multi_writer() {
                return Err(CsiError::invalid_argument(
                    "MULTI_NODE_MULTI_WRITER is not supported",
                ));
            }

            let staging_path = validate_node_path(
                &req.staging_target_path,
                self.cfg.allowed_mount_root.as_deref(),
            )?;

            // Parse fencing token from publish_context and verify against ClusterState BEFORE opening storage!
            let fence_epoch = req
                .publish_context
                .get("os.csi/fence_epoch")
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| {
                    CsiError::invalid_argument("publish_context missing os.csi/fence_epoch")
                })?;
            let lease_id = req
                .publish_context
                .get("os.csi/lease_id")
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| {
                    CsiError::invalid_argument("publish_context missing os.csi/lease_id")
                })?;
            let lease_ttl_secs = req
                .publish_context
                .get("os.csi/lease_ttl_secs")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30);
            let ctx_readonly = req
                .publish_context
                .get("os.csi/readonly")
                .is_some_and(|s| s == "true");
            let readonly = ctx_readonly || cap.access_mode.is_read_only();
            let flag_public_unencrypted = match &cap.access_type {
                crate::spec::AccessType::Mount { mount_flags, .. } => {
                    os_nbd::volume_crypto::validate_public_unencrypted_mount_flags(
                        mount_flags,
                        readonly,
                    )
                    .map_err(|_| {
                        CsiError::permission_denied(
                            "public_unencrypted mount flag requires read-only mount (EACCES)",
                        )
                    })?
                }
                crate::spec::AccessType::Block => false,
            };
            let ctx_enc_mode = req
                .publish_context
                .get("os.csi/encryption_mode")
                .or_else(|| req.volume_context.get("os.csi/encryption_mode"))
                .map(String::as_str);
            let ctx_public_unencrypted = match ctx_enc_mode {
                Some("public_unencrypted") => {
                    if !readonly {
                        return Err(CsiError::permission_denied(
                            "os.csi/encryption_mode=public_unencrypted requires read-only mount (EACCES)",
                        ));
                    }
                    true
                }
                Some("encrypted") | None => false,
                Some(other) => {
                    return Err(CsiError::invalid_argument(format!(
                        "unsupported os.csi/encryption_mode '{other}'"
                    )));
                }
            };
            let require_encrypted = ctx_enc_mode == Some("encrypted");
            if require_encrypted && flag_public_unencrypted {
                return Err(CsiError::permission_denied(
                    "cannot apply public_unencrypted flag to an encrypted volume (EACCES)",
                ));
            }
            let allow_public_unencrypted_ro = flag_public_unencrypted || ctx_public_unencrypted;
            let volume_kind = req
                .publish_context
                .get("os.csi/volume_kind")
                .and_then(|s| CsiVolumeKind::parse(s))
                .unwrap_or(if cap.is_block() {
                    CsiVolumeKind::Block
                } else {
                    CsiVolumeKind::Cowfs
                });
            // Confine `store_dir` strictly within configured `default_store_dir` (P1-2).
            let store_dir = if let Some(raw_store) = req
                .publish_context
                .get("os.csi/store_dir")
                .or_else(|| req.volume_context.get("os.csi/store_dir"))
                .filter(|s| !s.is_empty())
            {
                validate_node_path(raw_store, Some(&self.cfg.default_store_dir))?
            } else {
                self.cfg.default_store_dir.clone()
            };
            let wrap_root = self
                .cfg
                .allowed_key_wrap_root
                .as_deref()
                .unwrap_or(&store_dir);
            let dek_wrap_path = req
                .publish_context
                .get("os.csi/dek_wrap_path")
                .or_else(|| req.volume_context.get("os.csi/dek_wrap_path"))
                .filter(|s| !s.is_empty())
                .map(|raw| validate_node_path(raw, Some(wrap_root)))
                .transpose()?;
            let keyring_path = req
                .publish_context
                .get("os.csi/keyring_path")
                .or_else(|| req.volume_context.get("os.csi/keyring_path"))
                .filter(|s| !s.is_empty())
                .map(|raw| validate_node_path(raw, Some(wrap_root)))
                .transpose()?;
            let mut preloaded_crypto = self
                .cfg
                .volume_crypto
                .lock()
                .unwrap()
                .get(&req.volume_id)
                .cloned();
            if preloaded_crypto.is_none()
                && !allow_public_unencrypted_ro
                && let (Some(kp), Some(wp)) =
                    (self.cfg.key_bundle_path.as_ref(), dek_wrap_path.as_ref())
            {
                let ctx = os_nbd::volume_crypto::open_crypto_from_local_wrap_0600(
                    kp,
                    wp,
                    keyring_path.as_deref(),
                    readonly,
                )
                .map_err(|_| {
                    CsiError::permission_denied(
                        "failed to unwrap volume DEK with 0600 CSI node PQC key bundle (EACCES)",
                    )
                })?;
                preloaded_crypto = Some(ctx);
            }
            let encryption_policy = os_nbd::volume_crypto::VolumeMountEncryptionPolicy {
                allow_public_unencrypted_ro,
                strict_mode: self.cfg.strict_encryption_policy,
                require_encrypted,
                preloaded_crypto,
                key_bundle_path: self.cfg.key_bundle_path.clone(),
                key_bundle: None,
            };
            if encryption_policy.key_bundle_path.is_some() {
                encryption_policy.load_key_bundle().map_err(|_| {
                    CsiError::permission_denied(
                        "invalid or insecure (expected 0600) CSI node PQC key bundle (EACCES)",
                    )
                })?;
            }
            // Wave E B4: verify backing volume head encryption policy fail-closed BEFORE creating
            // staging dirs, writing fence state, or spawning backend threads. Explicit
            // `os.csi/encryption_mode=encrypted` (`require_encrypted`) rejects plaintext roots or
            // `head.encryption == None` regardless of global `--strict-encryption`!
            let precheck_head_mode = {
                let sd = store_dir.clone();
                let vid = VolumeId(req.volume_id.clone());
                let pol = encryption_policy.clone();
                tokio::task::spawn_blocking(move || -> Result<Option<cowtree::VolumeEncryptionMode>, Errno> {
                    let hs = NativeSqliteHeadStore::open(&sd)?;
                    let head = vfs::now_or_never(cowtree::HeadStore::read_head(&hs, &vid))
                        .ok_or(Errno::EIO)??;
                    let raw_root = vfs::now_or_never(cowtree::HeadStore::get_node(&hs, &head.root))
                        .ok_or(Errno::EIO)??;
                    let _ = os_nbd::volume_crypto::enforce_local_head_policy(
                        &head, &raw_root, readonly, &pol,
                    )?;
                    Ok(head.encryption.map(|m| m.mode))
                })
                .await
                .map_err(|e| CsiError::internal(format!("encryption policy check panicked: {e}")))?
                .map_err(|e| match e {
                    Errno::ENOENT => CsiError::not_found("backing volume not found"),
                    other => storage_error(other),
                })?
            };
            let block_size = req
                .publish_context
                .get("os.csi/block_size")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(4096);
            let capacity_bytes = req
                .publish_context
                .get("os.csi/capacity_bytes")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(64 * 1024 * 1024);

            let now = (self.cfg.clock)();
            let verify_start = Instant::now();
            let verified_fence = verify_volume_fence_with_ttl(
                &*self.store,
                &self.cfg.grant,
                &self.cfg.tenant,
                &req.volume_id,
                &self.cfg.node_id,
                fence_epoch,
                lease_id,
                readonly,
                now,
            )
            .await?;
            let lease_deadline = Arc::new(LeaseDeadline::new(
                verify_start,
                verified_fence.remaining_ttl_secs,
            ));
            let effective_ttl = lease_ttl_secs.min(verified_fence.remaining_ttl_secs).max(1);

            if let Some(existing) = self.staged.lock().unwrap().get(&req.volume_id)
                && existing.lease_id == lease_id
                && existing.fence_epoch == fence_epoch
            {
                if existing.staging_target_path != staging_path
                    || existing.readonly != readonly
                    || existing.volume_kind != volume_kind
                    || existing.store_dir != store_dir
                    || (require_encrypted
                        && existing.encryption_mode
                            != Some(cowtree::VolumeEncryptionMode::Encrypted))
                    || existing.fence_flag.load(Ordering::SeqCst)
                    || existing.lease_deadline.is_expired()
                {
                    return Err(CsiError::failed_precondition(
                        "stage path, capability or fence changed",
                    ));
                }
                existing
                    .lease_deadline
                    .extend(verify_start, verified_fence.remaining_ttl_secs);
                return Ok(NodeStageVolumeResponse {});
            }
            self.check_publications(&req.volume_id, Some((fence_epoch, lease_id)))?;
            let prior = self.staged.lock().unwrap().remove(&req.volume_id);
            if let Some(mut old) = prior {
                let close = old.close_storage().await;
                old.stop_all();
                close.map_err(storage_error)?;
            }

            std::fs::create_dir_all(&staging_path)
                .map_err(|e| CsiError::internal(format!("create staging dir: {e}")))?;

            let vol_hash = sha256_hex(&req.volume_id);
            let short_hash = &vol_hash[..16];
            let fence_file = self
                .cfg
                .state_dir
                .join("fences")
                .join(format!("{short_hash}.json"));
            let lock_file = self
                .cfg
                .state_dir
                .join("locks")
                .join(format!("{short_hash}.lock"));
            std::fs::create_dir_all(lock_file.parent().unwrap())
                .map_err(|e| CsiError::internal(e.to_string()))?;
            let stage_owner = open_lock(&lock_file.with_extension("stage"), true)?;
            stage_owner.try_lock().map_err(|e| {
                CsiError::failed_precondition(format!("another process owns stage: {e}"))
            })?;
            let fence_state_init = FenceStateFile {
                volume_id: req.volume_id.clone(),
                fence_epoch,
                lease_id,
                node_id: self.cfg.node_id.clone(),
                fenced: false,
            };
            write_fence_state_file(&fence_file, &fence_state_init)?;

            // Use `Exclusive` on initial publish (`fence_epoch <= 1`) and `ForceTakeover` ONLY
            // after `ClusterState` authoritatively advanced `fence_epoch > 1` on failover (P0-5).
            let writer_mode = if fence_epoch > 1 {
                WriterMode::ForceTakeover
            } else {
                WriterMode::Exclusive
            };

            let fence_flag = Arc::new(AtomicBool::new(false));
            let mut handoff_socket: Option<PathBuf> = None;

            let backend = match volume_kind {
                CsiVolumeKind::Block => {
                    let nbd_dir = self.cfg.state_dir.join("nbd");
                    std::fs::create_dir_all(&nbd_dir)
                        .map_err(|e| CsiError::internal(format!("create nbd dir: {e}")))?;
                    let _ =
                        std::fs::set_permissions(&nbd_dir, std::fs::Permissions::from_mode(0o700));
                    let short_name = format!("{short_hash}.sock");
                    let candidate = nbd_dir.join(&short_name);
                    let sock_path = if candidate.as_os_str().len() < 96 {
                        candidate
                    } else {
                        ensure_private_runtime_dir("os-nbd-rt")
                            .map_err(|e| {
                                CsiError::internal(format!("private nbd runtime dir: {e}"))
                            })?
                            .join(&short_name)
                    };
                    let open_mode = if readonly {
                        RawBlockOpenMode::ReadOnly
                    } else {
                        RawBlockOpenMode::ReadWrite(writer_mode)
                    };
                    // P1-3 & CLOUD2-P1-13: Propagate NBD CAS `ESTALE` fencing and enforce
                    // monotonic lease deadline directly on every NBD write/flush/trim!
                    let ff_cb = fence_file.clone();
                    let fsb_cb = fence_state_init.clone();
                    let dl_for_cb = Arc::clone(&lease_deadline);
                    let on_fenced: os_nbd::OnFencedCallback = Arc::new(move || {
                        dl_for_cb.expire_now();
                        let mut st = fsb_cb.clone();
                        st.fenced = true;
                        let _ = write_fence_state_file(&ff_cb, &st);
                    });
                    let dl_for_nbd = Arc::clone(&lease_deadline);
                    let nbd_validator: os_nbd::FenceValidator = Arc::new(move || {
                        if dl_for_nbd.is_expired() {
                            Err(Errno::ESTALE)
                        } else {
                            Ok(())
                        }
                    });
                    let nbd_cfg = NbdExportConfig::new(req.volume_id.clone())
                        .with_encryption_policy(encryption_policy.clone());
                    let handle = NbdServerHandle::start_unix_native_with_fence_validator(
                        sock_path,
                        store_dir.clone(),
                        VolumeId(req.volume_id.clone()),
                        nbd_cfg,
                        open_mode,
                        Some(Arc::clone(&fence_flag)),
                        Some(on_fenced),
                        Some(nbd_validator),
                    )
                    .map_err(|e| match e.kind() {
                        std::io::ErrorKind::PermissionDenied => {
                            CsiError::permission_denied(format!("start os-nbd server: {e}"))
                        }
                        std::io::ErrorKind::InvalidInput => {
                            CsiError::invalid_argument(format!("start os-nbd server: {e}"))
                        }
                        _ if e.to_string().contains("rekey_required")
                            || e.to_string().contains("ESTALE") =>
                        {
                            CsiError::failed_precondition(format!("start os-nbd server: {e}"))
                        }
                        _ => CsiError::internal(format!("start os-nbd server: {e}")),
                    })?;
                    StagedBackend::NbdBlock(handle)
                }
                CsiVolumeKind::Cowfs => {
                    let use_fuse = match self.cfg.stage_mode {
                        StageMode::Fuse => true,
                        StageMode::HostSubvol => false,
                        StageMode::Auto => Path::new("/dev/fuse").exists(),
                    };
                    let alloc_handoff_sock = || -> CsiResult<Option<PathBuf>> {
                        if readonly {
                            return Ok(None);
                        }
                        let ho_dir = self.cfg.state_dir.join("handoff");
                        std::fs::create_dir_all(&ho_dir)
                            .map_err(|e| CsiError::internal(format!("create handoff dir: {e}")))?;
                        let _ = std::fs::set_permissions(
                            &ho_dir,
                            std::fs::Permissions::from_mode(0o700),
                        );
                        let short_name = format!("{short_hash}.sock");
                        let cand = ho_dir.join(&short_name);
                        let p = if cand.as_os_str().len() < 96 {
                            cand
                        } else {
                            ensure_private_runtime_dir("os-csi-ho")
                                .map_err(|e| {
                                    CsiError::internal(format!("private handoff dir: {e}"))
                                })?
                                .join(&short_name)
                        };
                        Ok(Some(p))
                    };
                    // P1-5: Allocate handoff socket for BOTH `Fuse` and `HostSubvol` so RW shim
                    // attachments work seamlessly under default `StageMode::Auto`/`Fuse` too!
                    handoff_socket = alloc_handoff_sock()?;
                    if use_fuse {
                        match FuseDaemonHandle::start(
                            staging_path.clone(),
                            store_dir.clone(),
                            VolumeId(req.volume_id.clone()),
                            readonly,
                            self.cfg.fuse_allow_other,
                            writer_mode,
                            Arc::clone(&fence_flag),
                            Arc::clone(&lease_deadline),
                            fence_file.clone(),
                            fence_state_init.clone(),
                            handoff_socket.clone(),
                            encryption_policy.clone(),
                            Arc::clone(&self.cfg.clock),
                        ) {
                            Ok(fuse_h) => StagedBackend::Fuse(fuse_h),
                            Err(e) if self.cfg.stage_mode == StageMode::Fuse => {
                                let msg = e.to_string();
                                if msg.contains("EACCES") || msg.contains("EPERM") {
                                    return Err(CsiError::permission_denied(format!(
                                        "FUSE3 stage mount encryption/access denied: {msg}"
                                    )));
                                }
                                return Err(CsiError::failed_precondition(format!(
                                    "FUSE3 stage mount failed: {msg}"
                                )));
                            }
                            Err(_) => {
                                let label = detect_host_subvol_backend(&staging_path);
                                let actor = CowFsActorHandle::start(
                                    store_dir.clone(),
                                    VolumeId(req.volume_id.clone()),
                                    readonly,
                                    writer_mode,
                                    Arc::clone(&fence_flag),
                                    Arc::clone(&lease_deadline),
                                    fence_file.clone(),
                                    fence_state_init.clone(),
                                    handoff_socket.clone(),
                                    encryption_policy.clone(),
                                    Arc::clone(&self.cfg.clock),
                                )?;

                                StagedBackend::HostSubvol {
                                    actor: Arc::new(tokio::sync::Mutex::new(actor)),
                                    backend_label: label,
                                }
                            }
                        }
                    } else {
                        let label = detect_host_subvol_backend(&staging_path);
                        let actor = CowFsActorHandle::start(
                            store_dir.clone(),
                            VolumeId(req.volume_id.clone()),
                            readonly,
                            writer_mode,
                            Arc::clone(&fence_flag),
                            Arc::clone(&lease_deadline),
                            fence_file.clone(),
                            fence_state_init.clone(),
                            handoff_socket.clone(),
                            encryption_policy.clone(),
                            Arc::clone(&self.cfg.clock),
                        )?;

                        StagedBackend::HostSubvol {
                            actor: Arc::new(tokio::sync::Mutex::new(actor)),
                            backend_label: label,
                        }
                    }
                }
            };

            let (keepalive_stop, keepalive_task, expiry_task) = self.spawn_keepalive_watchdog(
                req.volume_id.clone(),
                fence_epoch,
                lease_id,
                effective_ttl,
                readonly,
                Arc::clone(&fence_flag),
                Arc::clone(&lease_deadline),
                fence_file.clone(),
            );

            let detected_encryption_mode = precheck_head_mode.or_else(|| {
                if require_encrypted
                    || encryption_policy
                        .preloaded_crypto
                        .as_ref()
                        .is_some_and(cowtree::VolumeCryptoContext::is_encrypted)
                {
                    Some(cowtree::VolumeEncryptionMode::Encrypted)
                } else if allow_public_unencrypted_ro {
                    Some(cowtree::VolumeEncryptionMode::PublicUnencrypted)
                } else {
                    None
                }
            });
            let sv = StagedVolume {
                volume_id: req.volume_id.clone(),
                volume_kind,
                store_dir,
                staging_target_path: staging_path,
                readonly,
                fence_epoch,
                lease_id,
                block_size,
                capacity_bytes,
                fence_flag,
                lease_deadline,
                fence_file,
                handoff_socket,
                lock_file,
                encryption_mode: detected_encryption_mode,
                public_unencrypted_ro: allow_public_unencrypted_ro && readonly,
                dek_wrap_path,
                keyring_path,
                keepalive_stop,
                keepalive_task: Some(keepalive_task),
                expiry_task: Some(expiry_task),
                backend,
                _stage_owner: stage_owner,
            };
            self.staged.lock().unwrap().insert(req.volume_id, sv);
            Ok(NodeStageVolumeResponse {})
        })
    }

    fn node_unstage_volume<'a>(
        &'a self,
        req: NodeUnstageVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<NodeUnstageVolumeResponse>> {
        Box::pin(async move {
            let _op = self.operations.lock().await;
            if req.volume_id.is_empty() || req.staging_target_path.is_empty() {
                return Err(CsiError::invalid_argument(
                    "volume_id and staging_target_path are required",
                ));
            }
            let staging_path = validate_node_path(
                &req.staging_target_path,
                self.cfg.allowed_mount_root.as_deref(),
            )?;

            {
                let guard = self.staged.lock().unwrap();
                if let Some(sv) = guard.get(&req.volume_id)
                    && sv.staging_target_path != staging_path
                {
                    return Err(CsiError::failed_precondition(format!(
                        "staging_target_path mismatch for volume {}",
                        req.volume_id
                    )));
                }
            }

            self.check_publications(&req.volume_id, None)?;
            let removed = self.staged.lock().unwrap().remove(&req.volume_id);
            if let Some(mut sv) = removed {
                if !sv.readonly && !sv.fence_flag.load(Ordering::SeqCst) {
                    let flush = match &sv.backend {
                        StagedBackend::HostSubvol { actor, .. } => {
                            actor.lock().await.flush().await.map_err(storage_error)
                        }
                        StagedBackend::NbdBlock(nbd) => {
                            nbd.actor().flush().await.map_err(storage_error)
                        }
                        StagedBackend::Fuse(_) => sync_mount(&sv.staging_target_path),
                    };
                    if let Err(e) = flush
                        && !sv.fence_flag.load(Ordering::SeqCst)
                    {
                        self.staged.lock().unwrap().insert(req.volume_id, sv);
                        return Err(e);
                    }
                }
                let close = sv.close_storage().await;
                let stale_err = sv.fence_flag.load(Ordering::SeqCst) || close == Err(Errno::ESTALE);
                sv.fence_flag.store(true, Ordering::SeqCst);
                write_fence_state_file(
                    &sv.fence_file,
                    &FenceStateFile {
                        volume_id: sv.volume_id.clone(),
                        fence_epoch: sv.fence_epoch,
                        lease_id: sv.lease_id,
                        node_id: self.cfg.node_id.clone(),
                        fenced: true,
                    },
                )?;
                sv.stop_all();
                close.map_err(storage_error)?;
                if stale_err {
                    return Err(CsiError::failed_precondition(
                        "ESTALE: volume was fenced before unstage completed",
                    ));
                }
            }
            Ok(NodeUnstageVolumeResponse {})
        })
    }

    fn node_publish_volume<'a>(
        &'a self,
        req: NodePublishVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<NodePublishVolumeResponse>> {
        Box::pin(async move {
            let _op = self.operations.lock().await;
            let (mut desc, staged_readonly) = self.publication(&req).await?;
            let target_path = desc.target_path.clone();
            let _target_lock = self.lock_target(&target_path)?;
            if desc.volume_kind == CsiVolumeKind::Block {
                return Err(CsiError::failed_precondition(
                    "standard CSI NodePublishVolume does not support kernel block attachment (use /os.csi.NativeNode/PublishForShim for userspace NBD)",
                ));
            }
            if desc.stage_backend != "fuse3" {
                return Err(CsiError::failed_precondition(
                    "CSI publication requires a live backing mount",
                ));
            }
            let source = CString::new(desc.staging_target_path.as_os_str().as_bytes()).unwrap();
            let mut fs_info = std::mem::MaybeUninit::<libc::statfs>::uninit();
            #[allow(clippy::unnecessary_cast)]
            let is_fuse_mount = unsafe { libc::statfs(source.as_ptr(), fs_info.as_mut_ptr()) } == 0
                && unsafe { fs_info.assume_init() }.f_type as i64 == libc::FUSE_SUPER_MAGIC as i64;
            if !is_fuse_mount {
                return Err(CsiError::failed_precondition(
                    "live staging FUSE mount unavailable",
                ));
            }
            if target_path == desc.staging_target_path {
                return Err(CsiError::invalid_argument("target equals staging path"));
            }
            let same_identity = |a: &PublishedVolumeDescriptor, b: &PublishedVolumeDescriptor| {
                a.volume_id == b.volume_id
                    && a.volume_kind == b.volume_kind
                    && a.store_dir == b.store_dir
                    && a.staging_target_path == b.staging_target_path
                    && a.target_path == b.target_path
                    && a.readonly == b.readonly
                    && a.fence_epoch == b.fence_epoch
                    && a.lease_id == b.lease_id
                    && a.node_id == b.node_id
                    && a.stage_backend == b.stage_backend
            };
            if let Some(existing) = read_published_descriptor(&self.cfg.state_dir, &target_path)? {
                if !same_identity(&existing, &desc) {
                    return Err(CsiError::failed_precondition(
                        "target has another publication",
                    ));
                }
                match existing.state {
                    PublicationState::Published => {
                        if same_inode(&target_path, &desc.staging_target_path)?
                            && existing
                                .mount_id
                                .is_none_or(|id| current_mount_id(&target_path).ok().flatten() == Some(id))
                        {
                            return Ok(NodePublishVolumeResponse {});
                        }
                    }
                    PublicationState::Publishing => {
                        // Recover from a prior mid-publish crash by cleaning up any staged
                        // tmp-bind mount and partial target mount owned by this publication
                        // before redoing atomic staged bind-mount.
                        cleanup_tmp_bind(&self.cfg.state_dir, &target_path)?;
                        if is_mountpoint(&target_path)? {
                            if !same_inode(&target_path, &desc.staging_target_path)? {
                                return Err(CsiError::failed_precondition(
                                    "target has an unrelated mount",
                                ));
                            }
                            let dst = CString::new(target_path.as_os_str().as_bytes()).unwrap();
                            if unsafe { libc::umount(dst.as_ptr()) } != 0 {
                                return Err(CsiError::internal(format!(
                                    "recover partial publish unmount: {}",
                                    std::io::Error::last_os_error()
                                )));
                            }
                        }
                    }
                }
            }
            std::fs::create_dir_all(&target_path).map_err(|e| CsiError::internal(e.to_string()))?;
            if is_mountpoint(&target_path)? {
                return Err(CsiError::failed_precondition("target already has a mount"));
            }

            // CLOUD2-P1-14: Persist recoverable `Publishing` intent BEFORE calling mount(2) so a
            // crash mid-publish is always recoverable on retry or unpublish.
            desc.state = PublicationState::Publishing;
            desc.mount_id = None;
            self.persist_published_descriptor(&desc)?;

            // Stage the bind mount under a private `0700` node-state directory, apply MS_PRIVATE
            // and MS_RDONLY BEFORE exposing at `target_path` via atomic MS_MOVE so a workload can
            // NEVER observe a transient RW mount on an RO publish request!
            let tmp_root = self.cfg.state_dir.join("tmp-bind");
            let tmp_mount = tmp_bind_path(&self.cfg.state_dir, &target_path);
            let setup_res = (|| -> CsiResult<()> {
                cleanup_tmp_bind(&self.cfg.state_dir, &target_path)?;
                std::fs::create_dir_all(&tmp_mount)
                    .map_err(|e| CsiError::internal(format!("create private bind dir: {e}")))?;
                let _ =
                    std::fs::set_permissions(&tmp_root, std::fs::Permissions::from_mode(0o700));
                let _ =
                    std::fs::set_permissions(&tmp_mount, std::fs::Permissions::from_mode(0o700));
                let tmp_c = CString::new(tmp_mount.as_os_str().as_bytes()).unwrap();
                let dst = CString::new(target_path.as_os_str().as_bytes()).unwrap();

                // Ensure `tmp_root` is private (required by Linux MS_MOVE) if it is a mountpoint.
                if !is_mountpoint(&tmp_root)? {
                    let root_c = CString::new(tmp_root.as_os_str().as_bytes()).unwrap();
                    if unsafe {
                        libc::mount(
                            root_c.as_ptr(),
                            root_c.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND,
                            std::ptr::null(),
                        )
                    } == 0
                    {
                        let _ = unsafe {
                            libc::mount(
                                std::ptr::null(),
                                root_c.as_ptr(),
                                std::ptr::null(),
                                libc::MS_PRIVATE,
                                std::ptr::null(),
                            )
                        };
                    }
                }
                if unsafe {
                    libc::mount(
                        source.as_ptr(),
                        tmp_c.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                } != 0
                {
                    return Err(CsiError::failed_precondition(format!(
                        "bind live filesystem: {}",
                        std::io::Error::last_os_error()
                    )));
                }
                let configure_and_move = || -> CsiResult<()> {
                    let _ = unsafe {
                        libc::mount(
                            std::ptr::null(),
                            tmp_c.as_ptr(),
                            std::ptr::null(),
                            libc::MS_PRIVATE,
                            std::ptr::null(),
                        )
                    };
                    if desc.readonly
                        && !staged_readonly
                        && unsafe {
                            libc::mount(
                                std::ptr::null(),
                                tmp_c.as_ptr(),
                                std::ptr::null(),
                                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                                std::ptr::null(),
                            )
                        } != 0
                    {
                        return Err(CsiError::failed_precondition(format!(
                            "set read-only mount before expose: {}",
                            std::io::Error::last_os_error()
                        )));
                    }
                    if unsafe {
                        libc::mount(
                            tmp_c.as_ptr(),
                            dst.as_ptr(),
                            std::ptr::null(),
                            libc::MS_MOVE,
                            std::ptr::null(),
                        )
                    } != 0
                    {
                        return Err(CsiError::failed_precondition(format!(
                            "atomic move-mount to target: {}",
                            std::io::Error::last_os_error()
                        )));
                    }
                    Ok(())
                };
                configure_and_move()?;
                cleanup_tmp_bind(&self.cfg.state_dir, &target_path)?;
                desc.mount_id = current_mount_id(&target_path)?;
                desc.state = PublicationState::Published;
                self.persist_published_descriptor(&desc)
            })();
            if let Err(e) = setup_res {
                if let Err(clean_err) = cleanup_tmp_bind(&self.cfg.state_dir, &target_path) {
                    // Keep `Publishing` descriptor on disk so retry/unpublish can reconcile it.
                    return Err(CsiError::internal(format!(
                        "{e}, rollback tmp-bind cleanup: {clean_err}"
                    )));
                }
                match is_mountpoint(&target_path) {
                    Ok(true) => {
                        let dst = CString::new(target_path.as_os_str().as_bytes()).unwrap();
                        if unsafe { libc::umount(dst.as_ptr()) } != 0 {
                            // Keep `Publishing` descriptor on disk so retry/unpublish can reconcile it.
                            return Err(CsiError::internal(format!(
                                "{e}, rollback unmount: {}",
                                std::io::Error::last_os_error()
                            )));
                        }
                    }
                    Ok(false) => {}
                    Err(mp_err) => {
                        return Err(CsiError::internal(format!(
                            "{e}, rollback mountpoint check: {mp_err}"
                        )));
                    }
                }
                let _ = std::fs::remove_file(descriptor_path(&self.cfg.state_dir, &target_path));
                return Err(e);
            }
            Ok(NodePublishVolumeResponse {})
        })
    }

    fn publish_for_shim<'a>(
        &'a self,
        req: NodePublishVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<()>> {
        Box::pin(async move {
            let _op = self.operations.lock().await;
            let (mut desc, _) = self.publication(&req).await?;
            let _target_lock = self.lock_target(&desc.target_path)?;
            desc.stage_backend = "shim".into();
            desc.state = PublicationState::Published;
            if let Some(old) = read_published_descriptor(&self.cfg.state_dir, &desc.target_path)?
                && old != desc
            {
                return Err(CsiError::failed_precondition(
                    "target has another publication",
                ));
            }
            self.persist_published_descriptor(&desc)
        })
    }
    fn node_unpublish_volume<'a>(
        &'a self,
        req: NodeUnpublishVolumeRequest,
    ) -> BoxFuture<'a, CsiResult<NodeUnpublishVolumeResponse>> {
        Box::pin(async move {
            let _op = self.operations.lock().await;
            if req.volume_id.is_empty() || req.target_path.is_empty() {
                return Err(CsiError::invalid_argument(
                    "volume_id and target_path are required",
                ));
            }
            let target_path =
                validate_node_path(&req.target_path, self.cfg.allowed_mount_root.as_deref())?;
            let _target_lock = self.lock_target(&target_path)?;
            let Some(desc) = read_published_descriptor(&self.cfg.state_dir, &target_path)? else {
                // CLOUD2-P1-14: Never falsely succeed when an unexplained mount remains at target_path.
                if is_mountpoint(&target_path)? {
                    return Err(CsiError::failed_precondition(
                        "target is still mounted without a publication descriptor",
                    ));
                }
                cleanup_tmp_bind(&self.cfg.state_dir, &target_path)?;
                return Ok(NodeUnpublishVolumeResponse {});
            };
            if desc.volume_id != req.volume_id || desc.node_id != self.cfg.node_id {
                return Err(CsiError::failed_precondition(
                    "target belongs to another publication",
                ));
            }
            let fence = publication_fence(&self.cfg.state_dir, &desc)?;
            let actors = {
                let staged = self.staged.lock().unwrap();
                if let Some(sv) = staged.get(&desc.volume_id) {
                    if sv.fence_epoch != desc.fence_epoch
                        || sv.lease_id != desc.lease_id
                        || sv.staging_target_path != desc.staging_target_path
                    {
                        return Err(CsiError::failed_precondition("staged generation mismatch"));
                    }
                    Some(match &sv.backend {
                        StagedBackend::HostSubvol { actor, .. } => (Some(actor.clone()), None),
                        StagedBackend::NbdBlock(nbd) => (None, Some(nbd.actor().clone())),
                        StagedBackend::Fuse(_) => (None, None),
                    })
                } else {
                    None
                }
            };
            match desc.stage_backend.as_str() {
                "shim" => {
                    if !desc.readonly {
                        let lock = desc
                            .lock_file
                            .as_ref()
                            .ok_or_else(|| CsiError::failed_precondition("missing guest lock"))?;
                        let guest = open_lock(lock, true)?;
                        guest.try_lock().map_err(|e| {
                            CsiError::failed_precondition(format!(
                                "guest still owns publication: {e}"
                            ))
                        })?;
                        if !fence.fenced {
                            match actors {
                                Some((Some(actor), _)) => {
                                    actor.lock().await.flush().await.map_err(storage_error)?
                                }
                                Some((_, Some(actor))) => {
                                    actor.flush().await.map_err(storage_error)?
                                }
                                Some((None, None)) => sync_mount(&desc.staging_target_path)?,
                                None => {
                                    return Err(CsiError::failed_precondition(
                                        "restage the publication generation before writeback",
                                    ));
                                }
                            }
                        }
                    }
                }
                "fuse3" if desc.staging_target_path != target_path => {
                    if is_mountpoint(&target_path)? {
                        let mount_matches = same_inode(&target_path, &desc.staging_target_path)?
                            || desc
                                .mount_id
                                .is_some_and(|id| current_mount_id(&target_path).ok().flatten() == Some(id));
                        if !mount_matches {
                            return Err(CsiError::failed_precondition(
                                "target is a different mount",
                            ));
                        }
                        if !desc.readonly && desc.state == PublicationState::Published {
                            sync_mount(&target_path)?;
                        }
                        let dst = CString::new(target_path.as_os_str().as_bytes()).unwrap();
                        if unsafe { libc::umount(dst.as_ptr()) } != 0 {
                            return Err(CsiError::internal(format!(
                                "unmount publication: {}",
                                std::io::Error::last_os_error()
                            )));
                        }
                        if is_mountpoint(&target_path)? {
                            return Err(CsiError::internal(
                                "target mount remained active after unmount",
                            ));
                        }
                    }
                }
                other => {
                    return Err(CsiError::failed_precondition(format!(
                        "unsupported stage_backend '{other}'"
                    )));
                }
            }
            cleanup_tmp_bind(&self.cfg.state_dir, &target_path)?;
            std::fs::remove_file(descriptor_path(&self.cfg.state_dir, &target_path))
                .map_err(|e| CsiError::internal(e.to_string()))?;
            Ok(NodeUnpublishVolumeResponse {})
        })
    }

    fn node_get_volume_stats<'a>(
        &'a self,
        req: NodeGetVolumeStatsRequest,
    ) -> BoxFuture<'a, CsiResult<NodeGetVolumeStatsResponse>> {
        Box::pin(async move {
            if req.volume_id.is_empty() || req.volume_path.is_empty() {
                return Err(CsiError::invalid_argument(
                    "volume_id and volume_path are required",
                ));
            }
            let _ = validate_node_path(&req.volume_path, self.cfg.allowed_mount_root.as_deref())?;
            let (cap, actor_opt) = {
                let guard = self.staged.lock().unwrap();
                let sv = guard
                    .get(&req.volume_id)
                    .ok_or_else(|| CsiError::not_found("volume not staged"))?;
                let actor = match &sv.backend {
                    StagedBackend::HostSubvol { actor, .. } => Some(Arc::clone(actor)),
                    _ => None,
                };
                (sv.capacity_bytes, actor)
            };
            let (total, used, avail) = if let Some(actor) = actor_opt {
                let a = actor.lock().await;
                a.stats().await.unwrap_or((cap, 0, cap))
            } else {
                (cap, 0, cap)
            };
            Ok(NodeGetVolumeStatsResponse {
                usage: vec![VolumeUsage {
                    available: avail as i64,
                    total: total as i64,
                    used: used as i64,
                    unit: VolumeUsageUnit::Bytes,
                }],
            })
        })
    }

    fn node_get_capabilities<'a>(
        &'a self,
        _req: NodeGetCapabilitiesRequest,
    ) -> BoxFuture<'a, CsiResult<NodeGetCapabilitiesResponse>> {
        Box::pin(async move {
            Ok(NodeGetCapabilitiesResponse {
                capabilities: vec![
                    NodeRpcCapability::StageUnstageVolume,
                    NodeRpcCapability::GetVolumeStats,
                ],
            })
        })
    }

    fn node_get_info<'a>(
        &'a self,
        _req: NodeGetInfoRequest,
    ) -> BoxFuture<'a, CsiResult<NodeGetInfoResponse>> {
        Box::pin(async move {
            let mut segments = BTreeMap::new();
            segments.insert(
                "topology.cowfs.csi.os.dev/node".into(),
                self.cfg.node_id.clone(),
            );
            Ok(NodeGetInfoResponse {
                node_id: self.cfg.node_id.clone(),
                max_volumes_per_node: self.cfg.max_volumes_per_node,
                accessible_topology: Some(Topology { segments }),
            })
        })
    }
}

#[cfg(test)]
mod tmp_bind_tests {
    use super::*;

    #[test]
    fn cleanup_tmp_bind_removes_stale_dir_and_fails_closed_when_unremovable() {
        let dir = std::env::temp_dir().join(format!(
            "os-csi-tmp-bind-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let state_dir = dir.join("state");
        let target_path = dir.join("pods/pod-1/vol");
        std::fs::create_dir_all(&state_dir).unwrap();

        // Missing tmp-bind dir is a clean no-op.
        cleanup_tmp_bind(&state_dir, &target_path).unwrap();

        // Empty stale tmp-bind dir is removed cleanly.
        let tmp_mount = tmp_bind_path(&state_dir, &target_path);
        std::fs::create_dir_all(&tmp_mount).unwrap();
        assert!(tmp_mount.exists());
        cleanup_tmp_bind(&state_dir, &target_path).unwrap();
        assert!(!tmp_mount.exists());

        // Non-empty / unremovable tmp-bind dir fails closed instead of silently ignoring.
        std::fs::create_dir_all(&tmp_mount).unwrap();
        std::fs::write(tmp_mount.join("busy"), b"x").unwrap();
        let err = cleanup_tmp_bind(&state_dir, &target_path).unwrap_err();
        assert_eq!(err.code, crate::CsiStatusCode::Internal);
        assert!(tmp_mount.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
