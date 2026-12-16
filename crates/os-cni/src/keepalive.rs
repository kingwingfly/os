//! Node-resident CNI IPAM lease keepalive and self-fencing loop (`CLOUD2-P1-12`).
//!
//! Persisted CNI interfaces (both Linux kernel TUN and userspace overlay attachments) hold
//! finite-TTL leases in `ClusterState`. [`CniLeaseKeeper`] continuously renews active
//! attachments under `<state_dir>/networks/<tenant>/<network>/<ifname>/attachments/` using
//! conservative monotonic `Instant` deadlines derived from each RPC's start time, and
//! immediately self-fences (tears down the interface + removes the local descriptor) if a
//! lease expires, is revoked, or cannot be renewed before its deadline.

use crate::ipam::{ClockFn, system_clock_secs};
use crate::netns::NetnsDriver;
use crate::spec::{
    CNI_ERR_IO_FAILURE, CNI_ERR_TRY_AGAIN_LATER, CNI_ERR_UNKNOWN_CONTAINER,
    CniAttachmentDescriptor, CniError, attachment_lock, list_scoped_attachments, load_attachment,
    remove_attachment, validate_no_symlinks_on_existing_path, validate_path_no_traversal,
};
use abi::Errno;
use os_cluster_state::{ClusterCall, ClusterGrant, ClusterReply, ClusterStore};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const KEEPALIVE_LOCK_FILE: &str = "keepalive.lock";
/// Conservative safety margin subtracted from authoritative TTL when computing local fence deadlines.
const LEASE_SAFETY_MARGIN_SECS: u64 = 5;

/// Exclusive advisory lock proving a node-resident [`CniLeaseKeeper`] is alive for `state_dir`.
pub struct KeepaliveLock {
    _file: File,
    path: PathBuf,
}

impl KeepaliveLock {
    /// Acquire `<state_dir>/keepalive.lock` with `O_NOFOLLOW` + non-blocking exclusive `flock`.
    pub fn acquire(state_dir: &Path) -> Result<Self, CniError> {
        validate_path_no_traversal(state_dir, "stateDir")?;
        let path = state_dir.join(KEEPALIVE_LOCK_FILE);
        validate_no_symlinks_on_existing_path(&path, "keepalive.lock")?;
        std::fs::create_dir_all(state_dir).map_err(|e| {
            CniError::new(
                CNI_ERR_IO_FAILURE,
                "failed to create stateDir",
                e.to_string(),
            )
        })?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|e| {
                CniError::new(
                    CNI_ERR_IO_FAILURE,
                    "failed to open keepalive.lock",
                    e.to_string(),
                )
            })?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file, path }),
            Err(std::fs::TryLockError::WouldBlock) => Err(CniError::new(
                CNI_ERR_TRY_AGAIN_LATER,
                "keepalive daemon already running",
                path.display().to_string(),
            )),
            Err(std::fs::TryLockError::Error(e)) => Err(CniError::new(
                CNI_ERR_IO_FAILURE,
                "failed to lock keepalive.lock",
                e.to_string(),
            )),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Returns `true` if another process currently holds an active exclusive lock on
/// `<state_dir>/keepalive.lock`.
pub fn keepalive_lock_held(state_dir: &Path) -> Result<bool, CniError> {
    validate_path_no_traversal(state_dir, "stateDir")?;
    let path = state_dir.join(KEEPALIVE_LOCK_FILE);
    validate_no_symlinks_on_existing_path(&path, "keepalive.lock")?;
    let file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(CniError::new(
                CNI_ERR_IO_FAILURE,
                "failed to inspect keepalive.lock",
                e.to_string(),
            ));
        }
    };
    match file.try_lock() {
        Ok(()) => {
            drop(file);
            Ok(false)
        }
        Err(std::fs::TryLockError::WouldBlock) => Ok(true),
        Err(std::fs::TryLockError::Error(e)) => Err(CniError::new(
            CNI_ERR_IO_FAILURE,
            "failed to probe keepalive.lock",
            e.to_string(),
        )),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AttachmentKey {
    tenant: String,
    network: String,
    container_id: String,
    ifname: String,
    lease_id: u64,
}

impl AttachmentKey {
    fn from_desc(d: &CniAttachmentDescriptor) -> Self {
        Self {
            tenant: d.tenant.clone(),
            network: d.network.clone(),
            container_id: d.container_id.clone(),
            ifname: d.ifname.clone(),
            lease_id: d.lease_id,
        }
    }
}

/// Summary of one [`CniLeaseKeeper::reconcile_once`] pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeepaliveReport {
    pub renewed: usize,
    pub fenced: Vec<String>,
    pub transient_errors: usize,
}

fn conservative_ttl(remaining_ttl_secs: u64) -> Duration {
    let margin = LEASE_SAFETY_MARGIN_SECS.min(remaining_ttl_secs / 3);
    Duration::from_secs(remaining_ttl_secs.saturating_sub(margin))
}

/// Callback invoked when a CNI attachment is self-fenced.
pub type FenceCallback = Arc<dyn Fn(&CniAttachmentDescriptor) + Send + Sync>;

/// Node-resident lease keeper + self-fencing loop for active CNI attachments.
pub struct CniLeaseKeeper<C: ClusterStore> {
    store: Arc<C>,
    grant: ClusterGrant,
    state_dir: PathBuf,
    tenant: String,
    node_id: String,
    driver: Arc<dyn NetnsDriver>,
    clock: ClockFn,
    deadlines: HashMap<AttachmentKey, Instant>,
    on_fence: Option<FenceCallback>,
}

impl<C: ClusterStore> CniLeaseKeeper<C> {
    pub fn new(
        store: Arc<C>,
        grant: ClusterGrant,
        state_dir: PathBuf,
        tenant: String,
        node_id: String,
        driver: Arc<dyn NetnsDriver>,
    ) -> Self {
        Self {
            store,
            grant,
            state_dir,
            tenant,
            node_id,
            driver,
            clock: system_clock_secs(),
            deadlines: HashMap::new(),
            on_fence: None,
        }
    }

    pub fn with_clock(mut self, clock: ClockFn) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_fence_callback(mut self, cb: FenceCallback) -> Self {
        self.on_fence = Some(cb);
        self
    }

    /// Execute one keepalive + self-fencing pass over all active attachments for `(tenant, node_id)`.
    pub async fn reconcile_once(&mut self) -> Result<KeepaliveReport, CniError> {
        let now_secs = (self.clock)();
        let attachments = list_scoped_attachments(&self.state_dir, &self.tenant, &self.node_id)?;
        let mut live_keys = std::collections::HashSet::with_capacity(attachments.len());
        let mut report = KeepaliveReport::default();

        for desc in attachments {
            let key = AttachmentKey::from_desc(&desc);
            live_keys.insert(key.clone());

            if desc.lease_id == 0 {
                self.fence_attachment(&desc).await?;
                report.fenced.push(desc.container_id.clone());
                self.deadlines.remove(&key);
                continue;
            }

            let rpc_start = Instant::now();
            match self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::LeaseKeepAlive {
                        lease_id: desc.lease_id,
                    },
                    now_secs,
                )
                .await
            {
                Ok(ClusterReply::LeaseKeptAlive { ttl_secs, .. }) if ttl_secs > 0 => {
                    let deadline = rpc_start + conservative_ttl(ttl_secs);
                    self.deadlines.insert(key, deadline);
                    report.renewed += 1;
                }
                Ok(_) => {
                    // Zero TTL or unexpected non-live response -> fence immediately.
                    self.fence_attachment(&desc).await?;
                    report.fenced.push(desc.container_id.clone());
                    self.deadlines.remove(&key);
                }
                Err(err) if matches!(err.errno, Errno::ENOENT | Errno::EACCES | Errno::EPERM | Errno::ESTALE) => {
                    // Authoritative lease loss / revocation -> fence immediately!
                    self.fence_attachment(&desc).await?;
                    report.fenced.push(desc.container_id.clone());
                    self.deadlines.remove(&key);
                }
                Err(_) => {
                    // Transient transport error: self-fence if our conservative monotonic deadline
                    // has already elapsed (or we had never established a verified deadline).
                    let expired = self
                        .deadlines
                        .get(&key)
                        .is_none_or(|deadline| Instant::now() >= *deadline);
                    if expired {
                        self.fence_attachment(&desc).await?;
                        report.fenced.push(desc.container_id.clone());
                        self.deadlines.remove(&key);
                    } else {
                        report.transient_errors += 1;
                    }
                }
            }
        }

        self.deadlines.retain(|k, _| live_keys.contains(k));
        Ok(report)
    }

    /// Tear down the interface and remove the local attachment descriptor under the per-container
    /// lock so a fenced container cannot continue transmitting with an expired IP.
    async fn fence_attachment(&self, desc: &CniAttachmentDescriptor) -> Result<(), CniError> {
        let _lock = attachment_lock(&self.state_dir, &desc.container_id).await?;
        let current = load_attachment(
            &self.state_dir,
            &desc.tenant,
            &desc.network,
            &desc.container_id,
            &desc.ifname,
        )?;
        // Only fence if the exact same generation is still installed locally.
        if current.as_ref().is_some_and(|c| {
            c.lease_id == desc.lease_id && c.fence_epoch == desc.fence_epoch
        }) {
            if let Err(err) = self.driver.delete_interface(
                &self.state_dir,
                &desc.container_id,
                &desc.netns,
                &desc.ifname,
            ) && err.code != CNI_ERR_UNKNOWN_CONTAINER
            {
                return Err(err);
            }
            remove_attachment(&self.state_dir, desc)?;
            if let Some(ref cb) = self.on_fence {
                cb(desc);
            }
        }
        Ok(())
    }

    /// Run continuously at `interval`, renewing leases and self-fencing on expiry until `shutdown`.
    pub async fn run_until(
        &mut self,
        interval: Duration,
        mut shutdown: impl std::future::Future<Output = ()> + Unpin,
    ) -> Result<(), CniError> {
        let _lock = KeepaliveLock::acquire(&self.state_dir)?;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                _ = ticker.tick() => {
                    let _ = self.reconcile_once().await;
                }
            }
        }
    }
}
