//! Native `kubelet` worker-node runtime (`os-native kubelet enroll|run|submit|cancel|status|revoke-node`)
//! and in-kernel `/run/kubelet/host.sock` host controller for `/usr/bin/kubelet` (#84).

use crate::cluster_http::{
    HttpClusterClient, NativeOciTransport, NativeServiceAuthClient, NodeEnrollment,
};
use crate::dev_backend::{try_new_uuid_v4, try_random_hex};
use crate::sandbox::{
    SandboxRemoteAuth, SandboxRunSpec, delete_kubelet_volume, run_sandbox_attempt_blocking,
};
use abi::Errno;
use abi::kubelet_ctl::{
    KUBELET_CTL_VERSION, KUBELET_HOST_SOCK, KubeletHostReply, KubeletHostRequest, KubeletStatus,
    decode_payload, encode_frame,
};
use abi::socket::PeerCred;
use cowtree::VolumeId;
use os_cluster_state::fencing::FencedPublishFailure;
use os_cluster_state::{BoxFuture as ClusterBoxFuture, ClusterGrant};
use os_cluster_state::{ClusterError, WatchServerFrame};
use os_cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use os_cowfs::oci_client::OciClient;
use os_cowfs::{OciPushOptions, push_cowfs_snapshot};
use os_task_sdk::agent::{
    ArtifactStager, AttemptExecutionReport, KubeletConfig, KubeletEngine, SandboxRunOutcome,
    SandboxRunRequest, SandboxRunner, StagedArtifact,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, watch};
use vfs::unix_sock::{SockId, SockType, SocketInodeKey, UnixSocketTable};
use vfs::{StartAnchor, Vfs};

const KERNEL_HOST_PID: u32 = 1;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000)
}

pub fn enrollment_path(state_dir: &Path) -> PathBuf {
    state_dir.join("kubelet").join("enrollment.json")
}

pub fn kubelet_store_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("kubelet-store")
}

/// Exchange a single-use bootstrap token (`osbt_*`) and persist `$STATE/kubelet/enrollment.json` (`0600`).
pub async fn enroll_native_node(
    state_dir: &Path,
    base_url: &str,
    bootstrap_token: &str,
) -> Result<NodeEnrollment, String> {
    enroll_native_node_with_tls(state_dir, base_url, bootstrap_token, None).await
}

/// Exchange a single-use bootstrap token (`osbt_*`) using an optional TLS 1.3 [`rustls::ClientConfig`]
/// and persist `$STATE/kubelet/enrollment.json` (`0600`).
pub async fn enroll_native_node_with_tls(
    state_dir: &Path,
    base_url: &str,
    bootstrap_token: &str,
    tls_config: Option<Arc<rustls::ClientConfig>>,
) -> Result<NodeEnrollment, String> {
    let enrolled_origin = crate::cluster_http::canonical_origin(base_url)?;
    let instance_id = try_new_uuid_v4().map_err(|e| format!("instance entropy: {e:?}"))?;
    let host_proof = try_random_hex(32).map_err(|e| format!("host proof entropy: {e:?}"))?;
    let mut client = NativeServiceAuthClient::new(base_url);
    if let Some(cfg) = tls_config {
        client = client.with_tls_config(cfg);
    }
    let issued = client
        .exchange_bootstrap(bootstrap_token.trim(), &instance_id, &host_proof)
        .await?;
    let enrollment = NodeEnrollment {
        enrolled_origin,
        base_url: base_url.trim_end_matches('/').to_string(),
        cluster: issued.cluster,
        node_id: issued.node_id,
        tenant: issued.tenant,
        enrollment_id: issued.enrollment_id,
        ns: issued.ns,
        instance_id: issued.instance_id,
        host_proof,
        token: issued.token,
        scope: issued.scope,
        lease_seconds: issued.lease_seconds,
        expires: issued.expires,
    };
    enrollment.save_0600(&enrollment_path(state_dir))?;
    Ok(enrollment)
}

/// Live shared state for an in-flight sandbox attempt so keepalive self-fencing, WS cancellation,
/// artifact staging, and cleanup coordinate atomically.
type AttemptKey = (String, u64);
type ActiveAttempts = Arc<Mutex<HashMap<AttemptKey, ActiveAttempt>>>;

#[derive(Default)]
struct ActiveAttempt {
    cancel_flag: Arc<AtomicBool>,
    credentials: Option<AttemptCredentials>,
    output_volume: Option<String>,
}

struct AttemptCredentials {
    input: String,
    output: String,
    expires_at: u64,
    server_expires_at: u64,
    monotonic_deadline: Instant,
    expiry_task: Option<tokio::task::AbortHandle>,
}

/// Retrying revocation queue so transient network blips never leave expired/canceled attempt
/// bearer tokens unrevoked until server expiry (`BOOT-R2-P1-16`).
#[derive(Default)]
struct PendingRevocations {
    tokens: Mutex<HashMap<String, u64>>,
    notify: Notify,
}

impl PendingRevocations {
    fn enqueue(&self, items: impl IntoIterator<Item = (String, u64)>) {
        let now = crate::cluster_http::credential_time();
        let mut guard = self.tokens.lock().unwrap();
        let mut added = false;
        for (tok, server_exp) in items {
            if !tok.is_empty() && server_exp > now {
                guard
                    .entry(tok)
                    .and_modify(|e| *e = (*e).max(server_exp))
                    .or_insert(server_exp);
                added = true;
            }
        }
        drop(guard);
        if added {
            self.notify.notify_one();
        }
    }

    fn take_batch(&self) -> Vec<(String, u64)> {
        let now = crate::cluster_http::credential_time();
        let mut guard = self.tokens.lock().unwrap();
        guard.retain(|_, exp| *exp > now);
        guard.drain().collect()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.tokens.lock().unwrap().len()
    }
}

/// Generation-tagged monotonic lease state shared between the independent self-fencing watchdog
/// (ZERO network I/O) and the network keepalive / auth-renewal tasks (`BOOT-R2-P1-17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LeaseEpochState {
    lease_generation: u64,
    lease_id: u64,
    node_generation: u64,
    node_mod_revision: u64,
    draining: bool,
    fence_deadline_ms: u64,
    fenced: bool,
}

struct LeaseWatchdogState {
    inner: Mutex<LeaseEpochState>,
    changed: Notify,
}

impl LeaseWatchdogState {
    fn new(lease_id: u64, fence_deadline_ms: u64) -> Self {
        Self {
            inner: Mutex::new(LeaseEpochState {
                lease_generation: 1,
                lease_id,
                node_generation: 0,
                node_mod_revision: 0,
                draining: false,
                fence_deadline_ms,
                fenced: false,
            }),
            changed: Notify::new(),
        }
    }

    fn set_node_record_meta(&self, node_generation: u64, node_mod_revision: u64, draining: bool) {
        let mut guard = self.inner.lock().unwrap();
        guard.node_generation = node_generation;
        guard.node_mod_revision = node_mod_revision;
        guard.draining = draining;
    }

    fn update_node_mod_revision(
        &self,
        expected_gen: u64,
        expected_lease_id: u64,
        mod_revision: u64,
    ) -> bool {
        let mut guard = self.inner.lock().unwrap();
        if guard.fenced
            || guard.lease_generation != expected_gen
            || guard.lease_id != expected_lease_id
        {
            return false;
        }
        if mod_revision > guard.node_mod_revision {
            guard.node_mod_revision = mod_revision;
        }
        true
    }

    fn snapshot(&self) -> LeaseEpochState {
        *self.inner.lock().unwrap()
    }

    fn install_lease(&self, lease_id: u64, fence_deadline_ms: u64) -> u64 {
        let mut guard = self.inner.lock().unwrap();
        guard.lease_generation = guard.lease_generation.saturating_add(1);
        guard.lease_id = lease_id;
        guard.fence_deadline_ms = fence_deadline_ms;
        guard.fenced = false;
        let lease_gen = guard.lease_generation;
        drop(guard);
        self.changed.notify_waiters();
        lease_gen
    }

    /// Advance the monotonic self-fence deadline ONLY if the response belongs to the currently
    /// active, unfenced `(lease_generation, lease_id)`. Stale keepalive replies from an older or
    /// already-fenced lease generation can NEVER un-fence the node or push back the deadline.
    fn advance_deadline_for_generation(
        &self,
        expected_gen: u64,
        expected_lease_id: u64,
        new_deadline_ms: u64,
    ) -> bool {
        if new_deadline_ms == 0 {
            return false;
        }
        let mut guard = self.inner.lock().unwrap();
        if guard.fenced
            || guard.lease_generation != expected_gen
            || guard.lease_id != expected_lease_id
        {
            return false;
        }
        if new_deadline_ms > guard.fence_deadline_ms {
            guard.fence_deadline_ms = new_deadline_ms;
            drop(guard);
            self.changed.notify_waiters();
        }
        true
    }

    /// Trigger self-fencing, bumping `lease_generation` so any in-flight renewal for the fenced
    /// lease is guaranteed to be rejected.
    fn trigger_fence(&self, expected_gen: Option<u64>) -> bool {
        let mut guard = self.inner.lock().unwrap();
        if let Some(exp) = expected_gen
            && guard.lease_generation != exp
        {
            return false;
        }
        if guard.fenced {
            return false;
        }
        guard.fenced = true;
        guard.fence_deadline_ms = 0;
        guard.lease_generation = guard.lease_generation.saturating_add(1);
        drop(guard);
        self.changed.notify_waiters();
        true
    }
}

fn cancel_all_active_attempts(active: &ActiveAttempts) {
    for a in active.lock().unwrap().values() {
        a.cancel_flag.store(true, Ordering::SeqCst);
    }
}

fn spawn_monotonic_fence_watchdog(
    lease_state: Arc<LeaseWatchdogState>,
    active: ActiveAttempts,
    fenced_flag: Arc<AtomicBool>,
    wake_main: Arc<Notify>,
    mono_origin: Instant,
    mut stop: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if *stop.borrow() {
                break;
            }
            let snap = lease_state.snapshot();
            if snap.fenced || snap.fence_deadline_ms == 0 {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = lease_state.changed.notified() => continue,
                }
            }
            let now_m = mono_origin.elapsed().as_millis() as u64;
            if now_m >= snap.fence_deadline_ms {
                if lease_state.trigger_fence(Some(snap.lease_generation)) {
                    fenced_flag.store(true, Ordering::SeqCst);
                    cancel_all_active_attempts(&active);
                    wake_main.notify_one();
                }
                continue;
            }
            let wait_ms = snap.fence_deadline_ms.saturating_sub(now_m).min(100);
            tokio::select! {
                _ = stop.changed() => break,
                _ = lease_state.changed.notified() => {}
                _ = tokio::time::sleep(Duration::from_millis(wait_ms.max(1))) => {}
            }
        }
    })
}

/// Options for running `NativeKubeletRuntime`.
#[derive(Clone, Debug)]
pub struct NativeKubeletRunOptions {
    pub state_dir: PathBuf,
    pub lease_ttl_secs: u64,
    pub labels: BTreeMap<String, String>,
    pub capabilities: Vec<String>,
    pub capacity: os_cluster_state::NodeCapacity,
    pub region: Option<String>,
    pub zone: Option<String>,
    pub taints: Vec<os_cluster_state::NodeTaint>,
    pub ready_file: Option<PathBuf>,
    pub drain_flag: Option<Arc<AtomicBool>>,
    /// External Trust v3 anchor file used to verify OCI sandbox images and lazy inputs.
    pub trust_path: Option<PathBuf>,
    /// Optional pre-loaded Trust v3 anchor (e.g. inherited from an in-process boot).
    pub trust: Option<os_image::Trust>,
    /// Explicit dev/test opt-in allowing unsigned OCI artifacts when no trust anchor is set.
    pub allow_unsigned_dev: bool,
    /// Optional TLS 1.3 client configuration for `https://` / `wss://` control-plane and OCI calls.
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl NativeKubeletRunOptions {
    pub fn new(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            lease_ttl_secs: 15,
            labels: BTreeMap::new(),
            capabilities: vec!["wasix".into(), "cowfs".into(), "oci".into()],
            capacity: os_cluster_state::NodeCapacity {
                cpu_millicores: 2_000,
                memory_bytes: 2 * 1024 * 1024 * 1024,
                ephemeral_bytes: 4 * 1024 * 1024 * 1024,
                max_pods: 16,
            },
            region: None,
            zone: None,
            taints: Vec::new(),
            ready_file: None,
            drain_flag: None,
            trust_path: None,
            trust: None,
            allow_unsigned_dev: false,
            tls_config: None,
        }
    }
}

/// Snapshot emitted to `--ready-file` / `status` for observability & tests.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeKubeletReadyInfo {
    pub node_id: String,
    pub cluster: String,
    pub tenant: String,
    pub enrollment_id: String,
    pub instance_id: String,
    pub node_generation: u64,
    pub lease_id: u64,
    pub lease_ttl_secs: u64,
    pub status: String,
    pub pid: u32,
}

struct NativeSandboxRunner {
    enroll: NodeEnrollment,
    auth_client: NativeServiceAuthClient,
    store_dir: PathBuf,
    active: ActiveAttempts,
    revocations: Arc<PendingRevocations>,
    trust: Option<os_image::Trust>,
    trust_path: Option<PathBuf>,
    allow_unsigned_dev: bool,
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl SandboxRunner for NativeSandboxRunner {
    fn run_attempt<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
    ) -> ClusterBoxFuture<'a, Result<SandboxRunOutcome, ClusterError>> {
        Box::pin(async move {
            let key = (req.workload_id.clone(), req.attempt_generation);
            let cancel_flag = Arc::new(AtomicBool::new(false));
            {
                let mut active = self.active.lock().unwrap();
                let std::collections::hash_map::Entry::Vacant(slot) = active.entry(key.clone())
                else {
                    return Err(ClusterError::because(
                        Errno::EBUSY,
                        "attempt already active",
                    ));
                };
                slot.insert(ActiveAttempt {
                    cancel_flag: cancel_flag.clone(),
                    ..Default::default()
                });
            }
            let ttl = req.spec.timeout_secs.saturating_add(120).clamp(60, 3600);
            let attempt_requested_expires =
                crate::cluster_http::credential_time().saturating_add(ttl);
            let derive = |output| {
                self.auth_client.derive_attempt_storage_cred(
                    &self.enroll,
                    &req.workload_id,
                    req.attempt_generation,
                    &req.spec,
                    output,
                    ttl,
                    Some(attempt_requested_expires),
                )
            };
            let credentials = async {
                let read = derive(false).await?;
                match derive(true).await {
                    Ok(output) => Ok((read, output)),
                    Err(err) => {
                        if self
                            .auth_client
                            .revoke_tokens(&self.enroll, vec![read.cred.token.clone()])
                            .await
                            .is_err()
                        {
                            self.revocations
                                .enqueue([(read.cred.token, read.server_expires)]);
                        }
                        Err(err)
                    }
                }
            }
            .await;
            let (read, output) = credentials.map_err(|err| {
                let mut active = self.active.lock().unwrap();
                if active
                    .get(&key)
                    .is_some_and(|a| Arc::ptr_eq(&a.cancel_flag, &cancel_flag))
                {
                    active.remove(&key);
                }
                ClusterError::because(Errno::EACCES, err)
            })?;
            let expires_at = output.cred.expires.min(read.cred.expires);
            let server_expires_at = output.server_expires.max(read.server_expires);
            let monotonic_deadline = output.monotonic_deadline.min(read.monotonic_deadline);
            let installed = {
                let mut active = self.active.lock().unwrap();
                if let Some(attempt) = active.get_mut(&key).filter(|a| {
                    Arc::ptr_eq(&a.cancel_flag, &cancel_flag)
                        && !a.cancel_flag.load(Ordering::Acquire)
                        && Instant::now() < monotonic_deadline
                        && expires_at > crate::cluster_http::credential_time()
                }) {
                    // Enforce the shorter monotonic attempt deadline locally AND enqueue both
                    // bearer tokens into the retrying server revocation loop at expiry.
                    let revocations = Arc::clone(&self.revocations);
                    let tokens = [
                        (read.cred.token.clone(), read.server_expires),
                        (output.cred.token.clone(), output.server_expires),
                    ];
                    let flag = cancel_flag.clone();
                    let expiry_task = tokio::spawn(async move {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(
                            monotonic_deadline,
                        ))
                        .await;
                        flag.store(true, Ordering::Release);
                        revocations.enqueue(tokens);
                    })
                    .abort_handle();
                    attempt.credentials = Some(AttemptCredentials {
                        input: read.cred.token.clone(),
                        output: output.cred.token.clone(),
                        expires_at,
                        server_expires_at,
                        monotonic_deadline,
                        expiry_task: Some(expiry_task),
                    });
                    true
                } else {
                    false
                }
            };
            if !installed {
                if self
                    .auth_client
                    .revoke_tokens(
                        &self.enroll,
                        vec![read.cred.token.clone(), output.cred.token.clone()],
                    )
                    .await
                    .is_err()
                {
                    self.revocations.enqueue([
                        (read.cred.token, read.server_expires),
                        (output.cred.token, output.server_expires),
                    ]);
                }
                return Err(ClusterError::because(
                    Errno::ECANCELED,
                    "attempt expired or canceled during credential derivation",
                ));
            }

            let sb_spec = SandboxRunSpec {
                kubelet_store_dir: self.store_dir.clone(),
                workload_id: req.workload_id.clone(),
                attempt_generation: req.attempt_generation,
                node_generation: req.node_generation,
                node_id: req.node_id.clone(),
                image_ref: req.spec.image_ref.clone(),
                entrypoint: req.spec.entrypoint.clone(),
                args: req.spec.args.clone(),
                env: req.spec.env.clone(),
                input_ref: req.spec.input_snapshot_ref.clone(),
                extra_inputs: req.spec.extra_inputs.clone(),
                remote_auth: Some(SandboxRemoteAuth {
                    base_url: self.enroll.base_url.clone(),
                    storage_token: read.cred.token,
                    instance_id: self.enroll.instance_id.clone(),
                    attempt_deadline: Some(monotonic_deadline),
                    trust: self.trust.clone(),
                    trust_path: self.trust_path.clone(),
                    allow_unsigned_dev: self.allow_unsigned_dev,
                    tls_config: self.tls_config.clone(),
                }),
                memory_max_bytes: req.spec.memory_max_bytes,
                pids_max: req.spec.pids_max,
                cpu_max: req.spec.cpu_max.clone(),
                cpu_weight: req.spec.cpu_weight,
                io_max: req.spec.io_max.clone(),
                timeout: Duration::from_secs(req.spec.timeout_secs.max(1)),
                cancel_flag: cancel_flag.clone(),
                cni_attachment: None,
                overlay_switch: None,
            };

            let exec_res =
                tokio::task::spawn_blocking(move || run_sandbox_attempt_blocking(sb_spec))
                    .await
                    .map_err(|_| ClusterError::because(Errno::EIO, "sandbox thread panicked"))?;

            match exec_res {
                Ok(outcome) => {
                    if outcome.canceled {
                        return Err(ClusterError::because(
                            Errno::ECANCELED,
                            "sandbox canceled or self-fenced",
                        ));
                    }
                    if outcome.timed_out {
                        return Ok(SandboxRunOutcome {
                            exit_code: 124,
                            summary: Some("ETIMEDOUT: task exceeded timeout_secs".into()),
                            output_handle: None,
                        });
                    }
                    if let Some(vol) = &outcome.output_volume {
                        let attached = {
                            let mut active = self.active.lock().unwrap();
                            active
                                .get_mut(&key)
                                .filter(|a| Arc::ptr_eq(&a.cancel_flag, &cancel_flag))
                                .map(|a| a.output_volume = Some(vol.clone()))
                                .is_some()
                        };
                        if !attached {
                            let dir = self.store_dir.clone();
                            let vol = vol.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                delete_kubelet_volume(&dir, &vol)
                            })
                            .await;
                            return Err(ClusterError::because(
                                Errno::ECANCELED,
                                "attempt cleaned up during execution",
                            ));
                        }
                    }
                    let summary = outcome.summary.or_else(|| {
                        if !outcome.stderr.is_empty() && outcome.exit_code != 0 {
                            Some(
                                String::from_utf8_lossy(&outcome.stderr)
                                    .trim()
                                    .chars()
                                    .take(512)
                                    .collect(),
                            )
                        } else if !outcome.stdout.is_empty() {
                            Some(
                                String::from_utf8_lossy(&outcome.stdout)
                                    .trim()
                                    .chars()
                                    .take(512)
                                    .collect(),
                            )
                        } else {
                            None
                        }
                    });
                    Ok(SandboxRunOutcome {
                        exit_code: outcome.exit_code,
                        summary,
                        output_handle: outcome.output_volume,
                    })
                }
                Err(Errno::ENOEXEC) => Ok(SandboxRunOutcome {
                    exit_code: 126,
                    summary: Some(
                        "ENOEXEC: unsupported executable format (ELF delegation is out of scope)"
                            .into(),
                    ),
                    output_handle: None,
                }),
                Err(errno) => Ok(SandboxRunOutcome {
                    exit_code: 125,
                    summary: Some(format!("{errno:?}: sandbox setup failed")),
                    output_handle: None,
                }),
            }
        })
    }

    fn cleanup_attempt<'a>(
        &'a self,
        workload_id: &'a str,
        attempt_generation: u64,
    ) -> ClusterBoxFuture<'a, ()> {
        Box::pin(async move {
            let taken = self
                .active
                .lock()
                .unwrap()
                .remove(&(workload_id.to_owned(), attempt_generation));
            if let Some(att) = taken {
                att.cancel_flag.store(true, Ordering::Release);
                if let Some(vol) = att.output_volume {
                    let dir = self.store_dir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        delete_kubelet_volume(&dir, &vol);
                    })
                    .await;
                }
                if let Some(creds) = att.credentials {
                    if let Some(task) = creds.expiry_task {
                        task.abort();
                    }
                    if self
                        .auth_client
                        .revoke_tokens(&self.enroll, vec![creds.input.clone(), creds.output.clone()])
                        .await
                        .is_err()
                    {
                        self.revocations.enqueue([
                            (creds.input, creds.server_expires_at),
                            (creds.output, creds.server_expires_at),
                        ]);
                    }
                }
            }
        })
    }
}

struct NativeArtifactStager {
    enroll: NodeEnrollment,
    store_dir: PathBuf,
    active: ActiveAttempts,
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl NativeArtifactStager {
    fn current_storage_guard(
        &self,
        workload_id: &str,
        generation: u64,
    ) -> Result<(String, Arc<AtomicBool>, Instant), ClusterError> {
        let now = crate::cluster_http::credential_time();
        let now_mono = Instant::now();
        self.active
            .lock()
            .unwrap()
            .get(&(workload_id.to_owned(), generation))
            .filter(|a| !a.cancel_flag.load(Ordering::Acquire))
            .and_then(|a| {
                a.credentials.as_ref().and_then(|cred| {
                    (cred.expires_at > now && now_mono < cred.monotonic_deadline).then(|| {
                        (
                            cred.output.clone(),
                            Arc::clone(&a.cancel_flag),
                            cred.monotonic_deadline,
                        )
                    })
                })
            })
            .ok_or_else(|| {
                ClusterError::because(Errno::EACCES, "missing or expired attempt credential")
            })
    }

    #[cfg(test)]
    fn current_storage_token(
        &self,
        workload_id: &str,
        generation: u64,
    ) -> Result<String, ClusterError> {
        self.current_storage_guard(workload_id, generation)
            .map(|(tok, _, _)| tok)
    }
}

impl ArtifactStager for NativeArtifactStager {
    fn stage_output<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        outcome: &'a SandboxRunOutcome,
    ) -> ClusterBoxFuture<'a, Result<Option<StagedArtifact>, ClusterError>> {
        Box::pin(async move {
            let Some(ref out_vol_id) = outcome.output_handle else {
                return Ok(None);
            };
            let staging_tag = format!(
                "staging-{}-{}-{}",
                req.workload_id, req.attempt_generation, req.node_generation
            );
            let attempt_annotation = format!(
                "{}:{}:{}",
                req.workload_id, req.attempt_generation, req.node_generation
            );
            let base_url = self.enroll.base_url.clone();
            let (token, cancel_flag, deadline) =
                self.current_storage_guard(&req.workload_id, req.attempt_generation)?;
            let instance_id = self.enroll.instance_id.clone();
            let store_dir = self.store_dir.clone();
            let vol_id = VolumeId(out_vol_id.clone());
            let repo = req.spec.output_repo.clone();
            let tag_clone = staging_tag.clone();
            let tls_config = self.tls_config.clone();

            let pushed = tokio::task::spawn_blocking(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| Errno::EIO)?;
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let hs = Rc::new(NativeSqliteHeadStore::open(&store_dir)?);
                    let ps = Rc::new(NativePackStore::open(&store_dir)?);
                    let mut tr = NativeOciTransport::new(&base_url, &token, &instance_id)
                        .with_attempt_guard(cancel_flag, deadline);
                    if let Some(cfg) = tls_config {
                        tr = tr.with_tls_config(cfg);
                    }
                    let transport = Rc::new(tr);
                    let client = OciClient::new(&base_url, transport);
                    let mut opts = OciPushOptions::default();
                    opts.extra_annotations
                        .insert("org.os.kubelet.attempt".into(), attempt_annotation);
                    push_cowfs_snapshot(&*hs, &*ps, &vol_id, None, &client, &repo, &tag_clone, opts)
                        .await
                })
            })
            .await
            .map_err(|_| ClusterError::because(Errno::EIO, "stage thread failed"))?
            .map_err(|e| ClusterError::because(e, format!("OCI stage push failed: {e:?}")))?;

            Ok(Some(StagedArtifact {
                repo: pushed.repo.clone(),
                staging_tag,
                manifest_digest: pushed.manifest_digest.clone(),
                media_type: pushed.media_type,
                output_ref: format!("oci:{}@{}", pushed.repo, pushed.manifest_digest),
            }))
        })
    }

    fn promote_staged<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        staged: &'a StagedArtifact,
    ) -> ClusterBoxFuture<'a, Result<String, ClusterError>> {
        Box::pin(async move {
            let base_url = self.enroll.base_url.clone();
            let (token, cancel_flag, deadline) =
                self.current_storage_guard(&req.workload_id, req.attempt_generation)?;
            let instance_id = self.enroll.instance_id.clone();
            let repo = staged.repo.clone();
            let digest = staged.manifest_digest.clone();
            let staging_tag = staged.staging_tag.clone();
            let result_tag = format!("result-{}", req.workload_id);
            let tls_config = self.tls_config.clone();

            let res: Result<(), Errno> = tokio::task::spawn_blocking(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|_| Errno::EIO)?;
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let mut tr = NativeOciTransport::new(&base_url, &token, &instance_id)
                        .with_attempt_guard(cancel_flag, deadline);
                    if let Some(cfg) = tls_config {
                        tr = tr.with_tls_config(cfg);
                    }
                    let transport = Rc::new(tr);
                    let client = OciClient::new(&base_url, transport);
                    let (_d, mt, raw) = client.get_manifest(&repo, &digest).await?;
                    let _ = client.put_manifest(&repo, &result_tag, &mt, &raw).await?;
                    let _ = client.delete_manifest(&repo, &staging_tag).await;
                    Ok(())
                })
            })
            .await
            .map_err(|_| ClusterError::new(Errno::EIO))?;
            res.map_err(|e| ClusterError::because(e, format!("OCI promote failed: {e:?}")))?;
            Ok(staged.output_ref.clone())
        })
    }

    fn cleanup_staged<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        staged: &'a StagedArtifact,
    ) -> ClusterBoxFuture<'a, ()> {
        Box::pin(async move {
            let base_url = self.enroll.base_url.clone();
            let Ok((token, cancel_flag, deadline)) =
                self.current_storage_guard(&req.workload_id, req.attempt_generation)
            else {
                return;
            };
            let instance_id = self.enroll.instance_id.clone();
            let repo = staged.repo.clone();
            let staging_tag = staged.staging_tag.clone();
            let digest = staged.manifest_digest.clone();
            let tls_config = self.tls_config.clone();

            let _ = tokio::task::spawn_blocking(move || {
                let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let local = tokio::task::LocalSet::new();
                local.block_on(&rt, async move {
                    let mut tr = NativeOciTransport::new(&base_url, &token, &instance_id)
                        .with_attempt_guard(cancel_flag, deadline);
                    if let Some(cfg) = tls_config {
                        tr = tr.with_tls_config(cfg);
                    }
                    let transport = Rc::new(tr);
                    let client = OciClient::new(&base_url, transport);
                    let _ = client.delete_manifest(&repo, &staging_tag).await;
                    let _ = client.delete_manifest(&repo, &digest).await;
                });
            })
            .await;
        })
    }
}

/// Run the standalone `os-native kubelet run` daemon loop until `stop_rx` signals shutdown.
pub async fn run_native_kubelet_loop(
    enroll: NodeEnrollment,
    opts: NativeKubeletRunOptions,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let store_dir = kubelet_store_dir(&opts.state_dir);
    std::fs::create_dir_all(&store_dir)
        .map_err(|e| format!("create {}: {e}", store_dir.display()))?;
    if let Some(ref trust_path) = opts.trust_path {
        let _ = crate::release::load_external_trust(&store_dir, trust_path)?;
    }

    let mut cluster_client = HttpClusterClient::from_enrollment(&enroll)?;
    let mut auth_client = NativeServiceAuthClient::new(&enroll.base_url);
    if let Some(ref cfg) = opts.tls_config {
        cluster_client = cluster_client.with_tls_config(Arc::clone(cfg));
        auth_client = auth_client.with_tls_config(Arc::clone(cfg));
    }
    let grant = ClusterGrant {
        tenant: enroll.tenant.clone(),
        owner: format!("node:{}", enroll.node_id),
        admin: false,
        scope: enroll.scope.clone(),
    };

    let cfg = KubeletConfig {
        node_id: enroll.node_id.clone(),
        host_kind: "os-native".into(),
        instance_id: enroll.instance_id.clone(),
        labels: opts.labels.clone(),
        capabilities: opts.capabilities.clone(),
        capacity: opts.capacity,
        region: opts.region.clone(),
        zone: opts.zone.clone(),
        taints: opts.taints.clone(),
        lease_ttl_secs: opts.lease_ttl_secs.clamp(5, 300),
    };

    let boot_mono = Instant::now();
    let mono_ms = move || boot_mono.elapsed().as_millis() as u64;

    let mut engine = KubeletEngine::new(cluster_client.clone(), grant.clone(), cfg)
        .map_err(|e| format!("init KubeletEngine: {e}"))?;

    let lease_state = engine
        .register(now_unix_secs(), mono_ms())
        .await
        .map_err(|e| format!("register kubelet node: {e}"))?;

    let ready_info = NativeKubeletReadyInfo {
        node_id: enroll.node_id.clone(),
        cluster: enroll.cluster.clone(),
        tenant: enroll.tenant.clone(),
        enrollment_id: enroll.enrollment_id.clone(),
        instance_id: enroll.instance_id.clone(),
        node_generation: lease_state.node_generation,
        lease_id: lease_state.lease_id,
        lease_ttl_secs: lease_state.ttl_secs,
        status: lease_state.status.clone(),
        pid: std::process::id(),
    };
    if let Some(ref rf) = opts.ready_file {
        let _ = std::fs::write(
            rf,
            serde_json::to_vec_pretty(&ready_info).unwrap_or_default(),
        );
    }
    eprintln!(
        "os-native kubelet: ready node={} cluster={} gen={} lease_id={} ttl={}s",
        ready_info.node_id,
        ready_info.cluster,
        ready_info.node_generation,
        ready_info.lease_id,
        ready_info.lease_ttl_secs
    );

    let active: ActiveAttempts = Arc::default();
    let revocations = Arc::new(PendingRevocations::default());
    let work_notify = Arc::new(Notify::new());
    let fenced_flag = Arc::new(AtomicBool::new(false));
    let auth_revoked_flag = Arc::new(AtomicBool::new(false));
    let lease_watchdog = Arc::new(LeaseWatchdogState::new(
        lease_state.lease_id,
        lease_state.self_fence_deadline_ms,
    ));
    lease_watchdog.set_node_record_meta(
        lease_state.node_generation,
        lease_state.node_mod_revision,
        lease_state.status == "draining",
    );

    // Task 1a: Independent monotonic self-fencing watchdog (ZERO network I/O!).
    // Never waits behind stalled 20s cluster HTTP or 30s auth-renewal calls (`BOOT-R2-P1-17`).
    let watchdog_task = spawn_monotonic_fence_watchdog(
        Arc::clone(&lease_watchdog),
        Arc::clone(&active),
        Arc::clone(&fenced_flag),
        Arc::clone(&work_notify),
        boot_mono,
        stop_rx.clone(),
    );

    // Task 1b: Independent ClusterState LeaseKeepAlive + heartbeat_at renewal loop (strictly generation-checked!).
    let keepalive_task = {
        let cc = cluster_client.clone();
        let gr = grant.clone();
        let node_id = enroll.node_id.clone();
        let instance_id = enroll.instance_id.clone();
        let act = Arc::clone(&active);
        let fenced = Arc::clone(&fenced_flag);
        let auth_revoked = Arc::clone(&auth_revoked_flag);
        let lw = Arc::clone(&lease_watchdog);
        let ttl = lease_state.ttl_secs;
        let mut stop = stop_rx.clone();
        let mono_origin = boot_mono;
        let wake_main = Arc::clone(&work_notify);

        tokio::spawn(async move {
            let ka_period = Duration::from_secs((ttl / 3).max(1));
            let mut ka_tick = tokio::time::interval(ka_period);
            ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = ka_tick.tick() => {
                        let snap = lw.snapshot();
                        if snap.fenced || snap.lease_id == 0 || snap.fence_deadline_ms == 0 {
                            continue;
                        }
                        let send_m = mono_origin.elapsed().as_millis() as u64;
                        if send_m >= snap.fence_deadline_ms {
                            if lw.trigger_fence(Some(snap.lease_generation)) {
                                fenced.store(true, Ordering::SeqCst);
                                cancel_all_active_attempts(&act);
                                wake_main.notify_one();
                            }
                            continue;
                        }
                        let budget = Duration::from_millis(
                            snap.fence_deadline_ms.saturating_sub(send_m).max(1),
                        );
                        let now_s = now_unix_secs();
                        use os_cluster_state::ClusterStore;
                        let rpc_fut = cc.rpc(
                            &gr,
                            os_cluster_state::ClusterCall::LeaseKeepAlive {
                                lease_id: snap.lease_id,
                            },
                            now_s,
                        );
                        match tokio::time::timeout(budget, rpc_fut).await {
                            Ok(Ok(os_cluster_state::ClusterReply::LeaseKeptAlive {
                                ttl_secs,
                                ..
                            })) => {
                                let new_dl = os_task_sdk::agent::compute_self_fence_deadline_ms(
                                    send_m, ttl_secs,
                                );
                                // Refresh `heartbeat_at` on the live `NodeRecord` under CAS
                                // `(ModRevision, Lease)` so scheduler eviction checks see fresh
                                // heartbeats on long-running kubelets.
                                let mut hb_ok = true;
                                if snap.node_mod_revision > 0
                                    && let Ok(nk) = os_cluster_state::fencing::node_key(&gr.tenant, &node_id)
                                {
                                    let rec = os_cluster_state::NodeRecord {
                                        node_id: node_id.clone(),
                                        node_generation: snap.node_generation,
                                        instance_id: instance_id.clone(),
                                        lease_id: snap.lease_id,
                                        status: if snap.draining { "draining" } else { "ready" }.into(),
                                        heartbeat_at: now_s,
                                    };
                                    if let Ok(val) = os_cluster_state::fencing::encode_record(&rec) {
                                        let hb_call = os_cluster_state::ClusterCall::Txn {
                                            compare: vec![
                                                os_cluster_state::Compare {
                                                    key: nk.clone(),
                                                    op: os_cluster_state::CompareOp::Equal,
                                                    target: os_cluster_state::CompareTarget::ModRevision(
                                                        snap.node_mod_revision,
                                                    ),
                                                },
                                                os_cluster_state::Compare {
                                                    key: nk.clone(),
                                                    op: os_cluster_state::CompareOp::Equal,
                                                    target: os_cluster_state::CompareTarget::Lease(
                                                        snap.lease_id,
                                                    ),
                                                },
                                            ],
                                            success: vec![os_cluster_state::TxnOp::Put {
                                                key: nk,
                                                value_b64: val,
                                                lease_id: snap.lease_id,
                                                prev_kv: false,
                                            }],
                                            failure: vec![],
                                        };
                                        let hb_budget = Duration::from_millis(
                                            new_dl
                                                .saturating_sub(mono_origin.elapsed().as_millis() as u64)
                                                .clamp(500, 5_000),
                                        );
                                        match tokio::time::timeout(hb_budget, cc.rpc(&gr, hb_call, now_s)).await {
                                            Ok(Ok(os_cluster_state::ClusterReply::Txn {
                                                revision,
                                                succeeded: true,
                                                ..
                                            })) => {
                                                lw.update_node_mod_revision(
                                                    snap.lease_generation,
                                                    snap.lease_id,
                                                    revision,
                                                );
                                            }
                                            Ok(Ok(os_cluster_state::ClusterReply::Txn {
                                                succeeded: false,
                                                ..
                                            })) => {
                                                hb_ok = false;
                                                if lw.trigger_fence(Some(snap.lease_generation)) {
                                                    fenced.store(true, Ordering::SeqCst);
                                                    cancel_all_active_attempts(&act);
                                                    wake_main.notify_one();
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                                if hb_ok {
                                    // Only advances deadline if this exact `(generation, lease_id)`
                                    // is still active and unfenced.
                                    lw.advance_deadline_for_generation(
                                        snap.lease_generation,
                                        snap.lease_id,
                                        new_dl,
                                    );
                                }
                            }
                            Ok(Err(e))
                                if matches!(e.errno, Errno::ENOENT | Errno::EACCES | Errno::ESTALE) =>
                            {
                                if e.errno == Errno::EACCES {
                                    auth_revoked.store(true, Ordering::SeqCst);
                                }
                                if lw.trigger_fence(Some(snap.lease_generation)) {
                                    fenced.store(true, Ordering::SeqCst);
                                    cancel_all_active_attempts(&act);
                                    wake_main.notify_one();
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        })
    };

    // Task 1c: Independent ServiceAuth RenewInstance task (never blocks keepalive or watchdog!).
    let auth_renew_task = {
        let ac = auth_client.clone();
        let en = enroll.clone();
        let act = Arc::clone(&active);
        let fenced = Arc::clone(&fenced_flag);
        let auth_revoked = Arc::clone(&auth_revoked_flag);
        let lw = Arc::clone(&lease_watchdog);
        let mut stop = stop_rx.clone();
        let wake_main = Arc::clone(&work_notify);

        tokio::spawn(async move {
            let mut auth_tick = tokio::time::interval(Duration::from_secs(30));
            auth_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = auth_tick.tick() => {
                        match ac.renew_node_instance(&en).await {
                            Ok(res) => {
                                if res.revoked.iter().any(|t| t == &en.token) {
                                    eprintln!("os-native kubelet: node token revoked on renew");
                                    auth_revoked.store(true, Ordering::SeqCst);
                                    lw.trigger_fence(None);
                                    fenced.store(true, Ordering::SeqCst);
                                    cancel_all_active_attempts(&act);
                                    wake_main.notify_one();
                                    break;
                                }
                            }
                            Err(err) => {
                                eprintln!("os-native kubelet: renew_node_instance failed: {err}");
                                if err.contains("403") || err.contains("404") || err.contains("EACCES") {
                                    auth_revoked.store(true, Ordering::SeqCst);
                                    lw.trigger_fence(None);
                                    fenced.store(true, Ordering::SeqCst);
                                    cancel_all_active_attempts(&act);
                                    wake_main.notify_one();
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        })
    };

    // Task 1d: Retrying per-attempt bearer-token revocation task (`BOOT-R2-P1-16`).
    let revocation_task = {
        let ac = auth_client.clone();
        let en = enroll.clone();
        let queue = Arc::clone(&revocations);
        let mut stop = stop_rx.clone();

        tokio::spawn(async move {
            let mut backoff_secs = 1u64;
            loop {
                let batch = queue.take_batch();
                if batch.is_empty() {
                    backoff_secs = 1;
                    tokio::select! {
                        _ = stop.changed() => break,
                        _ = queue.notify.notified() => continue,
                    }
                }
                let raw_tokens: Vec<String> = batch.iter().map(|(t, _)| t.clone()).collect();
                match ac.revoke_tokens(&en, raw_tokens).await {
                    Ok(_) => {
                        backoff_secs = 1;
                    }
                    Err(_) => {
                        queue.enqueue(batch);
                        tokio::select! {
                            _ = stop.changed() => break,
                            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                        }
                        backoff_secs = (backoff_secs * 2).min(15);
                    }
                }
            }
        })
    };

    // Task 2: Live WebSocket watch on `workloads/` (including `workloads/<wid>/canceled`) and
    // `nodes/` (for instant dead-node lease expiry failover).
    let watch_task = {
        let cc = cluster_client.clone();
        let tenant = enroll.tenant.clone();
        let act = Arc::clone(&active);
        let notify = Arc::clone(&work_notify);
        let mut stop = stop_rx.clone();

        tokio::spawn(async move {
            let wl_prefix = format!("/t/{tenant}/workloads/");
            let nodes_prefix = format!("/t/{tenant}/nodes/");
            let bindings_prefix = format!("/t/{tenant}/scheduler/bindings/");
            let mut next_rev = 0u64;
            loop {
                if *stop.borrow() {
                    break;
                }
                let subs = vec![
                    (1u64, wl_prefix.clone(), next_rev),
                    (2u64, nodes_prefix.clone(), next_rev),
                    (3u64, bindings_prefix.clone(), next_rev),
                ];
                if let Ok(mut ws) = cc.connect_watch(&subs).await {
                    loop {
                        tokio::select! {
                            _ = stop.changed() => {
                                ws.close().await;
                                return;
                            }
                            msg = ws.recv_text() => {
                                match msg {
                                    Ok(Some(text)) => {
                                        if let Ok(frame) = serde_json::from_str::<WatchServerFrame>(&text) {
                                            match frame {
                                                WatchServerFrame::Events { revision, events, .. } => {
                                                    next_rev = revision.saturating_add(1);
                                                    for ev in &events {
                                                        if let Some(rest) = ev.kv.key.strip_prefix(&wl_prefix)
                                                            && let Some(wid) = rest.strip_suffix("/canceled")
                                                        {
                                                            for ((id, _), attempt) in act.lock().unwrap().iter() {
                                                                if id == wid { attempt.cancel_flag.store(true, Ordering::SeqCst); }
                                                            }
                                                        }
                                                    }
                                                    notify.notify_one();
                                                }
                                                WatchServerFrame::Compacted { floor, .. } => {
                                                    next_rev = floor.saturating_add(1);
                                                    notify.notify_one();
                                                }
                                                WatchServerFrame::Error { .. } => {
                                                    notify.notify_one();
                                                    break;
                                                }
                                                _ => {}
                                            }
                                        }
                                    }
                                    Ok(None) | Err(_) => {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                tokio::select! {
                    _ = stop.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
            }
        })
    };

    let runner = NativeSandboxRunner {
        enroll: enroll.clone(),
        auth_client: auth_client.clone(),
        store_dir: store_dir.clone(),
        active: Arc::clone(&active),
        revocations: Arc::clone(&revocations),
        trust: opts.trust.clone(),
        trust_path: opts.trust_path.clone(),
        allow_unsigned_dev: opts.allow_unsigned_dev,
        tls_config: opts.tls_config.clone(),
    };
    let stager = NativeArtifactStager {
        enroll: enroll.clone(),
        store_dir,
        active: Arc::clone(&active),
        tls_config: opts.tls_config.clone(),
    };

    let mut poll_tick = tokio::time::interval(Duration::from_millis(750));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let drain_flag = opts.drain_flag.clone();
    let mut drained_notified = false;

    loop {
        if *stop_rx.borrow() || auth_revoked_flag.load(Ordering::SeqCst) {
            break;
        }

        if drain_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::SeqCst))
            && !drained_notified
        {
            drained_notified = true;
            let _ = engine.drain(now_unix_secs()).await;
            if let Some(ls) = engine.lease_state() {
                lease_watchdog.set_node_record_meta(ls.node_generation, ls.node_mod_revision, true);
            }
        }

        // Sync latest keepalive deadline and heartbeat mod_revision into engine's lease view.
        let lease_snap = lease_watchdog.snapshot();
        engine.update_self_fence_deadline_ms(if lease_snap.fenced {
            0
        } else {
            lease_snap.fence_deadline_ms
        });
        engine.update_node_mod_revision(lease_snap.node_mod_revision);

        // If self-fenced (e.g. after SIGSTOP/SIGCONT or network blip), re-register cleanly with
        // a strictly higher monotonic `node_generation`!
        if fenced_flag.load(Ordering::SeqCst) || lease_snap.fenced || engine.is_self_fenced(mono_ms())
        {
            if auth_revoked_flag.load(Ordering::SeqCst) {
                break;
            }
            match engine.register(now_unix_secs(), mono_ms()).await {
                Ok(new_lease) => {
                    lease_watchdog.install_lease(
                        new_lease.lease_id,
                        new_lease.self_fence_deadline_ms,
                    );
                    lease_watchdog.set_node_record_meta(
                        new_lease.node_generation,
                        new_lease.node_mod_revision,
                        new_lease.status == "draining",
                    );
                    fenced_flag.store(false, Ordering::SeqCst);
                    eprintln!(
                        "os-native kubelet: re-registered node={} gen={} lease_id={}",
                        enroll.node_id, new_lease.node_generation, new_lease.lease_id
                    );
                }
                Err(e) => {
                    eprintln!("os-native kubelet: re-register failed: {e}");
                    if e.errno == Errno::EACCES {
                        break;
                    }
                    tokio::select! {
                        _ = stop_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
                    }
                }
            }
        }

        match engine
            .poll_and_execute_one_live(&runner, &stager, now_unix_secs, mono_ms, || {
                let snap = lease_watchdog.snapshot();
                if fenced_flag.load(Ordering::SeqCst)
                    || auth_revoked_flag.load(Ordering::SeqCst)
                    || snap.fenced
                {
                    Some(0)
                } else {
                    Some(snap.fence_deadline_ms)
                }
            })
            .await
        {
            Ok(Some(AttemptExecutionReport::Published {
                workload_id,
                attempt_generation,
                exit_code,
                output_ref,
                ..
            })) => {
                eprintln!(
                    "os-native kubelet: published wid={workload_id} attempt={attempt_generation} exit={exit_code} out={output_ref:?}"
                );
                continue;
            }
            Ok(Some(AttemptExecutionReport::Rejected {
                workload_id,
                attempt_generation,
                failure,
            })) => {
                eprintln!(
                    "os-native kubelet: rejected wid={workload_id} attempt={attempt_generation} reason={failure:?}"
                );
                if failure == FencedPublishFailure::NodeFenced {
                    lease_watchdog.trigger_fence(None);
                    fenced_flag.store(true, Ordering::SeqCst);
                }
                continue;
            }
            Ok(Some(AttemptExecutionReport::AbortedBeforePublish {
                workload_id,
                attempt_generation,
                errno,
            })) => {
                eprintln!(
                    "os-native kubelet: aborted wid={workload_id} attempt={attempt_generation} errno={errno:?}"
                );
                if errno == Errno::ESTALE {
                    lease_watchdog.trigger_fence(None);
                    fenced_flag.store(true, Ordering::SeqCst);
                }
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                if e.errno == Errno::EACCES {
                    eprintln!("os-native kubelet: credential rejected ({e}); stopping");
                    break;
                }
                if e.errno == Errno::ESTALE {
                    lease_watchdog.trigger_fence(None);
                    fenced_flag.store(true, Ordering::SeqCst);
                    continue;
                }
            }
        }

        tokio::select! {
            _ = stop_rx.changed() => break,
            _ = work_notify.notified() => {}
            _ = poll_tick.tick() => {}
        }
    }

    // Clean drain + deregister + revoke pending attempt tokens + detach!
    cancel_all_active_attempts(&active);
    watchdog_task.abort();
    keepalive_task.abort();
    auth_renew_task.abort();
    revocation_task.abort();
    let final_revokes: Vec<String> = revocations
        .take_batch()
        .into_iter()
        .map(|(tok, _)| tok)
        .collect();
    if !final_revokes.is_empty() {
        let _ = auth_client.revoke_tokens(&enroll, final_revokes).await;
    }
    watch_task.abort();
    let _ = engine.drain(now_unix_secs()).await;
    let _ = engine.deregister(now_unix_secs()).await;
    let _ = auth_client.detach_node_instance(&enroll).await;
    eprintln!("os-native kubelet: stopped cleanly");
    Ok(())
}

/// Maximum simultaneous connected `/run/kubelet/host.sock` control clients.
const MAX_KUBELET_HOST_CLIENTS: usize = 16;

/// Kernel-side `/run/kubelet/host.sock` (`0600`, uid 0, verified `/usr/bin/kubelet` image)
/// controller inside `os-native` so `/usr/bin/kubelet` managed by `kubelet.service` can enroll,
/// start, inspect, drain, and stop the host's native kubelet runtime cleanly without blocking
/// the `KernelActor` event loop.
pub struct KubeletHostServer {
    listener_id: Option<SockId>,
    clients: HashMap<SockId, Vec<u8>>,
    pending_enroll: Option<(
        SockId,
        std::sync::mpsc::Receiver<Result<NodeEnrollment, String>>,
    )>,
    running: bool,
    status: KubeletStatus,
    drain_flag: Arc<AtomicBool>,
    stop_tx: Option<watch::Sender<bool>>,
    bg_thread: Option<std::thread::JoinHandle<()>>,
    stopping_threads: Vec<std::thread::JoinHandle<()>>,
}

impl Default for KubeletHostServer {
    fn default() -> Self {
        Self::new()
    }
}

impl KubeletHostServer {
    pub fn new() -> Self {
        Self {
            listener_id: None,
            clients: HashMap::new(),
            pending_enroll: None,
            running: false,
            status: KubeletStatus {
                state: "stopped".into(),
                enrolled: false,
                running: false,
                node_id: None,
                cluster: None,
                tenant: None,
                enrollment_id: None,
                instance_id: None,
                node_generation: 0,
                active_attempts: 0,
                completed_attempts: 0,
                last_error: None,
            },
            drain_flag: Arc::new(AtomicBool::new(false)),
            stop_tx: None,
            bg_thread: None,
            stopping_threads: Vec::new(),
        }
    }

    /// Ensure `/run/kubelet/host.sock` (`0600`, uid 0) is bound and listening on `/run`.
    /// Lazily called ONLY when verified `/usr/bin/kubelet` is launched by `init`.
    pub async fn ensure_bound(&mut self, vfs: &Vfs, socks: &mut UnixSocketTable) {
        if let Some(id) = self.listener_id {
            if socks.describe(KERNEL_HOST_PID, id).is_ok() {
                return;
            }
            self.listener_id = None;
        }
        match vfs
            .mkdirat(KERNEL_HOST_PID, StartAnchor::Root, "/run/kubelet", 0o755)
            .await
        {
            Ok(_) | Err(Errno::EEXIST) => {}
            Err(_) => return,
        }
        let Ok(dir) = vfs
            .statat(KERNEL_HOST_PID, StartAnchor::Root, "/run/kubelet", false)
            .await
        else {
            return;
        };
        if dir.uid != 0 || dir.mode & abi::S_IFMT != abi::S_IFDIR || dir.mode & 0o022 != 0 {
            return;
        }
        let _ = vfs
            .unlinkat(KERNEL_HOST_PID, StartAnchor::Root, KUBELET_HOST_SOCK, false)
            .await;
        let cred = PeerCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        let Ok(sock_id) = socks.create(KERNEL_HOST_PID, SockType::Stream, cred) else {
            return;
        };
        let _ = socks.set_nonblock(KERNEL_HOST_PID, sock_id, true);
        if socks
            .begin_bind(KERNEL_HOST_PID, sock_id, KUBELET_HOST_SOCK)
            .is_err()
        {
            let _ = socks.close(KERNEL_HOST_PID, sock_id, 1);
            return;
        }
        match vfs
            .mksockat_with_parent(KERNEL_HOST_PID, StartAnchor::Root, KUBELET_HOST_SOCK, 0o600)
            .await
        {
            Ok((entry, _pin, _parent, _name)) => {
                let key = SocketInodeKey {
                    fs_id: entry.handle.fs.clone(),
                    node: entry.handle.node,
                };
                if socks
                    .finish_bind(KERNEL_HOST_PID, sock_id, key, KUBELET_HOST_SOCK.to_string())
                    .is_ok()
                    && socks.listen(KERNEL_HOST_PID, sock_id, 16, cred).is_ok()
                {
                    let _ = vfs
                        .setattrat(
                            KERNEL_HOST_PID,
                            StartAnchor::Root,
                            KUBELET_HOST_SOCK,
                            &vfs::SetAttr {
                                mode: Some(0o600),
                                uid: Some(0),
                                gid: Some(0),
                                ..vfs::SetAttr::default()
                            },
                            false,
                        )
                        .await;
                    self.listener_id = Some(sock_id);
                } else {
                    socks.abort_bind(sock_id);
                    let _ = socks.close(KERNEL_HOST_PID, sock_id, 1);
                }
            }
            Err(_) => {
                socks.abort_bind(sock_id);
                let _ = socks.close(KERNEL_HOST_PID, sock_id, 1);
            }
        }
    }

    fn send_reply_and_close(
        socks: &mut UnixSocketTable,
        cid: SockId,
        root_cred: PeerCred,
        reply: &KubeletHostReply,
    ) {
        if let Ok(encoded) = encode_frame(reply) {
            let _ = socks.sendmsg(
                KERNEL_HOST_PID,
                cid,
                &encoded,
                Vec::new(),
                None,
                root_cred,
                None,
            );
        }
        let _ = socks.close(KERNEL_HOST_PID, cid, 1);
    }

    pub async fn tick(
        &mut self,
        state_dir: &Path,
        socks: &mut UnixSocketTable,
        kubelet_pids: &std::collections::HashSet<u32>,
    ) -> bool {
        let mut did_work = false;
        let root_cred = PeerCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };

        // Reap any finished stopped background threads without blocking KernelActor.
        let mut idx = 0;
        while idx < self.stopping_threads.len() {
            if self.stopping_threads[idx].is_finished() {
                let h = self.stopping_threads.swap_remove(idx);
                let _ = h.join();
            } else {
                idx += 1;
            }
        }
        if self.bg_thread.as_ref().is_some_and(|h| h.is_finished()) {
            if let Some(h) = self.bg_thread.take() {
                let _ = h.join();
            }
            self.running = false;
            self.status.running = false;
            self.stop_tx = None;
        }

        // Complete any non-blocking background Enroll RPC.
        if let Some((cid, rx)) = self.pending_enroll.take() {
            match rx.try_recv() {
                Ok(res) => {
                    did_work = true;
                    let reply = match res {
                        Ok(en) => {
                            self.status.state = "enrolled".into();
                            self.status.enrolled = true;
                            self.status.node_id = Some(en.node_id.clone());
                            self.status.cluster = Some(en.cluster.clone());
                            self.status.tenant = Some(en.tenant.clone());
                            self.status.enrollment_id = Some(en.enrollment_id.clone());
                            self.status.instance_id = Some(en.instance_id.clone());
                            self.status.last_error = None;
                            KubeletHostReply::Enrolled {
                                node_id: en.node_id,
                                cluster: en.cluster,
                                tenant: en.tenant,
                                enrollment_id: en.enrollment_id,
                                instance_id: en.instance_id,
                            }
                        }
                        Err(msg) => KubeletHostReply::Error {
                            errno: Errno::EACCES,
                            message: msg,
                        },
                    };
                    Self::send_reply_and_close(socks, cid, root_cred, &reply);
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    self.pending_enroll = Some((cid, rx));
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    did_work = true;
                    let reply = KubeletHostReply::Error {
                        errno: Errno::EIO,
                        message: "enroll worker terminated".into(),
                    };
                    Self::send_reply_and_close(socks, cid, root_cred, &reply);
                }
            }
        }

        let Some(listener_id) = self.listener_id else {
            return did_work;
        };
        while let Ok(accepted) = socks.accept(KERNEL_HOST_PID, listener_id, root_cred) {
            did_work = true;
            if accepted.peer_cred.uid != 0
                || !kubelet_pids.contains(&accepted.peer_cred.pid)
                || self.clients.len() >= MAX_KUBELET_HOST_CLIENTS
            {
                let _ = socks.close(KERNEL_HOST_PID, accepted.sock_id, 1);
                continue;
            }
            let _ = socks.set_nonblock(KERNEL_HOST_PID, accepted.sock_id, true);
            self.clients.insert(accepted.sock_id, Vec::new());
        }

        let client_ids: Vec<SockId> = self.clients.keys().copied().collect();
        for cid in client_ids {
            match socks.recvmsg(KERNEL_HOST_PID, cid, 65_536, 0, 0, None) {
                Ok(recv) => {
                    did_work = true;
                    if recv.data.is_empty() {
                        self.clients.remove(&cid);
                        let _ = socks.close(KERNEL_HOST_PID, cid, 1);
                        continue;
                    }
                    let buf = self.clients.entry(cid).or_default();
                    if buf.len().saturating_add(recv.data.len())
                        > abi::kubelet_ctl::MAX_FRAME_BYTES + 4
                    {
                        self.clients.remove(&cid);
                        let _ = socks.close(KERNEL_HOST_PID, cid, 1);
                        continue;
                    }
                    buf.extend_from_slice(&recv.data);
                    if buf.len() >= 4 {
                        let expected =
                            u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                        if expected == 0 || expected > abi::kubelet_ctl::MAX_FRAME_BYTES {
                            self.clients.remove(&cid);
                            let _ = socks.close(KERNEL_HOST_PID, cid, 1);
                            continue;
                        }
                        if buf.len() >= 4 + expected {
                            let payload = buf[4..4 + expected].to_vec();
                            self.clients.remove(&cid);
                            match decode_payload::<KubeletHostRequest>(&payload) {
                                Ok(KubeletHostRequest::Enroll {
                                    bootstrap_token,
                                    control_plane_url,
                                    ..
                                }) => {
                                    if self.pending_enroll.is_some() {
                                        let reply = KubeletHostReply::Error {
                                            errno: Errno::EBUSY,
                                            message: "enrollment already in progress".into(),
                                        };
                                        Self::send_reply_and_close(socks, cid, root_cred, &reply);
                                        continue;
                                    }
                                    let Some(url) = control_plane_url else {
                                        let reply = KubeletHostReply::Error {
                                            errno: Errno::EINVAL,
                                            message: "control_plane_url required on os-native"
                                                .into(),
                                        };
                                        Self::send_reply_and_close(socks, cid, root_cred, &reply);
                                        continue;
                                    };
                                    let dir = state_dir.to_path_buf();
                                    let (tx, rx) = std::sync::mpsc::channel();
                                    let _ = std::thread::Builder::new()
                                        .name("os-native-kubelet-enroll".into())
                                        .spawn(move || {
                                            let res = tokio::runtime::Builder::new_current_thread()
                                                .enable_all()
                                                .build()
                                                .map_err(|e| e.to_string())
                                                .and_then(|rt| {
                                                    rt.block_on(enroll_native_node(
                                                        &dir,
                                                        &url,
                                                        &bootstrap_token,
                                                    ))
                                                });
                                            let _ = tx.send(res);
                                        });
                                    self.pending_enroll = Some((cid, rx));
                                }
                                Ok(req) => {
                                    let reply = self.handle_req(state_dir, req);
                                    Self::send_reply_and_close(socks, cid, root_cred, &reply);
                                }
                                Err(e) => {
                                    let reply = KubeletHostReply::Error {
                                        errno: e.errno,
                                        message: e.to_string(),
                                    };
                                    Self::send_reply_and_close(socks, cid, root_cred, &reply);
                                }
                            }
                        }
                    }
                }
                Err(Errno::EAGAIN) => {}
                Err(_) => {
                    self.clients.remove(&cid);
                    let _ = socks.close(KERNEL_HOST_PID, cid, 1);
                }
            }
        }
        did_work
    }

    fn handle_req(&mut self, state_dir: &Path, req: KubeletHostRequest) -> KubeletHostReply {
        match req {
            KubeletHostRequest::Hello { versions } => {
                if !versions.contains(&KUBELET_CTL_VERSION) {
                    KubeletHostReply::Error {
                        errno: Errno::EPROTONOSUPPORT,
                        message: format!("unsupported kubelet ctl versions {versions:?}"),
                    }
                } else {
                    KubeletHostReply::Welcome {
                        version: KUBELET_CTL_VERSION,
                        host_kind: "os-native".into(),
                    }
                }
            }
            KubeletHostRequest::Enroll { .. } => KubeletHostReply::Error {
                errno: Errno::EINVAL,
                message: "enroll handled asynchronously".into(),
            },
            KubeletHostRequest::Start {
                control_plane_url,
                lease_ttl_secs,
                labels,
                ..
            } => {
                let enroll_file = enrollment_path(state_dir);
                let mut enroll = match NodeEnrollment::load(&enroll_file) {
                    Ok(e) => e,
                    Err(msg) => {
                        return KubeletHostReply::Error {
                            errno: Errno::ENOENT,
                            message: msg,
                        };
                    }
                };
                if let Some(url) = control_plane_url
                    && let Err(message) = enroll.set_endpoint(&url)
                {
                    return KubeletHostReply::Error {
                        errno: Errno::EACCES,
                        message,
                    };
                }
                if !self.running {
                    let (tx, rx) = watch::channel(false);
                    let drain_flag = Arc::new(AtomicBool::new(false));
                    let mut opts = NativeKubeletRunOptions::new(state_dir.to_path_buf());
                    if let Some(ttl) = lease_ttl_secs {
                        opts.lease_ttl_secs = ttl;
                    }
                    opts.labels = labels;
                    opts.drain_flag = Some(Arc::clone(&drain_flag));
                    let en_clone = enroll.clone();
                    let handle = std::thread::Builder::new()
                        .name("os-native-kubelet".into())
                        .spawn(move || {
                            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                                .enable_all()
                                .build()
                            {
                                let _ = rt.block_on(run_native_kubelet_loop(en_clone, opts, rx));
                            }
                        })
                        .ok();
                    self.drain_flag = drain_flag;
                    self.stop_tx = Some(tx);
                    self.bg_thread = handle;
                    self.running = true;
                }
                self.status.state = "running".into();
                self.status.enrolled = true;
                self.status.running = true;
                self.status.node_id = Some(enroll.node_id);
                self.status.cluster = Some(enroll.cluster);
                self.status.tenant = Some(enroll.tenant);
                self.status.enrollment_id = Some(enroll.enrollment_id);
                self.status.instance_id = Some(enroll.instance_id);
                KubeletHostReply::Started {
                    status: self.status.clone(),
                }
            }
            KubeletHostRequest::Status {} => {
                if !self.status.enrolled
                    && let Ok(en) = NodeEnrollment::load(&enrollment_path(state_dir))
                {
                    self.status.state = "enrolled".into();
                    self.status.enrolled = true;
                    self.status.node_id = Some(en.node_id);
                    self.status.cluster = Some(en.cluster);
                    self.status.tenant = Some(en.tenant);
                    self.status.enrollment_id = Some(en.enrollment_id);
                    self.status.instance_id = Some(en.instance_id);
                }
                KubeletHostReply::Status {
                    status: self.status.clone(),
                }
            }
            KubeletHostRequest::Drain {} => {
                self.drain_flag.store(true, Ordering::SeqCst);
                self.status.state = "draining".into();
                KubeletHostReply::Draining {
                    status: self.status.clone(),
                }
            }
            KubeletHostRequest::Stop {} => {
                self.drain_flag.store(true, Ordering::SeqCst);
                if let Some(tx) = self.stop_tx.take() {
                    let _ = tx.send(true);
                }
                if let Some(h) = self.bg_thread.take() {
                    self.stopping_threads.push(h);
                }
                self.running = false;
                self.status.running = false;
                self.status.state = if self.status.enrolled {
                    "enrolled".into()
                } else {
                    "stopped".into()
                };
                KubeletHostReply::Stopped {
                    status: self.status.clone(),
                }
            }
        }
    }
}

impl Drop for KubeletHostServer {
    fn drop(&mut self) {
        self.drain_flag.store(true, Ordering::SeqCst);
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(h) = self.bg_thread.take() {
            let _ = h.join();
        }
        for h in self.stopping_threads.drain(..) {
            let _ = h.join();
        }
    }
}

#[tokio::test]
async fn attempt_credentials_expiry_and_cleanup_are_keyed_by_workload_and_generation() {
    let enroll = NodeEnrollment {
        base_url: "http://127.0.0.1:8787".into(),
        enrolled_origin: "http://127.0.0.1:8787".into(),
        cluster: "c".into(),
        node_id: "n".into(),
        tenant: "t".into(),
        enrollment_id: "e".into(),
        ns: "n".into(),
        instance_id: "i".into(),
        host_proof: "p".into(),
        token: "enrollment-secret".into(),
        scope: Default::default(),
        lease_seconds: 60,
        expires: u64::MAX,
    };
    let active = ActiveAttempts::default();
    let revocations = Arc::new(PendingRevocations::default());
    let runner = NativeSandboxRunner {
        active: active.clone(),
        store_dir: PathBuf::new(),
        auth_client: NativeServiceAuthClient::new("http://127.0.0.1:9999"),
        enroll: enroll.clone(),
        revocations: Arc::clone(&revocations),
        trust: None,
        trust_path: None,
        allow_unsigned_dev: false,
        tls_config: None,
    };
    let stager = NativeArtifactStager {
        active: active.clone(),
        enroll,
        store_dir: PathBuf::new(),
        tls_config: None,
    };
    let token = |id, generation| {
        stager
            .current_storage_token(id, generation)
            .map_err(|e| e.errno)
    };
    let future = Instant::now() + Duration::from_secs(60);
    let past = Instant::now() - Duration::from_secs(1);
    assert_eq!(token("a", 1), Err(Errno::EACCES));
    for (id, generation, value, expiry, mono_dl) in [
        ("a", 1, "first", u64::MAX, future),
        ("a", 2, "second", u64::MAX, future),
        ("b", 1, "other", u64::MAX, future),
        ("b", 2, "expired-wall", 0, future),
        ("b", 3, "expired-mono", u64::MAX, past),
    ] {
        active.lock().unwrap().insert(
            (id.into(), generation),
            ActiveAttempt {
                credentials: Some(AttemptCredentials {
                    input: "read".into(),
                    output: value.into(),
                    expires_at: expiry,
                    server_expires_at: u64::MAX,
                    monotonic_deadline: mono_dl,
                    expiry_task: None,
                }),
                ..Default::default()
            },
        );
    }
    active
        .lock()
        .unwrap()
        .insert(("pending".into(), 1), ActiveAttempt::default());
    assert_eq!(token("pending", 1), Err(Errno::EACCES));
    runner.cleanup_attempt("pending", 1).await;
    assert_eq!(token("a", 1).unwrap(), "first");
    assert_eq!(token("b", 2), Err(Errno::EACCES));
    assert_eq!(token("b", 3), Err(Errno::EACCES));
    runner.cleanup_attempt("a", 1).await;
    assert_eq!(token("a", 1), Err(Errno::EACCES));
    // Failed revocation during cleanup MUST enqueue tokens for background retry!
    assert_eq!(revocations.len(), 2);
    assert_eq!(token("a", 2).unwrap(), "second");
    assert_eq!(token("b", 1).unwrap(), "other");
    runner.cleanup_attempt("a", 1).await;
    assert_eq!(active.lock().unwrap().len(), 4);
}

#[tokio::test]
async fn monotonic_fence_watchdog_cancels_active_attempts_independently_and_rejects_stale_renewals()
{
    let origin = Instant::now();
    let lease_state = Arc::new(LeaseWatchdogState::new(100, 80));
    let active: ActiveAttempts = Arc::default();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    active.lock().unwrap().insert(
        ("wl-1".into(), 1),
        ActiveAttempt {
            cancel_flag: Arc::clone(&cancel_flag),
            ..Default::default()
        },
    );
    let fenced_flag = Arc::new(AtomicBool::new(false));
    let wake_main = Arc::new(Notify::new());
    let (stop_tx, stop_rx) = watch::channel(false);

    let initial_gen = lease_state.snapshot().lease_generation;
    let handle = spawn_monotonic_fence_watchdog(
        Arc::clone(&lease_state),
        Arc::clone(&active),
        Arc::clone(&fenced_flag),
        Arc::clone(&wake_main),
        origin,
        stop_rx,
    );

    // Watchdog MUST fire within ~200ms without any network I/O completing.
    tokio::time::timeout(Duration::from_secs(1), wake_main.notified())
        .await
        .expect("watchdog must self-fence promptly");
    assert!(fenced_flag.load(Ordering::SeqCst));
    assert!(cancel_flag.load(Ordering::SeqCst));
    assert!(lease_state.snapshot().fenced);

    // A slow in-flight keepalive response for the fenced generation MUST NOT advance or un-fence!
    assert!(!lease_state.advance_deadline_for_generation(initial_gen, 100, 999_999));
    assert!(lease_state.snapshot().fenced);
    assert_eq!(lease_state.snapshot().fence_deadline_ms, 0);

    // Installing a new lease generation allows renewals ONLY for the new `(generation, lease_id)`.
    let gen2 = lease_state.install_lease(200, 50_000);
    assert!(!lease_state.advance_deadline_for_generation(initial_gen, 100, 90_000));
    assert!(!lease_state.advance_deadline_for_generation(gen2, 100, 90_000));
    assert!(lease_state.advance_deadline_for_generation(gen2, 200, 90_000));
    assert_eq!(lease_state.snapshot().fence_deadline_ms, 90_000);

    let _ = stop_tx.send(true);
    let _ = handle.await;
}
