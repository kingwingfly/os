//! Portable `kubelet` execution engine encapsulating registration, monotonic `node_generation`,
//! self-fencing, workload discovery, pending claim, dead-node failover reclaim, fenced result
//! publication, and guaranteed cleanup on `ESTALE`/`ECANCELED`/`EEXIST` (`Phase 9.1b #84`).
use crate::{TaskSpec, matches_node};
use abi::Errno;
use os_cluster_state::fencing::{
    FencedPublishFailure, FencedPublishOutcome, attempt_key, build_abort_attempt_txn,
    build_claim_attempt_txn, build_publish_result_txn, build_reclaim_attempt_txn,
    build_register_node_txn, classify_fenced_publish_result, decode_record, encode_record,
    node_key, node_meta_key, outbox_key, result_key, workload_canceled_key,
};
use os_cluster_state::scheduler::{
    BindingPhase, BindingStatusReport, ScheduledWorkloadSpec, SchedulerController, WorkloadBinding,
    scheduled_workload_key, workload_binding_key,
};
use os_cluster_state::{
    AttemptRecord, CLUSTER_LEASE_MAX_TTL_SECS, CLUSTER_LEASE_MIN_TTL_SECS, ClusterCall,
    ClusterError, ClusterReply, Compare, CompareOp, CompareTarget, NodeCapacity, NodeMetaRecord,
    NodeRecord, NodeTaint, OutboxRecord, RangeEnd, ResultRecord, TxnOp, TxnOpReply, WorkloadRecord,
};
use os_cluster_state::{BoxFuture, ClusterGrant, ClusterStore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Label stored in durable `node-meta/<node_id>` to preserve strictly monotonic `node_generation`
/// across lease expirations and node restarts.
pub const NODE_META_LAST_GEN_LABEL: &str = "os.node/last_generation";

/// Static identity & scheduling configuration for a `KubeletEngine`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KubeletConfig {
    pub node_id: String,
    pub host_kind: String, // "browser" | "os-native" | "container"
    pub instance_id: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub capacity: NodeCapacity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taints: Vec<NodeTaint>,
    pub lease_ttl_secs: u64,
}

/// Active lease & fencing state of a registered node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeLeaseState {
    pub node_generation: u64,
    pub node_mod_revision: u64,
    pub lease_id: u64,
    pub ttl_secs: u64,
    /// Client-local monotonic millisecond deadline after which the node MUST self-fence.
    pub self_fence_deadline_ms: u64,
    pub status: String,
}

/// Self-fence safety margin in seconds: `max(2, ttl / 5)`, clamped below `ttl`.
pub fn self_fence_margin_secs(ttl_secs: u64) -> u64 {
    let margin = (ttl_secs / 5).max(2);
    margin.min(ttl_secs.saturating_sub(1))
}

/// Compute client monotonic self-fence deadline from the request transmission timestamp.
pub fn compute_self_fence_deadline_ms(send_mono_ms: u64, ttl_secs: u64) -> u64 {
    let valid_secs = ttl_secs.saturating_sub(self_fence_margin_secs(ttl_secs));
    send_mono_ms.saturating_add(valid_secs.saturating_mul(1000))
}

/// Request handed to a host [`SandboxRunner`] after an attempt is atomically claimed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxRunRequest {
    pub workload_id: String,
    pub attempt_generation: u64,
    pub node_id: String,
    pub node_generation: u64,
    pub spec: TaskSpec,
}

/// Outcome returned by a host [`SandboxRunner`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxRunOutcome {
    pub exit_code: i32,
    pub summary: Option<String>,
    /// Opaque local output volume handle or snapshot identifier passed to [`ArtifactStager`].
    pub output_handle: Option<String>,
}

/// Reference to a staged output snapshot uploaded before the fenced commit transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedArtifact {
    pub repo: String,
    pub staging_tag: String,
    pub manifest_digest: String,
    pub media_type: String,
    /// Canonical immutable reference (`oci:<repo>@<manifest_digest>`).
    pub output_ref: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingPromotion {
    request: SandboxRunRequest,
    artifact: StagedArtifact,
    #[serde(default)]
    operation_id: String,
    #[serde(default)]
    attempts: u32,
    #[serde(default)]
    next_retry_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    claimed_by: Option<String>,
    #[serde(default)]
    claim_until: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
}

/// Result summary of one independent outbox promotion retry sweep.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PromotionRetrySummary {
    pub promoted: usize,
    pub deferred: usize,
    pub failed: usize,
}

fn promotion_backoff_secs(attempts: u32) -> u64 {
    let shift = attempts.saturating_sub(1).min(6);
    (1u64 << shift).min(60)
}

fn operation_id(req: &SandboxRunRequest, claim_revision: u64) -> String {
    // attempt_generation is unique within its workload, including after a node takeover.
    let id = format!("pub-{}-{}", req.workload_id, req.attempt_generation);
    if abi::auth_v2::valid_cluster_record_id(&id) {
        id
    } else {
        // A claim is one workload per transaction. Its cluster revision is unique.
        format!("pub:{claim_revision}")
    }
}

fn pending_key(tenant: &str, req: &SandboxRunRequest) -> String {
    format!(
        "/t/{tenant}/outbox/promotions/{}/{}",
        req.workload_id, req.attempt_generation
    )
}

fn exact(key: String) -> TxnOp {
    TxnOp::Range {
        key,
        range_end: RangeEnd::Exact,
        limit: Some(1),
        keys_only: false,
        count_only: false,
    }
}

/// Host sandbox runner abstraction (implemented by `os-native` `SandboxInstance`,
/// browser `SandboxKernel`, or pure-Rust mocks in unit conformance tests).
pub trait SandboxRunner {
    fn run_attempt<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
    ) -> BoxFuture<'a, Result<SandboxRunOutcome, ClusterError>>;

    fn cleanup_attempt<'a>(
        &'a self,
        workload_id: &'a str,
        attempt_generation: u64,
    ) -> BoxFuture<'a, ()>;
}

/// Output snapshot staging/promotion/cleanup abstraction.
pub trait ArtifactStager {
    fn stage_output<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        outcome: &'a SandboxRunOutcome,
    ) -> BoxFuture<'a, Result<Option<StagedArtifact>, ClusterError>>;

    fn promote_staged<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        staged: &'a StagedArtifact,
    ) -> BoxFuture<'a, Result<String, ClusterError>>;

    /// Idempotent outbox promotion authorized from the committed publish operation (independent of
    /// ephemeral per-attempt credentials that may already have been revoked during attempt cleanup).
    /// Defaults to `promote_staged` for stagers whose credentials are already independent of attempts.
    fn promote_outbox<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        staged: &'a StagedArtifact,
        _operation_id: &'a str,
    ) -> BoxFuture<'a, Result<String, ClusterError>> {
        self.promote_staged(req, staged)
    }

    fn cleanup_staged<'a>(
        &'a self,
        req: &'a SandboxRunRequest,
        staged: &'a StagedArtifact,
    ) -> BoxFuture<'a, ()>;
}

/// Summary of one claimed & executed attempt cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptExecutionReport {
    Published {
        workload_id: String,
        attempt_generation: u64,
        revision: u64,
        exit_code: i32,
        output_ref: Option<String>,
    },
    Rejected {
        workload_id: String,
        attempt_generation: u64,
        failure: FencedPublishFailure,
    },
    AbortedBeforePublish {
        workload_id: String,
        attempt_generation: u64,
        errno: Errno,
    },
}

/// Portable kubelet state machine driving fenced registration, claim/reclaim, execution,
/// staging, publication, and cleanup over any [`ClusterStore`].
pub struct KubeletEngine<S: ClusterStore> {
    store: S,
    grant: ClusterGrant,
    config: KubeletConfig,
    meta: NodeMetaRecord,
    lease: Option<NodeLeaseState>,
    draining: bool,
    completed_attempts: u64,
}

impl<S: ClusterStore> KubeletEngine<S> {
    pub fn new(store: S, grant: ClusterGrant, config: KubeletConfig) -> Result<Self, ClusterError> {
        if !(CLUSTER_LEASE_MIN_TTL_SECS..=CLUSTER_LEASE_MAX_TTL_SECS)
            .contains(&config.lease_ttl_secs)
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid kubelet lease_ttl_secs",
            ));
        }
        let meta = NodeMetaRecord {
            node_id: config.node_id.clone(),
            host_kind: config.host_kind.clone(),
            labels: config.labels.clone(),
            capabilities: config.capabilities.clone(),
            capacity: config.capacity,
            region: config.region.clone(),
            zone: config.zone.clone(),
            taints: config.taints.clone(),
            enrolled_at: 0,
        };
        meta.validate()?;
        Ok(Self {
            store,
            grant,
            config,
            meta,
            lease: None,
            draining: false,
            completed_attempts: 0,
        })
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn grant(&self) -> &ClusterGrant {
        &self.grant
    }

    pub fn config(&self) -> &KubeletConfig {
        &self.config
    }

    pub fn meta(&self) -> &NodeMetaRecord {
        &self.meta
    }

    pub fn lease_state(&self) -> Option<&NodeLeaseState> {
        self.lease.as_ref()
    }

    pub fn completed_attempts(&self) -> u64 {
        self.completed_attempts
    }

    pub fn is_draining(&self) -> bool {
        self.draining
    }

    pub fn is_self_fenced(&self, now_mono_ms: u64) -> bool {
        match &self.lease {
            Some(l) => now_mono_ms >= l.self_fence_deadline_ms,
            None => true,
        }
    }

    pub fn update_self_fence_deadline_ms(&mut self, deadline_ms: u64) {
        if let Some(ref mut l) = self.lease {
            l.self_fence_deadline_ms = deadline_ms;
        }
    }

    pub fn update_node_mod_revision(&mut self, mod_revision: u64) {
        if let Some(ref mut l) = self.lease
            && mod_revision > l.node_mod_revision
        {
            l.node_mod_revision = mod_revision;
        }
    }

    /// Register (or rotate generation for) this node in `ClusterState` with a fresh lease.
    pub async fn register(
        &mut self,
        now_secs: u64,
        now_mono_ms: u64,
    ) -> Result<NodeLeaseState, ClusterError> {
        let tenant = self.grant.tenant.clone();
        let node_k = node_key(&tenant, &self.config.node_id)?;
        let meta_k = node_meta_key(&tenant, &self.config.node_id)?;

        let prev_meta: Option<NodeMetaRecord> = match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Range {
                    key: meta_k,
                    range_end: RangeEnd::Exact,
                    revision: 0,
                    limit: Some(1),
                    keys_only: false,
                    count_only: false,
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Range { kvs, .. } => kvs.first().and_then(|kv| decode_record(kv).ok()),
            _ => None,
        };

        let prev_node_kv = match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Range {
                    key: node_k,
                    range_end: RangeEnd::Exact,
                    revision: 0,
                    limit: Some(1),
                    keys_only: false,
                    count_only: false,
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Range { kvs, .. } => kvs.into_iter().next(),
            _ => None,
        };

        let prev_live_gen = prev_node_kv
            .as_ref()
            .and_then(|kv| decode_record::<NodeRecord>(kv).ok())
            .map_or(0, |r| r.node_generation);
        let prev_meta_gen = prev_meta
            .as_ref()
            .and_then(|m| m.labels.get(NODE_META_LAST_GEN_LABEL))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let next_gen = prev_live_gen
            .max(prev_meta_gen)
            .max(self.lease.as_ref().map_or(0, |l| l.node_generation))
            .saturating_add(1);
        let expected_prev_mod = prev_node_kv.as_ref().map(|kv| kv.mod_revision);

        let send_mono = now_mono_ms;
        let lease_id = match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::LeaseGrant {
                    ttl_secs: self.config.lease_ttl_secs,
                    node_id: Some(self.config.node_id.clone()),
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::LeaseGranted { lease_id, .. } => lease_id,
            _ => return Err(ClusterError::new(Errno::EIO)),
        };

        let mut labels = self.config.labels.clone();
        labels.insert(NODE_META_LAST_GEN_LABEL.into(), next_gen.to_string());
        let meta = NodeMetaRecord {
            node_id: self.config.node_id.clone(),
            host_kind: self.config.host_kind.clone(),
            labels,
            capabilities: self.config.capabilities.clone(),
            capacity: self.config.capacity,
            region: self.config.region.clone(),
            zone: self.config.zone.clone(),
            taints: self.config.taints.clone(),
            enrolled_at: prev_meta.map_or(now_secs, |m| m.enrolled_at.max(1)),
        };
        let status = if self.draining { "draining" } else { "ready" }.to_string();
        let node = NodeRecord {
            node_id: self.config.node_id.clone(),
            node_generation: next_gen,
            instance_id: self.config.instance_id.clone(),
            lease_id,
            status: status.clone(),
            heartbeat_at: now_secs,
        };
        let txn = build_register_node_txn(&tenant, &meta, &node, expected_prev_mod)?;
        let reply = self.store.rpc(&self.grant, txn, now_secs).await?;
        let ClusterReply::Txn {
            revision,
            succeeded,
            ..
        } = reply
        else {
            return Err(ClusterError::new(Errno::EIO));
        };
        if !succeeded {
            let _ = self
                .store
                .rpc(&self.grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                .await;
            return Err(ClusterError::because(
                Errno::ESTALE,
                "concurrent node registration rotated node record",
            ));
        }
        self.meta = meta;
        let state = NodeLeaseState {
            node_generation: next_gen,
            node_mod_revision: revision,
            lease_id,
            ttl_secs: self.config.lease_ttl_secs,
            self_fence_deadline_ms: compute_self_fence_deadline_ms(
                send_mono,
                self.config.lease_ttl_secs,
            ),
            status,
        };
        self.lease = Some(state.clone());
        Ok(state)
    }

    /// Renew the node's `ClusterState` lease using client-monotonic self-fencing, AND refresh
    /// `/t/<tenant>/nodes/<node_id>` `heartbeat_at` atomically so the scheduler controller sees
    /// fresh heartbeats and never falsely evicts a live kubelet.
    /// Returns `Ok(true)` if renewed, `Ok(false)` if already self-fenced, or `Err` on failure.
    pub async fn keepalive(
        &mut self,
        now_secs: u64,
        send_mono_ms: u64,
    ) -> Result<bool, ClusterError> {
        let Some(ref mut lease) = self.lease else {
            return Ok(false);
        };
        if send_mono_ms >= lease.self_fence_deadline_ms {
            return Ok(false);
        }
        let lease_id = lease.lease_id;
        let node_generation = lease.node_generation;
        let node_mod_revision = lease.node_mod_revision;
        let status = lease.status.clone();
        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::LeaseKeepAlive { lease_id },
                now_secs,
            )
            .await
        {
            Ok(ClusterReply::LeaseKeptAlive { ttl_secs, .. }) => {
                lease.ttl_secs = ttl_secs;
                lease.self_fence_deadline_ms =
                    compute_self_fence_deadline_ms(send_mono_ms, ttl_secs);
                // Refresh `heartbeat_at` on the live `NodeRecord` under CAS(ModRevision, Lease).
                let tenant = self.grant.tenant.clone();
                let node_k = node_key(&tenant, &self.config.node_id)?;
                let node = NodeRecord {
                    node_id: self.config.node_id.clone(),
                    node_generation,
                    instance_id: self.config.instance_id.clone(),
                    lease_id,
                    status,
                    heartbeat_at: now_secs,
                };
                let hb_call = ClusterCall::Txn {
                    compare: vec![
                        Compare {
                            key: node_k.clone(),
                            op: CompareOp::Equal,
                            target: CompareTarget::ModRevision(node_mod_revision),
                        },
                        Compare {
                            key: node_k.clone(),
                            op: CompareOp::Equal,
                            target: CompareTarget::Lease(lease_id),
                        },
                    ],
                    success: vec![TxnOp::Put {
                        key: node_k,
                        value_b64: encode_record(&node)?,
                        lease_id,
                        prev_kv: false,
                    }],
                    failure: vec![],
                };
                match self.store.rpc(&self.grant, hb_call, now_secs).await {
                    Ok(ClusterReply::Txn {
                        revision,
                        succeeded: true,
                        ..
                    }) => {
                        lease.node_mod_revision = revision;
                        Ok(true)
                    }
                    Ok(ClusterReply::Txn {
                        succeeded: false, ..
                    }) => {
                        lease.self_fence_deadline_ms = 0;
                        Err(ClusterError::because(
                            Errno::ESTALE,
                            "node record superseded during heartbeat renewal",
                        ))
                    }
                    Ok(_) => Err(ClusterError::new(Errno::EIO)),
                    Err(err) => {
                        if matches!(err.errno, Errno::ENOENT | Errno::EACCES | Errno::ESTALE) {
                            lease.self_fence_deadline_ms = 0;
                        }
                        Err(err)
                    }
                }
            }
            Ok(_) => Err(ClusterError::new(Errno::EIO)),
            Err(err) => {
                if matches!(err.errno, Errno::ENOENT | Errno::EACCES | Errno::ESTALE) {
                    lease.self_fence_deadline_ms = 0;
                }
                Err(err)
            }
        }
    }

    /// Transition node into `draining` so it stops claiming new attempts while finishing active ones.
    pub async fn drain(&mut self, now_secs: u64) -> Result<(), ClusterError> {
        self.draining = true;
        let Some(ref mut lease) = self.lease else {
            return Ok(());
        };
        let tenant = self.grant.tenant.clone();
        let node_k = node_key(&tenant, &self.config.node_id)?;
        let node = NodeRecord {
            node_id: self.config.node_id.clone(),
            node_generation: lease.node_generation,
            instance_id: self.config.instance_id.clone(),
            lease_id: lease.lease_id,
            status: "draining".into(),
            heartbeat_at: now_secs,
        };
        let call = ClusterCall::Txn {
            compare: vec![
                os_cluster_state::Compare {
                    key: node_k.clone(),
                    op: os_cluster_state::CompareOp::Equal,
                    target: os_cluster_state::CompareTarget::ModRevision(lease.node_mod_revision),
                },
                os_cluster_state::Compare {
                    key: node_k.clone(),
                    op: os_cluster_state::CompareOp::Equal,
                    target: os_cluster_state::CompareTarget::Lease(lease.lease_id),
                },
            ],
            success: vec![TxnOp::Put {
                key: node_k,
                value_b64: encode_record(&node)?,
                lease_id: lease.lease_id,
                prev_kv: false,
            }],
            failure: vec![],
        };
        if let ClusterReply::Txn {
            revision,
            succeeded: true,
            ..
        } = self.store.rpc(&self.grant, call, now_secs).await?
        {
            lease.node_mod_revision = revision;
            lease.status = "draining".into();
        }
        Ok(())
    }

    /// Cleanly revoke the node's lease on shutdown, immediately removing `/t/<tenant>/nodes/<id>`.
    pub async fn deregister(&mut self, now_secs: u64) -> Result<(), ClusterError> {
        if let Some(lease) = self.lease.take() {
            let _ = self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::LeaseRevoke {
                        lease_id: lease.lease_id,
                    },
                    now_secs,
                )
                .await;
        }
        Ok(())
    }

    /// List scheduler-assigned active [`WorkloadBinding`]s targeting this node's exact fenced
    /// `(node_id, node_generation, lease_id)`. Returns empty when self-fenced or unregistered.
    pub async fn list_assigned_bindings(
        &self,
        now_secs: u64,
        now_mono_ms: u64,
    ) -> Result<Vec<WorkloadBinding>, ClusterError>
    where
        S: Clone,
    {
        if self.is_self_fenced(now_mono_ms) {
            return Ok(Vec::new());
        }
        let Some(ref lease) = self.lease else {
            return Ok(Vec::new());
        };
        let ctrl = SchedulerController::new(self.store.clone(), self.grant.clone());
        ctrl.list_bound_workloads_for_node(
            &self.config.node_id,
            lease.node_generation,
            lease.lease_id,
            now_secs,
        )
        .await
    }

    /// Report a fenced pod lifecycle transition (`Running`, `Ready`, `Succeeded`, `Failed`) for a
    /// scheduler-assigned binding. Fails closed with `ESTALE` when locally self-fenced or when
    /// superseded by a newer `(schedule_generation, lease_epoch)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn report_assigned_binding_status(
        &self,
        namespace: &str,
        workload_id: &str,
        schedule_generation: u64,
        lease_epoch: u64,
        phase: BindingPhase,
        ready: bool,
        pod_ip_v4: Option<String>,
        pod_ip_v6: Option<String>,
        now_secs: u64,
        now_mono_ms: u64,
    ) -> Result<WorkloadBinding, ClusterError>
    where
        S: Clone,
    {
        if self.is_self_fenced(now_mono_ms) {
            return Err(ClusterError::because(
                Errno::ESTALE,
                "kubelet node is locally self-fenced",
            ));
        }
        let Some(ref lease) = self.lease else {
            return Err(ClusterError::because(
                Errno::ESTALE,
                "kubelet node has no active lease",
            ));
        };
        let ctrl = SchedulerController::new(self.store.clone(), self.grant.clone());
        ctrl.report_binding_status(
            &BindingStatusReport {
                namespace: namespace.to_string(),
                workload_id: workload_id.to_string(),
                node_id: self.config.node_id.clone(),
                node_generation: lease.node_generation,
                node_lease_id: lease.lease_id,
                schedule_generation,
                lease_epoch,
                phase,
                ready,
                pod_ip_v4,
                pod_ip_v6,
            },
            now_secs,
        )
        .await
    }

    /// Claim one eligible pending or orphaned-running workload, run it via `runner`, stage output
    /// via `stager`, and attempt atomic fenced publication (guaranteeing full cleanup on rejection).
    pub async fn poll_and_execute_one<R: SandboxRunner, T: ArtifactStager>(
        &mut self,
        runner: &R,
        stager: &T,
        now_secs: u64,
        now_mono_ms: u64,
    ) -> Result<Option<AttemptExecutionReport>, ClusterError> {
        self.poll_and_execute_one_live(runner, stager, || now_secs, || now_mono_ms, || None)
            .await
    }

    /// Claim and execute one workload using live wall/monotonic clock samplers and an optional
    /// live self-fence deadline reader so post-execution self-fencing and publish timestamps
    /// reflect real post-execution time rather than pre-claim snapshots.
    pub async fn poll_and_execute_one_live<R, T, FWall, FMono, FDeadline>(
        &mut self,
        runner: &R,
        stager: &T,
        wall_secs: FWall,
        mono_ms: FMono,
        latest_deadline_ms: FDeadline,
    ) -> Result<Option<AttemptExecutionReport>, ClusterError>
    where
        R: SandboxRunner,
        T: ArtifactStager,
        FWall: Fn() -> u64,
        FMono: Fn() -> u64,
        FDeadline: Fn() -> Option<u64>,
    {
        if let Some(dl) = latest_deadline_ms() {
            self.update_self_fence_deadline_ms(dl);
        }
        let pre_mono = mono_ms();
        if self.draining || self.is_self_fenced(pre_mono) {
            return Ok(None);
        }
        // Best-effort independent outbox sweep: one failing promotion entry backs off per entry
        // and MUST NOT block workload claiming across the tenant.
        let _ = self.retry_pending_promotions(stager, wall_secs()).await;
        // First check for scheduler-assigned `Bound` task workloads targeting this node's exact
        // fenced `(node_id, node_generation, lease_id)`.
        if let Some(report) = self
            .poll_and_execute_scheduled_one_live(
                runner,
                stager,
                &wall_secs,
                &mono_ms,
                &latest_deadline_ms,
            )
            .await?
        {
            return Ok(Some(report));
        }
        let Some(claimed) = self.try_claim_next(wall_secs(), pre_mono).await? else {
            return Ok(None);
        };
        let report = self
            .execute_claimed_live(
                claimed,
                runner,
                stager,
                wall_secs,
                mono_ms,
                latest_deadline_ms,
            )
            .await?;
        Ok(Some(report))
    }

    /// Claim and execute one scheduler-assigned `Bound` workload targeting this node's exact
    /// fenced `(node_id, node_generation, lease_id)`, transitioning `Bound -> Running -> Succeeded|Failed`
    /// under CAS fencing on `(schedule_generation, lease_epoch)` and live node lease.
    pub async fn poll_and_execute_scheduled_one_live<R, T, FWall, FMono, FDeadline>(
        &mut self,
        runner: &R,
        stager: &T,
        wall_secs: &FWall,
        mono_ms: &FMono,
        latest_deadline_ms: &FDeadline,
    ) -> Result<Option<AttemptExecutionReport>, ClusterError>
    where
        R: SandboxRunner,
        T: ArtifactStager,
        FWall: Fn() -> u64,
        FMono: Fn() -> u64,
        FDeadline: Fn() -> Option<u64>,
    {
        if let Some(dl) = latest_deadline_ms() {
            self.update_self_fence_deadline_ms(dl);
        }
        if self.draining || self.is_self_fenced(mono_ms()) {
            return Ok(None);
        }
        let Some(lease) = self.lease.clone() else {
            return Ok(None);
        };
        let tenant = self.grant.tenant.clone();
        let bind_prefix = format!("/t/{tenant}/scheduler/bindings/");
        let (_, bind_kvs) = os_cluster_state::range::scan_prefix(
            &self.store,
            &self.grant,
            &bind_prefix,
            256,
            wall_secs(),
        )
        .await?;

        for kv in bind_kvs {
            let Ok(binding) = decode_record::<WorkloadBinding>(&kv) else {
                continue;
            };
            if binding.tenant != tenant
                || binding.node_id != self.config.node_id
                || binding.node_generation != lease.node_generation
                || binding.node_lease_id != lease.lease_id
                || binding.phase != BindingPhase::Bound
            {
                continue;
            }
            let wl_k = scheduled_workload_key(&tenant, &binding.namespace, &binding.workload_id)?;
            let wl_kv = match self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::Range {
                        key: wl_k,
                        range_end: RangeEnd::Exact,
                        revision: 0,
                        limit: Some(1),
                        keys_only: false,
                        count_only: false,
                    },
                    wall_secs(),
                )
                .await?
            {
                ClusterReply::Range { kvs, .. } => kvs.into_iter().next(),
                _ => None,
            };
            let Some(wl_kv) = wl_kv else {
                continue;
            };
            let Ok(spec_rec) = decode_record::<ScheduledWorkloadSpec>(&wl_kv) else {
                continue;
            };
            // Only execute scheduled workloads that declare a runnable task specification.
            if !spec_rec.labels.contains_key(crate::LABEL_ENTRYPOINT)
                || !spec_rec.labels.contains_key(crate::LABEL_OUTPUT_REPO)
            {
                continue;
            }
            let synth_wl = WorkloadRecord {
                workload_id: spec_rec.workload_id.clone(),
                image_ref: spec_rec.image_ref.clone(),
                input_snapshot_ref: spec_rec.labels.get("os.task/input_ref").cloned(),
                desired_state: "pending".into(),
                current_attempt: binding.schedule_generation,
                labels: spec_rec.labels.clone(),
                created_at: spec_rec.created_at,
            };
            let task_spec = match TaskSpec::from_workload_record(&synth_wl) {
                Ok(ts) => ts,
                Err(_) => continue,
            };

            // Atomically transition `Bound -> Running` fenced by node lease & binding mod_revision.
            let bind_k = workload_binding_key(&tenant, &binding.namespace, &binding.workload_id)?;
            let node_k = node_key(&tenant, &self.config.node_id)?;
            let mut running = binding.clone();
            running.phase = BindingPhase::Running;
            running.ready = true;
            running.updated_at = wall_secs();

            let start_reply = self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::Txn {
                        compare: vec![
                            Compare {
                                key: node_k.clone(),
                                op: CompareOp::Equal,
                                target: CompareTarget::Lease(lease.lease_id),
                            },
                            Compare {
                                key: bind_k.clone(),
                                op: CompareOp::Equal,
                                target: CompareTarget::ModRevision(kv.mod_revision),
                            },
                        ],
                        success: vec![TxnOp::Put {
                            key: bind_k.clone(),
                            value_b64: encode_record(&running)?,
                            lease_id: 0,
                            prev_kv: false,
                        }],
                        failure: vec![],
                    },
                    wall_secs(),
                )
                .await?;
            let ClusterReply::Txn {
                revision: running_mod_rev,
                succeeded: true,
                ..
            } = start_reply
            else {
                continue;
            };

            let req = SandboxRunRequest {
                workload_id: binding.workload_id.clone(),
                attempt_generation: binding.schedule_generation,
                node_id: self.config.node_id.clone(),
                node_generation: lease.node_generation,
                spec: task_spec,
            };
            let outcome = match runner.run_attempt(&req).await {
                Ok(out) => out,
                Err(err) => {
                    runner
                        .cleanup_attempt(&req.workload_id, req.attempt_generation)
                        .await;
                    let mut failed_b = running.clone();
                    failed_b.phase = BindingPhase::Failed;
                    failed_b.ready = false;
                    failed_b.updated_at = wall_secs();
                    if let Ok(val) = encode_record(&failed_b) {
                        let _ = self
                            .store
                            .rpc(
                                &self.grant,
                                ClusterCall::Txn {
                                    compare: vec![
                                        Compare {
                                            key: node_k,
                                            op: CompareOp::Equal,
                                            target: CompareTarget::Lease(lease.lease_id),
                                        },
                                        Compare {
                                            key: bind_k.clone(),
                                            op: CompareOp::Equal,
                                            target: CompareTarget::ModRevision(running_mod_rev),
                                        },
                                    ],
                                    success: vec![TxnOp::Put {
                                        key: bind_k,
                                        value_b64: val,
                                        lease_id: 0,
                                        prev_kv: false,
                                    }],
                                    failure: vec![],
                                },
                                wall_secs(),
                            )
                            .await;
                    }
                    return Ok(Some(AttemptExecutionReport::AbortedBeforePublish {
                        workload_id: req.workload_id,
                        attempt_generation: req.attempt_generation,
                        errno: err.errno,
                    }));
                }
            };

            let staged = match stager.stage_output(&req, &outcome).await {
                Ok(st) => st,
                Err(err) => {
                    runner
                        .cleanup_attempt(&req.workload_id, req.attempt_generation)
                        .await;
                    return Ok(Some(AttemptExecutionReport::AbortedBeforePublish {
                        workload_id: req.workload_id,
                        attempt_generation: req.attempt_generation,
                        errno: err.errno,
                    }));
                }
            };

            if let Some(dl) = latest_deadline_ms() {
                self.update_self_fence_deadline_ms(dl);
            }
            if self.is_self_fenced(mono_ms()) {
                if let Some(ref st) = staged {
                    stager.cleanup_staged(&req, st).await;
                }
                runner
                    .cleanup_attempt(&req.workload_id, req.attempt_generation)
                    .await;
                return Ok(Some(AttemptExecutionReport::Rejected {
                    workload_id: req.workload_id,
                    attempt_generation: req.attempt_generation,
                    failure: FencedPublishFailure::NodeFenced,
                }));
            }

            let mut terminal = running;
            terminal.phase = if outcome.exit_code == 0 {
                BindingPhase::Succeeded
            } else {
                BindingPhase::Failed
            };
            terminal.ready = false;
            terminal.updated_at = wall_secs();

            let commit_reply = self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::Txn {
                        compare: vec![
                            Compare {
                                key: node_k,
                                op: CompareOp::Equal,
                                target: CompareTarget::Lease(lease.lease_id),
                            },
                            Compare {
                                key: bind_k.clone(),
                                op: CompareOp::Equal,
                                target: CompareTarget::ModRevision(running_mod_rev),
                            },
                        ],
                        success: vec![TxnOp::Put {
                            key: bind_k,
                            value_b64: encode_record(&terminal)?,
                            lease_id: 0,
                            prev_kv: false,
                        }],
                        failure: vec![],
                    },
                    wall_secs(),
                )
                .await?;

            match commit_reply {
                ClusterReply::Txn {
                    revision,
                    succeeded: true,
                    ..
                } => {
                    let output_ref = if let Some(ref st) = staged {
                        match stager.promote_staged(&req, st).await {
                            Ok(r) => Some(r),
                            Err(_) => Some(st.output_ref.clone()),
                        }
                    } else {
                        None
                    };
                    runner
                        .cleanup_attempt(&req.workload_id, req.attempt_generation)
                        .await;
                    self.completed_attempts = self.completed_attempts.saturating_add(1);
                    return Ok(Some(AttemptExecutionReport::Published {
                        workload_id: req.workload_id,
                        attempt_generation: req.attempt_generation,
                        revision,
                        exit_code: outcome.exit_code,
                        output_ref,
                    }));
                }
                ClusterReply::Txn {
                    succeeded: false, ..
                } => {
                    if let Some(ref st) = staged {
                        stager.cleanup_staged(&req, st).await;
                    }
                    runner
                        .cleanup_attempt(&req.workload_id, req.attempt_generation)
                        .await;
                    return Ok(Some(AttemptExecutionReport::Rejected {
                        workload_id: req.workload_id,
                        attempt_generation: req.attempt_generation,
                        failure: FencedPublishFailure::AttemptStale,
                    }));
                }
                _ => {
                    if let Some(ref st) = staged {
                        stager.cleanup_staged(&req, st).await;
                    }
                    runner
                        .cleanup_attempt(&req.workload_id, req.attempt_generation)
                        .await;
                    return Err(ClusterError::new(Errno::EIO));
                }
            }
        }
        Ok(None)
    }

    async fn finish_promotion<T: ArtifactStager>(
        &self,
        stager: &T,
        pending: &PendingPromotion,
        revision: u64,
        now: u64,
        from_outbox: bool,
    ) -> Result<String, ClusterError> {
        let promo_res = if from_outbox {
            stager
                .promote_outbox(&pending.request, &pending.artifact, &pending.operation_id)
                .await
        } else {
            stager
                .promote_staged(&pending.request, &pending.artifact)
                .await
        };
        let output = match promo_res {
            Ok(out) => out,
            Err(err) => {
                let mut failed = pending.clone();
                failed.attempts = failed.attempts.saturating_add(1);
                failed.next_retry_at = now.saturating_add(promotion_backoff_secs(failed.attempts));
                failed.claimed_by = None;
                failed.claim_until = 0;
                failed.last_error = Some(err.to_string());
                let key = pending_key(&self.grant.tenant, &pending.request);
                if let Ok(value_b64) = encode_record(&failed) {
                    let _ = self
                        .store
                        .rpc(
                            &self.grant,
                            ClusterCall::Txn {
                                compare: vec![Compare {
                                    key: key.clone(),
                                    op: CompareOp::Equal,
                                    target: CompareTarget::ModRevision(revision),
                                }],
                                success: vec![TxnOp::Put {
                                    key,
                                    value_b64,
                                    lease_id: 0,
                                    prev_kv: false,
                                }],
                                failure: vec![],
                            },
                            now,
                        )
                        .await;
                }
                return Err(err);
            }
        };
        let key = pending_key(&self.grant.tenant, &pending.request);
        let reply = self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: vec![Compare {
                        key: key.clone(),
                        op: CompareOp::Equal,
                        target: CompareTarget::ModRevision(revision),
                    }],
                    success: vec![TxnOp::DeleteRange {
                        key,
                        range_end: RangeEnd::Exact,
                        prev_kv: false,
                    }],
                    failure: vec![exact(pending_key(&self.grant.tenant, &pending.request))],
                },
                now,
            )
            .await?;
        match reply {
            ClusterReply::Txn {
                succeeded: true, ..
            } => {}
            ClusterReply::Txn { responses, .. }
                if matches!(responses.first(), Some(TxnOpReply::Range { kvs, .. }) if kvs.is_empty()) =>
                {}
            _ => {
                return Err(ClusterError::because(
                    Errno::EIO,
                    "promotion outbox generation changed",
                ));
            }
        }
        Ok(output)
    }

    /// Claim and retry eligible outbox promotion entries independently with per-entry backoff.
    /// Individual promotion errors update that entry's backoff without halting sibling entries
    /// or blocking workload scheduling.
    pub async fn retry_pending_promotions<T: ArtifactStager>(
        &self,
        stager: &T,
        now: u64,
    ) -> Result<PromotionRetrySummary, ClusterError> {
        let prefix = format!("/t/{}/outbox/promotions/", self.grant.tenant);
        let (_, rows) =
            os_cluster_state::range::scan_prefix(&self.store, &self.grant, &prefix, 256, now)
                .await?;
        let claim_lease = (self.config.lease_ttl_secs / 2).clamp(5, 30);
        let mut summary = PromotionRetrySummary::default();
        for kv in rows {
            let Ok(pending) = decode_record::<PendingPromotion>(&kv) else {
                summary.failed = summary.failed.saturating_add(1);
                continue;
            };
            if pending_key(&self.grant.tenant, &pending.request) != kv.key {
                summary.failed = summary.failed.saturating_add(1);
                continue;
            }
            if pending.next_retry_at > now {
                summary.deferred = summary.deferred.saturating_add(1);
                continue;
            }
            if pending.claim_until > now
                && pending.claimed_by.as_deref() != Some(self.config.node_id.as_str())
            {
                summary.deferred = summary.deferred.saturating_add(1);
                continue;
            }
            // CAS-claim this outbox entry before running promotion so concurrent nodes do not race.
            let mut claimed = pending;
            claimed.claimed_by = Some(self.config.node_id.clone());
            claimed.claim_until = now.saturating_add(claim_lease);
            let Ok(value_b64) = encode_record(&claimed) else {
                summary.failed = summary.failed.saturating_add(1);
                continue;
            };
            let claim_reply = self
                .store
                .rpc(
                    &self.grant,
                    ClusterCall::Txn {
                        compare: vec![Compare {
                            key: kv.key.clone(),
                            op: CompareOp::Equal,
                            target: CompareTarget::ModRevision(kv.mod_revision),
                        }],
                        success: vec![TxnOp::Put {
                            key: kv.key.clone(),
                            value_b64,
                            lease_id: 0,
                            prev_kv: false,
                        }],
                        failure: vec![],
                    },
                    now,
                )
                .await;
            let claimed_rev = match claim_reply {
                Ok(ClusterReply::Txn {
                    succeeded: true,
                    revision,
                    ..
                }) => revision,
                Ok(ClusterReply::Txn {
                    succeeded: false, ..
                }) => {
                    summary.deferred = summary.deferred.saturating_add(1);
                    continue;
                }
                Ok(_) | Err(_) => {
                    summary.failed = summary.failed.saturating_add(1);
                    continue;
                }
            };
            match self
                .finish_promotion(stager, &claimed, claimed_rev, now, true)
                .await
            {
                Ok(_) => summary.promoted = summary.promoted.saturating_add(1),
                Err(_) => summary.failed = summary.failed.saturating_add(1),
            }
        }
        Ok(summary)
    }

    /// Compete atomically with an in-flight publish for the same durable operation ID.
    /// A plain read of an absent result cannot rule out the original request arriving later.
    async fn reconcile_publish<T: ArtifactStager>(
        &self,
        req: &SandboxRunRequest,
        claim_revision: u64,
        staged: Option<&StagedArtifact>,
        stager: &T,
        now: u64,
    ) -> Result<Option<u64>, ClusterError> {
        let tenant = &self.grant.tenant;
        let id = operation_id(req, claim_revision);
        let key = outbox_key(tenant, &id)?;
        let result = result_key(tenant, &req.workload_id)?;
        let aborted = OutboxRecord {
            outbox_id: id.clone(),
            workload_id: req.workload_id.clone(),
            attempt_generation: req.attempt_generation,
            created_at: now,
            kind: "publish_aborted".into(),
        };
        let reply = self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: vec![Compare {
                        key: key.clone(),
                        op: CompareOp::Equal,
                        target: CompareTarget::Version(0),
                    }],
                    success: vec![
                        TxnOp::Put {
                            key: key.clone(),
                            value_b64: encode_record(&aborted)?,
                            lease_id: 0,
                            prev_kv: false,
                        },
                        exact(result.clone()),
                    ],
                    failure: vec![exact(key), exact(result)],
                },
                now,
            )
            .await?;
        let ClusterReply::Txn {
            succeeded,
            responses,
            ..
        } = reply
        else {
            return Err(ClusterError::new(Errno::EIO));
        };
        let Some(TxnOpReply::Range { kvs: results, .. }) = responses.get(1) else {
            return Err(ClusterError::new(Errno::EIO));
        };
        if !succeeded {
            let Some(TxnOpReply::Range { kvs, .. }) = responses.first() else {
                return Err(ClusterError::new(Errno::EIO));
            };
            let operation: OutboxRecord =
                decode_record(kvs.first().ok_or_else(|| ClusterError::new(Errno::EIO))?)?;
            if operation.workload_id != req.workload_id
                || operation.attempt_generation != req.attempt_generation
                || operation.outbox_id != id
            {
                return Err(ClusterError::because(
                    Errno::EIO,
                    "conflicting publish operation identity",
                ));
            }
            if operation.kind == "result_published" {
                let kv = results
                    .first()
                    .ok_or_else(|| ClusterError::new(Errno::EIO))?;
                let r: ResultRecord = decode_record(kv)?;
                if r.node_id != req.node_id
                    || r.node_generation != req.node_generation
                    || r.attempt_generation != req.attempt_generation
                    || r.output_ref.as_ref() != staged.map(|a| &a.output_ref)
                {
                    return Err(ClusterError::because(
                        Errno::ESTALE,
                        "published result belongs to another operation",
                    ));
                }
                return Ok(Some(kv.mod_revision));
            }
            if operation.kind != "publish_aborted" {
                return Err(ClusterError::new(Errno::EIO));
            }
        }
        if let Some(artifact) = staged {
            // Pending promotions are created atomically with durable results. A digest may
            // also be referenced by a different workload in this tenant.
            let (_, rows) = os_cluster_state::range::scan_prefix(
                &self.store,
                &self.grant,
                &format!("/t/{tenant}/results/"),
                256,
                now,
            )
            .await?;
            for kv in rows {
                if decode_record::<ResultRecord>(&kv)?.output_ref.as_ref()
                    == Some(&artifact.output_ref)
                {
                    return Ok(None);
                }
            }
            let (_, pending) = os_cluster_state::range::scan_prefix(
                &self.store,
                &self.grant,
                &format!("/t/{tenant}/outbox/promotions/"),
                256,
                now,
            )
            .await?;
            for kv in pending {
                if decode_record::<PendingPromotion>(&kv)?.artifact.output_ref
                    == artifact.output_ref
                {
                    return Ok(None);
                }
            }
            stager.cleanup_staged(req, artifact).await;
        }
        Ok(None)
    }

    /// Scan `/t/<tenant>/workloads/` and atomically claim one pending workload or reclaim one
    /// running workload whose attempt was relinquished or whose prior node lease has expired/rotated.
    pub async fn try_claim_next(
        &self,
        now_secs: u64,
        now_mono_ms: u64,
    ) -> Result<Option<ClaimedAttempt>, ClusterError> {
        if self.draining || self.is_self_fenced(now_mono_ms) {
            return Ok(None);
        }
        let Some(lease) = self.lease.as_ref() else {
            return Ok(None);
        };
        let tenant = &self.grant.tenant;
        let wl_prefix = format!("/t/{tenant}/workloads/");
        let (_, kvs) = os_cluster_state::range::scan_prefix(
            &self.store,
            &self.grant,
            &wl_prefix,
            256,
            now_secs,
        )
        .await?;

        let mut canceled_ids = std::collections::BTreeSet::new();
        for kv in &kvs {
            if let Some(rest) = kv.key.strip_prefix(&wl_prefix)
                && let Some(wid) = rest.strip_suffix("/canceled")
            {
                canceled_ids.insert(wid.to_string());
            }
        }

        for kv in &kvs {
            let Some(rel) = kv.key.strip_prefix(&wl_prefix) else {
                continue;
            };
            if rel.contains('/') || canceled_ids.contains(rel) {
                continue;
            }
            let Ok(wl) = decode_record::<WorkloadRecord>(kv) else {
                continue;
            };
            let Ok(spec) = TaskSpec::from_workload_record(&wl) else {
                continue;
            };
            if !matches_node(&spec, &self.meta) {
                continue;
            }
            if wl.desired_state == "pending" && wl.current_attempt == 0 {
                let mut updated = wl.clone();
                updated.desired_state = "running".into();
                updated.current_attempt = 1;
                let attempt = AttemptRecord {
                    workload_id: wl.workload_id.clone(),
                    attempt_generation: 1,
                    node_id: self.config.node_id.clone(),
                    node_generation: lease.node_generation,
                    node_lease_id: lease.lease_id,
                    state: "claimed".into(),
                    claimed_at: now_secs,
                    finished_at: None,
                };
                let txn = build_claim_attempt_txn(
                    tenant,
                    kv.mod_revision,
                    lease.node_mod_revision,
                    lease.lease_id,
                    &updated,
                    &attempt,
                )?;
                if let ClusterReply::Txn {
                    revision,
                    succeeded: true,
                    ..
                } = self.store.rpc(&self.grant, txn, now_secs).await?
                {
                    return Ok(Some(ClaimedAttempt {
                        spec,
                        workload: updated,
                        attempt,
                        workload_mod_revision: revision,
                        attempt_mod_revision: revision,
                        node_mod_revision: lease.node_mod_revision,
                        node_lease_id: lease.lease_id,
                    }));
                }
            } else if wl.desired_state == "running" && wl.current_attempt >= 1 {
                // Skip if already published.
                let res_k = result_key(tenant, &wl.workload_id)?;
                if let Ok(ClusterReply::Range { kvs: rkvs, .. }) = self
                    .store
                    .rpc(
                        &self.grant,
                        ClusterCall::Range {
                            key: res_k,
                            range_end: RangeEnd::Exact,
                            revision: 0,
                            limit: Some(1),
                            keys_only: true,
                            count_only: false,
                        },
                        now_secs,
                    )
                    .await
                    && !rkvs.is_empty()
                {
                    continue;
                }
                let prev_att_k = attempt_key(tenant, &wl.workload_id, wl.current_attempt)?;
                let prev_att_kv = match self
                    .store
                    .rpc(
                        &self.grant,
                        ClusterCall::Range {
                            key: prev_att_k,
                            range_end: RangeEnd::Exact,
                            revision: 0,
                            limit: Some(1),
                            keys_only: false,
                            count_only: false,
                        },
                        now_secs,
                    )
                    .await?
                {
                    ClusterReply::Range { kvs: akvs, .. } => akvs.into_iter().next(),
                    _ => None,
                };
                let Some(prev_att_kv) = prev_att_kv else {
                    continue;
                };
                let Ok(prev_attempt) = decode_record::<AttemptRecord>(&prev_att_kv) else {
                    continue;
                };
                if !matches!(
                    prev_attempt.state.as_str(),
                    "claimed" | "running" | "aborted"
                ) {
                    continue;
                }
                if prev_attempt.state != "aborted" {
                    // Check whether prior node's lease expired or rotated before sending reclaim Txn.
                    let prev_node_k = node_key(tenant, &prev_attempt.node_id)?;
                    let prev_node_alive_same_lease = match self
                        .store
                        .rpc(
                            &self.grant,
                            ClusterCall::Range {
                                key: prev_node_k,
                                range_end: RangeEnd::Exact,
                                revision: 0,
                                limit: Some(1),
                                keys_only: true,
                                count_only: false,
                            },
                            now_secs,
                        )
                        .await?
                    {
                        ClusterReply::Range { kvs: nkvs, .. } => nkvs
                            .first()
                            .is_some_and(|nkv| nkv.lease_id == prev_attempt.node_lease_id),
                        _ => true,
                    };
                    if prev_node_alive_same_lease {
                        continue;
                    }
                }
                let next_gen = wl.current_attempt.saturating_add(1);
                let mut updated = wl.clone();
                updated.desired_state = "running".into();
                updated.current_attempt = next_gen;
                let new_attempt = AttemptRecord {
                    workload_id: wl.workload_id.clone(),
                    attempt_generation: next_gen,
                    node_id: self.config.node_id.clone(),
                    node_generation: lease.node_generation,
                    node_lease_id: lease.lease_id,
                    state: "claimed".into(),
                    claimed_at: now_secs,
                    finished_at: None,
                };
                let txn = build_reclaim_attempt_txn(
                    tenant,
                    kv.mod_revision,
                    prev_att_kv.mod_revision,
                    lease.node_mod_revision,
                    lease.lease_id,
                    &prev_attempt,
                    &updated,
                    &new_attempt,
                )?;
                if let ClusterReply::Txn {
                    revision,
                    succeeded: true,
                    ..
                } = self.store.rpc(&self.grant, txn, now_secs).await?
                {
                    return Ok(Some(ClaimedAttempt {
                        spec,
                        workload: updated,
                        attempt: new_attempt,
                        workload_mod_revision: revision,
                        attempt_mod_revision: revision,
                        node_mod_revision: lease.node_mod_revision,
                        node_lease_id: lease.lease_id,
                    }));
                }
            }
        }
        Ok(None)
    }

    /// Execute an already-claimed attempt, stage its output, commit behind the 5-way fence,
    /// and guarantee staged + local cleanup on `ESTALE`/`ECANCELED`/`EEXIST`.
    pub async fn execute_claimed<R: SandboxRunner, T: ArtifactStager>(
        &mut self,
        claimed: ClaimedAttempt,
        runner: &R,
        stager: &T,
        now_secs: u64,
        now_mono_ms: u64,
    ) -> Result<AttemptExecutionReport, ClusterError> {
        self.execute_claimed_live(
            claimed,
            runner,
            stager,
            || now_secs,
            || now_mono_ms,
            || None,
        )
        .await
    }

    async fn abort_claim(
        &self,
        claimed: &ClaimedAttempt,
        errno: Errno,
        now: u64,
        workload_canceled: bool,
    ) -> Result<AttemptExecutionReport, ClusterError> {
        let txn = build_abort_attempt_txn(
            &self.grant.tenant,
            claimed.workload_mod_revision,
            claimed.attempt_mod_revision,
            &claimed.attempt,
            now,
            workload_canceled,
        )?;
        let ClusterReply::Txn { succeeded, .. } = self.store.rpc(&self.grant, txn, now).await?
        else {
            return Err(ClusterError::new(Errno::EIO));
        };
        let workload_id = claimed.attempt.workload_id.clone();
        let attempt_generation = claimed.attempt.attempt_generation;
        if succeeded {
            Ok(AttemptExecutionReport::AbortedBeforePublish {
                workload_id,
                attempt_generation,
                errno,
            })
        } else {
            Ok(AttemptExecutionReport::Rejected {
                workload_id,
                attempt_generation,
                failure: FencedPublishFailure::AttemptStale,
            })
        }
    }

    /// Execute an already-claimed attempt using live wall/monotonic clocks and an optional live
    /// self-fence deadline reader sampled AFTER `run_attempt` finishes (before staging/publish).
    pub async fn execute_claimed_live<R, T, FWall, FMono, FDeadline>(
        &mut self,
        claimed: ClaimedAttempt,
        runner: &R,
        stager: &T,
        wall_secs: FWall,
        mono_ms: FMono,
        latest_deadline_ms: FDeadline,
    ) -> Result<AttemptExecutionReport, ClusterError>
    where
        R: SandboxRunner,
        T: ArtifactStager,
        FWall: Fn() -> u64,
        FMono: Fn() -> u64,
        FDeadline: Fn() -> Option<u64>,
    {
        let req = SandboxRunRequest {
            workload_id: claimed.attempt.workload_id.clone(),
            attempt_generation: claimed.attempt.attempt_generation,
            node_id: claimed.attempt.node_id.clone(),
            node_generation: claimed.attempt.node_generation,
            spec: claimed.spec.clone(),
        };

        let outcome = match runner.run_attempt(&req).await {
            Ok(out) => out,
            Err(err) => {
                runner
                    .cleanup_attempt(&req.workload_id, req.attempt_generation)
                    .await;
                return self
                    .abort_claim(&claimed, err.errno, wall_secs(), false)
                    .await;
            }
        };

        // Sync latest keepalive deadline and sample fresh clocks AFTER execution before staging!
        if let Some(dl) = latest_deadline_ms() {
            self.update_self_fence_deadline_ms(dl);
        }
        let post_mono_ms = mono_ms();
        let post_wall_secs = wall_secs();

        // Re-check self-fence & cancellation before staging/committing.
        if self.is_self_fenced(post_mono_ms) {
            runner
                .cleanup_attempt(&req.workload_id, req.attempt_generation)
                .await;
            return self
                .abort_claim(&claimed, Errno::ESTALE, wall_secs(), false)
                .await;
        }
        let cancel_k = workload_canceled_key(&self.grant.tenant, &req.workload_id)?;
        if let Ok(ClusterReply::Range { kvs, .. }) = self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Range {
                    key: cancel_k,
                    range_end: RangeEnd::Exact,
                    revision: 0,
                    limit: Some(1),
                    keys_only: true,
                    count_only: false,
                },
                post_wall_secs,
            )
            .await
            && !kvs.is_empty()
        {
            runner
                .cleanup_attempt(&req.workload_id, req.attempt_generation)
                .await;
            return self
                .abort_claim(&claimed, Errno::ECANCELED, wall_secs(), true)
                .await;
        }

        let staged = if outcome.exit_code == 0 {
            match stager.stage_output(&req, &outcome).await {
                Ok(s) => s,
                Err(err) => {
                    runner
                        .cleanup_attempt(&req.workload_id, req.attempt_generation)
                        .await;
                    return self
                        .abort_claim(&claimed, err.errno, wall_secs(), false)
                        .await;
                }
            }
        } else {
            None
        };

        // Re-sample wall/mono after staging so publish timestamps and self-fence stay fresh.
        if let Some(dl) = latest_deadline_ms() {
            self.update_self_fence_deadline_ms(dl);
        }
        let pub_wall_secs = wall_secs();
        if self.is_self_fenced(mono_ms()) {
            let reconciled = self
                .reconcile_publish(
                    &req,
                    claimed.attempt_mod_revision,
                    staged.as_ref(),
                    stager,
                    pub_wall_secs,
                )
                .await;
            runner
                .cleanup_attempt(&req.workload_id, req.attempt_generation)
                .await;
            reconciled?;
            return self
                .abort_claim(&claimed, Errno::ESTALE, wall_secs(), false)
                .await;
        }

        let result = async {
            let terminal_state = if outcome.exit_code == 0 {
                "succeeded"
            } else {
                "failed"
            };
            let mut finished_wl = claimed.workload.clone();
            finished_wl.desired_state = terminal_state.into();
            let mut finished_att = claimed.attempt.clone();
            finished_att.state = terminal_state.into();
            finished_att.finished_at = Some(pub_wall_secs);

            let result_rec = ResultRecord {
                workload_id: req.workload_id.clone(),
                attempt_generation: req.attempt_generation,
                node_id: req.node_id.clone(),
                node_generation: req.node_generation,
                exit_code: outcome.exit_code,
                output_ref: staged.as_ref().map(|s| s.output_ref.clone()),
                summary: outcome
                    .summary
                    .as_ref()
                    .map(|s| s.chars().take(1024).collect()),
                published_at: pub_wall_secs,
            };
            let outbox = OutboxRecord {
                outbox_id: operation_id(&req, claimed.attempt_mod_revision),
                workload_id: req.workload_id.clone(),
                attempt_generation: req.attempt_generation,
                kind: "result_published".into(),
                created_at: pub_wall_secs,
            };

            let mut pub_call = build_publish_result_txn(
                &self.grant.tenant,
                claimed.workload_mod_revision,
                claimed.node_mod_revision,
                claimed.node_lease_id,
                claimed.attempt_mod_revision,
                &finished_wl,
                &finished_att,
                &result_rec,
                Some(&outbox),
            )?;
            let pending = staged.as_ref().map(|artifact| PendingPromotion {
                request: req.clone(),
                artifact: artifact.clone(),
                operation_id: outbox.outbox_id.clone(),
                attempts: 0,
                next_retry_at: 0,
                claimed_by: None,
                claim_until: 0,
                last_error: None,
            });
            if let ClusterCall::Txn {
                compare, success, ..
            } = &mut pub_call
            {
                compare.push(Compare {
                    key: outbox_key(&self.grant.tenant, &outbox.outbox_id)?,
                    op: CompareOp::Equal,
                    target: CompareTarget::Version(0),
                });
                if let Some(p) = &pending {
                    success.push(TxnOp::Put {
                        key: pending_key(&self.grant.tenant, &req),
                        value_b64: encode_record(p)?,
                        lease_id: 0,
                        prev_kv: false,
                    });
                }
            }
            let publish = self
                .store
                .rpc(&self.grant, pub_call, pub_wall_secs)
                .await
                .and_then(|reply| {
                    classify_fenced_publish_result(
                        &reply,
                        claimed.workload_mod_revision,
                        claimed.node_mod_revision,
                        claimed.node_lease_id,
                        claimed.attempt_mod_revision,
                    )
                });
            let classified = match publish {
                Ok(ok @ FencedPublishOutcome::Published { .. }) => ok,
                other => match self
                    .reconcile_publish(
                        &req,
                        claimed.attempt_mod_revision,
                        staged.as_ref(),
                        stager,
                        pub_wall_secs,
                    )
                    .await?
                {
                    Some(revision) => FencedPublishOutcome::Published { revision },
                    None => other?,
                },
            };
            match classified {
                FencedPublishOutcome::Published { revision } => {
                    let final_ref = match pending {
                        Some(p) => Some(
                            self.finish_promotion(stager, &p, revision, pub_wall_secs, false)
                                .await?,
                        ),
                        None => None,
                    };
                    self.completed_attempts = self.completed_attempts.saturating_add(1);
                    Ok(AttemptExecutionReport::Published {
                        workload_id: req.workload_id.clone(),
                        attempt_generation: req.attempt_generation,
                        revision,
                        exit_code: outcome.exit_code,
                        output_ref: final_ref,
                    })
                }
                FencedPublishOutcome::Rejected(FencedPublishFailure::Canceled) => {
                    self.abort_claim(&claimed, Errno::ECANCELED, pub_wall_secs, true)
                        .await?;
                    Ok(AttemptExecutionReport::Rejected {
                        workload_id: req.workload_id.clone(),
                        attempt_generation: req.attempt_generation,
                        failure: FencedPublishFailure::Canceled,
                    })
                }
                FencedPublishOutcome::Rejected(failure) => Ok(AttemptExecutionReport::Rejected {
                    workload_id: req.workload_id.clone(),
                    attempt_generation: req.attempt_generation,
                    failure,
                }),
            }
        }
        .await;
        runner
            .cleanup_attempt(&req.workload_id, req.attempt_generation)
            .await;
        result
    }
}

/// Snapshot of a successfully claimed attempt ready for execution and fenced publication.
#[derive(Clone, Debug)]
pub struct ClaimedAttempt {
    pub spec: TaskSpec,
    pub workload: WorkloadRecord,
    pub attempt: AttemptRecord,
    pub workload_mod_revision: u64,
    pub attempt_mod_revision: u64,
    pub node_mod_revision: u64,
    pub node_lease_id: u64,
}
