//! Multi-node workload scheduler, deterministic fail-closed placement solver, CAS-fenced
//! node capacity accounting, dead-node / `NoExecute` eviction, and reconcile controller.
//!
//! All state lives under tenant-prefixed `/t/<tenant>/...` keys in `ClusterState`:
//! - `/t/<tenant>/scheduler/workloads/<namespace>/<workload_id>`
//! - `/t/<tenant>/scheduler/bindings/<namespace>/<workload_id>`
//! - `/t/<tenant>/scheduler/nodes/<node_id>`
//!
//! Zero cross-tenant leakage or `uid == 0` bypass: every read, write, placement, eviction,
//! and status report is strictly scoped to `grant.tenant` (and optional `org_id`/`namespace_id`).

use crate::fencing::{
    build_register_node_txn, decode_record, encode_record, node_key, node_meta_key,
};
use crate::range::{scan_prefix, scan_prefix_at};
use crate::{
    ClusterCall, ClusterError, ClusterGrant, ClusterReply, ClusterStore, Compare, CompareOp,
    CompareTarget, KeyValue, NodeCapacity, NodeMetaRecord, NodeRecord, NodeTaint, PodAntiAffinity,
    RangeEnd, ResourceRequests, TaintEffect, Toleration, TopologySpreadConstraint, TxnOp,
    valid_tenant_name,
};
use abi::Errno;
use abi::auth_v2::valid_cluster_record_id;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Synthetic topology label keys automatically projected from `NodeMetaRecord`.
pub const TOPOLOGY_KEY_REGION: &str = "topology.os.dev/region";
pub const TOPOLOGY_KEY_ZONE: &str = "topology.os.dev/zone";
pub const TOPOLOGY_KEY_HOSTNAME: &str = "kubernetes.io/hostname";
pub const LABEL_NODE_HOST_KIND: &str = "os.node/host_kind";
/// Durable label in `NodeMetaRecord.labels` preserving monotonic `node_generation` across lease expiry.
pub const NODE_META_LAST_GEN_LABEL: &str = "os.node/last_generation";

/// Default heartbeat expiry window used by [`SchedulerController`].
pub const DEFAULT_HEARTBEAT_TIMEOUT_SECS: u64 = 30;
/// Maximum CAS conflict retries when binding a single workload.
pub const MAX_BIND_CAS_RETRIES: usize = 8;

/// Validate an RFC 1123 DNS label (lowercase ASCII `[a-z0-9-]`, `1..=63`, no leading/trailing `-`).
pub fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn check_tenant_ns_id(tenant: &str, namespace: &str, id: &str) -> Result<(), ClusterError> {
    if !valid_tenant_name(tenant) || !valid_dns_label(namespace) || !valid_cluster_record_id(id) {
        return Err(ClusterError::because(
            Errno::EINVAL,
            "invalid tenant, namespace, or workload identifier",
        ));
    }
    Ok(())
}

pub fn scheduled_workload_key(
    tenant: &str,
    namespace: &str,
    workload_id: &str,
) -> Result<String, ClusterError> {
    check_tenant_ns_id(tenant, namespace, workload_id)?;
    Ok(format!(
        "/t/{tenant}/scheduler/workloads/{namespace}/{workload_id}"
    ))
}

pub fn scheduled_workload_canceled_key(
    tenant: &str,
    namespace: &str,
    workload_id: &str,
) -> Result<String, ClusterError> {
    check_tenant_ns_id(tenant, namespace, workload_id)?;
    Ok(format!(
        "/t/{tenant}/scheduler/workloads/{namespace}/{workload_id}/canceled"
    ))
}

pub fn scheduler_epoch_key(tenant: &str) -> Result<String, ClusterError> {
    if !valid_tenant_name(tenant) {
        return Err(ClusterError::because(Errno::EINVAL, "invalid tenant"));
    }
    Ok(format!("/t/{tenant}/scheduler/epoch"))
}

pub fn workload_binding_key(
    tenant: &str,
    namespace: &str,
    workload_id: &str,
) -> Result<String, ClusterError> {
    check_tenant_ns_id(tenant, namespace, workload_id)?;
    Ok(format!(
        "/t/{tenant}/scheduler/bindings/{namespace}/{workload_id}"
    ))
}

pub fn node_allocation_key(tenant: &str, node_id: &str) -> Result<String, ClusterError> {
    if !valid_tenant_name(tenant) || !valid_cluster_record_id(node_id) {
        return Err(ClusterError::because(
            Errno::EINVAL,
            "invalid tenant or node identifier",
        ));
    }
    Ok(format!("/t/{tenant}/scheduler/nodes/{node_id}"))
}

fn binding_map_key(namespace: &str, workload_id: &str) -> String {
    format!("{namespace}/{workload_id}")
}

/// Validate tenant/org/namespace isolation against the authenticated [`ClusterGrant`].
/// Never grants cross-tenant bypass even when `grant.admin == true`.
pub fn check_grant_scope(
    grant: &ClusterGrant,
    tenant: &str,
    namespace: &str,
    org_id: Option<&str>,
) -> Result<(), ClusterError> {
    if !valid_tenant_name(&grant.tenant) || tenant != grant.tenant {
        return Err(ClusterError::because(
            Errno::EACCES,
            "cross-tenant scheduler access denied",
        ));
    }
    if let Some(ref pinned_org) = grant.scope.org_id
        && org_id != Some(pinned_org.as_str())
    {
        return Err(ClusterError::because(
            Errno::EACCES,
            "workload org_id does not match credential org_id",
        ));
    }
    if let Some(ref pinned_ns) = grant.scope.namespace_id {
        let matches_ns = pinned_ns == namespace
            || pinned_ns
                .rsplit_once(':')
                .is_some_and(|(_, suffix)| suffix == namespace);
        if !matches_ns {
            return Err(ClusterError::because(
                Errno::EACCES,
                "workload namespace does not match credential namespace_id",
            ));
        }
    }
    Ok(())
}

/// Declarative multi-node schedulable workload specification stored at
/// `/t/<tenant>/scheduler/workloads/<namespace>/<workload_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledWorkloadSpec {
    pub tenant: String,
    pub namespace: String,
    pub workload_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub image_ref: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub requests: ResourceRequests,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_selector: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tolerations: Vec<Toleration>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anti_affinity: Vec<PodAntiAffinity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub topology_spread: Vec<TopologySpreadConstraint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    pub desired_state: String,
    pub created_at: u64,
}

impl ScheduledWorkloadSpec {
    pub fn validate(&self) -> Result<(), ClusterError> {
        check_tenant_ns_id(&self.tenant, &self.namespace, &self.workload_id)?;
        if !valid_dns_label(&self.workload_id) {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "scheduled workload_id must be a valid lowercase RFC 1123 DNS label (<= 63 chars)",
            ));
        }
        if let Some(ref org) = self.org_id
            && (org.is_empty() || org == "org:default" || !valid_cluster_record_id(org))
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid or retired org_id",
            ));
        }
        if let Some(ref proj) = self.project_id
            && !valid_cluster_record_id(proj)
        {
            return Err(ClusterError::because(Errno::EINVAL, "invalid project_id"));
        }
        if self.image_ref.is_empty()
            || self.image_ref.len() > 512
            || self.labels.len() > 64
            || self.node_selector.len() > 32
            || self.tolerations.len() > 32
            || self.anti_affinity.len() > 16
            || self.topology_spread.len() > 8
            || self.ports.len() > 16
            || self.ports.contains(&0)
            || !matches!(
                self.desired_state.as_str(),
                "pending" | "running" | "succeeded" | "failed" | "canceled"
            )
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid scheduled workload spec",
            ));
        }
        self.requests.validate()?;
        for tol in &self.tolerations {
            tol.validate()?;
        }
        for aa in &self.anti_affinity {
            aa.validate()?;
        }
        for ts in &self.topology_spread {
            ts.validate()?;
        }
        Ok(())
    }
}

/// Lifecycle phase of a fenced workload binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingPhase {
    Bound,
    Running,
    Succeeded,
    Failed,
    Evicted,
}

impl BindingPhase {
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Bound | Self::Running)
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
}

/// Authoritative fenced placement binding stored at
/// `/t/<tenant>/scheduler/bindings/<namespace>/<workload_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadBinding {
    pub tenant: String,
    pub namespace: String,
    pub workload_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    pub node_id: String,
    pub node_generation: u64,
    pub node_lease_id: u64,
    /// Strictly monotonic per-workload scheduling generation (`>= 1`).
    pub schedule_generation: u64,
    /// Strictly monotonic fencing epoch across evictions and reschedules (`>= 1`).
    pub lease_epoch: u64,
    pub phase: BindingPhase,
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_ip_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_ip_v6: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub requests: ResourceRequests,
    pub bound_at: u64,
    pub updated_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eviction_reason: Option<String>,
}

impl WorkloadBinding {
    pub fn validate(&self) -> Result<(), ClusterError> {
        check_tenant_ns_id(&self.tenant, &self.namespace, &self.workload_id)?;
        if !valid_cluster_record_id(&self.node_id)
            || self.node_generation == 0
            || self.node_lease_id == 0
            || self.schedule_generation == 0
            || self.lease_epoch == 0
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid workload binding record",
            ));
        }
        if !matches!(self.phase, BindingPhase::Running) && self.ready {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "only running bindings may report ready=true",
            ));
        }
        Ok(())
    }
}

/// Entry tracked inside [`NodeAllocationRecord`] for deterministic CAS capacity accounting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommittedBindingEntry {
    pub namespace: String,
    pub workload_id: String,
    pub schedule_generation: u64,
    pub lease_epoch: u64,
    pub requests: ResourceRequests,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// Authoritative per-node committed capacity record stored at
/// `/t/<tenant>/scheduler/nodes/<node_id>` and updated in the same CAS transaction as bindings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeAllocationRecord {
    pub tenant: String,
    pub node_id: String,
    pub allocation_epoch: u64,
    pub committed_cpu_millicores: u64,
    pub committed_memory_bytes: u64,
    pub committed_ephemeral_bytes: u64,
    pub committed_pods: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub active_bindings: BTreeMap<String, CommittedBindingEntry>,
    pub updated_at: u64,
}

impl NodeAllocationRecord {
    pub fn empty(tenant: &str, node_id: &str, now_secs: u64) -> Self {
        Self {
            tenant: tenant.to_string(),
            node_id: node_id.to_string(),
            allocation_epoch: 0,
            committed_cpu_millicores: 0,
            committed_memory_bytes: 0,
            committed_ephemeral_bytes: 0,
            committed_pods: 0,
            active_bindings: BTreeMap::new(),
            updated_at: now_secs,
        }
    }

    /// Recompute committed totals deterministically from `active_bindings` using checked math.
    pub fn recompute_totals(&mut self) -> Result<(), ClusterError> {
        let mut cpu = 0u64;
        let mut mem = 0u64;
        let mut eph = 0u64;
        for entry in self.active_bindings.values() {
            cpu = cpu
                .checked_add(entry.requests.cpu_millicores)
                .ok_or_else(|| ClusterError::because(Errno::EINVAL, "cpu allocation overflow"))?;
            mem = mem
                .checked_add(entry.requests.memory_bytes)
                .ok_or_else(|| {
                    ClusterError::because(Errno::EINVAL, "memory allocation overflow")
                })?;
            eph = eph
                .checked_add(entry.requests.ephemeral_bytes)
                .ok_or_else(|| {
                    ClusterError::because(Errno::EINVAL, "ephemeral allocation overflow")
                })?;
        }
        let pods = u32::try_from(self.active_bindings.len())
            .map_err(|_| ClusterError::because(Errno::EINVAL, "pod count overflow"))?;
        self.committed_cpu_millicores = cpu;
        self.committed_memory_bytes = mem;
        self.committed_ephemeral_bytes = eph;
        self.committed_pods = pods;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_tenant_name(&self.tenant) || !valid_cluster_record_id(&self.node_id) {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid node allocation record",
            ));
        }
        let mut probe = self.clone();
        probe.recompute_totals()?;
        if probe.committed_cpu_millicores != self.committed_cpu_millicores
            || probe.committed_memory_bytes != self.committed_memory_bytes
            || probe.committed_ephemeral_bytes != self.committed_ephemeral_bytes
            || probe.committed_pods != self.committed_pods
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "node allocation committed totals out of sync with active_bindings",
            ));
        }
        Ok(())
    }
}

/// Combined immutable view of a candidate node for the placement solver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSchedulableView {
    pub tenant: String,
    pub meta: NodeMetaRecord,
    pub meta_mod_revision: u64,
    pub record: NodeRecord,
    pub node_mod_revision: u64,
    pub allocation: NodeAllocationRecord,
    pub allocation_mod_revision: Option<u64>,
}

impl NodeSchedulableView {
    pub fn effective_label(&self, key: &str) -> Option<&str> {
        if let Some(v) = self.meta.labels.get(key) {
            return Some(v.as_str());
        }
        match key {
            TOPOLOGY_KEY_REGION => self.meta.region.as_deref(),
            TOPOLOGY_KEY_ZONE => self.meta.zone.as_deref(),
            TOPOLOGY_KEY_HOSTNAME => Some(self.meta.node_id.as_str()),
            LABEL_NODE_HOST_KIND => Some(self.meta.host_kind.as_str()),
            _ => None,
        }
    }

    pub fn is_heartbeat_fresh(&self, now_secs: u64, heartbeat_timeout_secs: u64) -> bool {
        self.record.status == "ready"
            && self.record.lease_id != 0
            && now_secs.saturating_sub(self.record.heartbeat_at) <= heartbeat_timeout_secs
    }

    pub fn fits_requests(&self, req: &ResourceRequests) -> Result<(), &'static str> {
        let cap = &self.meta.capacity;
        if cap.is_zero() || cap.max_pods == 0 {
            return Err("node declares zero allocatable capacity");
        }
        let next_pods = self
            .allocation
            .committed_pods
            .checked_add(1)
            .ok_or("pod count overflow")?;
        if next_pods > cap.max_pods {
            return Err("insufficient max_pods capacity");
        }
        let next_cpu = self
            .allocation
            .committed_cpu_millicores
            .checked_add(req.cpu_millicores)
            .ok_or("cpu request overflow")?;
        if next_cpu > cap.cpu_millicores {
            return Err("insufficient cpu_millicores capacity");
        }
        let next_mem = self
            .allocation
            .committed_memory_bytes
            .checked_add(req.memory_bytes)
            .ok_or("memory request overflow")?;
        if next_mem > cap.memory_bytes {
            return Err("insufficient memory_bytes capacity");
        }
        let next_eph = self
            .allocation
            .committed_ephemeral_bytes
            .checked_add(req.ephemeral_bytes)
            .ok_or("ephemeral request overflow")?;
        if next_eph > cap.ephemeral_bytes {
            return Err("insufficient ephemeral_bytes capacity");
        }
        Ok(())
    }
}

/// Outcome of the deterministic placement solver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlacementDecision {
    Selected {
        node_id: String,
        balance_score_bps: u32,
        untolerated_prefer_taints: u32,
    },
    Unschedulable {
        reasons: BTreeMap<String, Vec<String>>,
    },
}

fn labels_match_selector(
    labels: &BTreeMap<String, String>,
    selector: &BTreeMap<String, String>,
) -> bool {
    !selector.is_empty()
        && selector
            .iter()
            .all(|(k, v)| labels.get(k).is_some_and(|lv| lv == v))
}

fn has_untolerated_taint(
    taints: &[NodeTaint],
    tolerations: &[Toleration],
    effect: TaintEffect,
) -> Option<String> {
    for taint in taints {
        if taint.effect == effect && !tolerations.iter().any(|tol| tol.matches(taint)) {
            return Some(taint.key.clone());
        }
    }
    None
}

fn count_untolerated_prefer_taints(taints: &[NodeTaint], tolerations: &[Toleration]) -> u32 {
    taints
        .iter()
        .filter(|t| {
            t.effect == TaintEffect::PreferNoSchedule
                && !tolerations.iter().any(|tol| tol.matches(t))
        })
        .count() as u32
}

/// Deterministic, fail-closed declarative placement solver.
///
/// Enforces tenant isolation, node readiness & heartbeat freshness, capacity requests,
/// node selectors, taint/toleration rules (`NoSchedule`, `NoExecute`, `PreferNoSchedule`),
/// hard pod anti-affinity, and topology spread `max_skew`.
pub fn select_node(
    spec: &ScheduledWorkloadSpec,
    nodes: &[NodeSchedulableView],
    active_bindings: &[WorkloadBinding],
    now_secs: u64,
    heartbeat_timeout_secs: u64,
) -> PlacementDecision {
    let mut reasons: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if spec.validate().is_err() {
        reasons.insert("_spec".into(), vec!["invalid workload specification".into()]);
        return PlacementDecision::Unschedulable { reasons };
    }

    // Build lookup of node_id -> view for active binding topology resolution (same tenant only).
    let node_by_id: BTreeMap<&str, &NodeSchedulableView> = nodes
        .iter()
        .filter(|n| n.tenant == spec.tenant)
        .map(|n| (n.meta.node_id.as_str(), n))
        .collect();

    // Pre-filter active bindings strictly within the same tenant (excluding self).
    let peer_bindings: Vec<&WorkloadBinding> = active_bindings
        .iter()
        .filter(|b| {
            b.tenant == spec.tenant
                && b.phase.is_active()
                && !(b.namespace == spec.namespace && b.workload_id == spec.workload_id)
        })
        .collect();

    // First pass: filter nodes on node-local hard constraints (tenant, freshness, capacity,
    // selector, hard taints, anti-affinity).
    let mut pre_feasible: Vec<&NodeSchedulableView> = Vec::new();
    let mut sorted_nodes: Vec<&NodeSchedulableView> = nodes.iter().collect();
    sorted_nodes.sort_by(|a, b| a.meta.node_id.cmp(&b.meta.node_id));

    for node in sorted_nodes {
        let mut node_reasons = Vec::new();
        if node.tenant != spec.tenant {
            node_reasons.push("cross-tenant node rejected".into());
        }
        if !node.is_heartbeat_fresh(now_secs, heartbeat_timeout_secs) {
            node_reasons.push(format!(
                "node not ready or heartbeat expired (status={})",
                node.record.status
            ));
        }
        if let Err(cap_err) = node.fits_requests(&spec.requests) {
            node_reasons.push(cap_err.into());
        }
        for (k, v) in &spec.node_selector {
            if node.effective_label(k) != Some(v.as_str()) {
                node_reasons.push(format!("node_selector mismatch for {k}={v}"));
            }
        }
        if let Some(k) = has_untolerated_taint(&node.meta.taints, &spec.tolerations, TaintEffect::NoSchedule) {
            node_reasons.push(format!("untolerated NoSchedule taint: {k}"));
        }
        if let Some(k) = has_untolerated_taint(&node.meta.taints, &spec.tolerations, TaintEffect::NoExecute) {
            node_reasons.push(format!("untolerated NoExecute taint: {k}"));
        }
        for aa in &spec.anti_affinity {
            let Some(cand_domain) = node.effective_label(&aa.topology_key) else {
                node_reasons.push(format!(
                    "missing anti-affinity topology key {}",
                    aa.topology_key
                ));
                continue;
            };
            let conflict = peer_bindings.iter().any(|b| {
                labels_match_selector(&b.labels, &aa.label_selector)
                    && node_by_id
                        .get(b.node_id.as_str())
                        .and_then(|bn| bn.effective_label(&aa.topology_key))
                        == Some(cand_domain)
            });
            if conflict {
                node_reasons.push(format!(
                    "pod anti-affinity conflict in {}={cand_domain}",
                    aa.topology_key
                ));
            }
        }

        if node_reasons.is_empty() {
            pre_feasible.push(node);
        } else {
            reasons.insert(node.meta.node_id.clone(), node_reasons);
        }
    }

    if pre_feasible.is_empty() {
        return PlacementDecision::Unschedulable { reasons };
    }

    // Second pass: evaluate topology spread constraints across eligible domains.
    // Domain baseline considers all healthy same-tenant nodes matching node_selector and hard
    // taints so skew accounts for empty zones/regions as well.
    let mut spread_counts: Vec<BTreeMap<String, u32>> =
        Vec::with_capacity(spec.topology_spread.len());
    let mut spread_mins: Vec<u32> = Vec::with_capacity(spec.topology_spread.len());
    for ts in &spec.topology_spread {
        let mut counts: BTreeMap<String, u32> = BTreeMap::new();
        for node in &pre_feasible {
            if let Some(domain) = node.effective_label(&ts.topology_key) {
                counts.entry(domain.to_string()).or_insert(0);
            }
        }
        for b in &peer_bindings {
            if labels_match_selector(&b.labels, &ts.label_selector)
                && let Some(domain) = node_by_id
                    .get(b.node_id.as_str())
                    .and_then(|bn| bn.effective_label(&ts.topology_key))
            {
                *counts.entry(domain.to_string()).or_insert(0) += 1;
            }
        }
        let min_count = counts.values().copied().min().unwrap_or(0);
        spread_counts.push(counts);
        spread_mins.push(min_count);
    }

    // Score remaining feasible candidates deterministically (all integer arithmetic).
    let mut best: Option<(
        (u32, u32, u32, std::cmp::Reverse<String>),
        &NodeSchedulableView,
        u32,
        u32,
    )> = None;

    for node in pre_feasible {
        let mut skew_failures = Vec::new();
        let mut total_domain_load: u32 = 0;
        for (idx, ts) in spec.topology_spread.iter().enumerate() {
            let Some(domain) = node.effective_label(&ts.topology_key) else {
                skew_failures.push(format!(
                    "missing topology_spread key {}",
                    ts.topology_key
                ));
                continue;
            };
            let cur = spread_counts[idx].get(domain).copied().unwrap_or(0);
            let min_c = spread_mins[idx];
            if cur.saturating_add(1).saturating_sub(min_c) > ts.max_skew {
                skew_failures.push(format!(
                    "topology spread max_skew={} exceeded on {}={domain} (cur={cur}, min={min_c})",
                    ts.max_skew, ts.topology_key
                ));
            } else {
                total_domain_load = total_domain_load.saturating_add(cur);
            }
        }
        if !skew_failures.is_empty() {
            reasons.insert(node.meta.node_id.clone(), skew_failures);
            continue;
        }

        let prefer_penalties = count_untolerated_prefer_taints(&node.meta.taints, &spec.tolerations);
        let cap = &node.meta.capacity;
        let rem_cpu = cap
            .cpu_millicores
            .saturating_sub(node.allocation.committed_cpu_millicores.saturating_add(spec.requests.cpu_millicores));
        let rem_mem = cap
            .memory_bytes
            .saturating_sub(node.allocation.committed_memory_bytes.saturating_add(spec.requests.memory_bytes));
        let cpu_bps = ((rem_cpu as u128 * 10_000) / (cap.cpu_millicores.max(1) as u128)) as u32;
        let mem_bps = ((rem_mem as u128 * 10_000) / (cap.memory_bytes.max(1) as u128)) as u32;
        let balance_bps = (cpu_bps + mem_bps) / 2;

        // Higher score tuple wins:
        // 1. Fewer untolerated PreferNoSchedule taints
        // 2. Lower total topology spread domain load
        // 3. Higher balanced remaining capacity ratio (least-allocated spread)
        // 4. Lexicographically smallest node_id
        let key = (
            u32::MAX - prefer_penalties,
            u32::MAX - total_domain_load,
            balance_bps,
            std::cmp::Reverse(node.meta.node_id.clone()),
        );
        if best.as_ref().is_none_or(|(bkey, _, _, _)| key > *bkey) {
            best = Some((key, node, balance_bps, prefer_penalties));
        }
    }

    match best {
        Some((_, node, balance_score_bps, untolerated_prefer_taints)) => {
            PlacementDecision::Selected {
                node_id: node.meta.node_id.clone(),
                balance_score_bps,
                untolerated_prefer_taints,
            }
        }
        None => PlacementDecision::Unschedulable { reasons },
    }
}

/// Outcome of an atomic CAS bind attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindOutcome {
    Bound(WorkloadBinding),
    Conflict,
    Unschedulable(BTreeMap<String, Vec<String>>),
}

/// Summary emitted by one controller reconcile sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileReport {
    pub evicted: Vec<String>,
    pub bound: Vec<(String, String, u64)>,
    pub unschedulable: BTreeMap<String, BTreeMap<String, Vec<String>>>,
}

/// Input parameters for registering or renewing a schedulable node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRegistrationSpec {
    pub node_id: String,
    pub host_kind: String,
    pub instance_id: String,
    pub capacity: NodeCapacity,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub taints: Vec<NodeTaint>,
    pub lease_ttl_secs: u64,
}

/// Fenced status update submitted by a `kubelet` for a bound workload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingStatusReport {
    pub namespace: String,
    pub workload_id: String,
    pub node_id: String,
    pub node_generation: u64,
    pub node_lease_id: u64,
    pub schedule_generation: u64,
    pub lease_epoch: u64,
    pub phase: BindingPhase,
    #[serde(default)]
    pub ready: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_ip_v4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_ip_v6: Option<String>,
}

/// Multi-node scheduler and reconcile controller backed by any [`ClusterStore`].
pub struct SchedulerController<S: ClusterStore> {
    store: S,
    grant: ClusterGrant,
    heartbeat_timeout_secs: u64,
}

impl<S: ClusterStore> SchedulerController<S> {
    pub fn new(store: S, grant: ClusterGrant) -> Self {
        Self {
            store,
            grant,
            heartbeat_timeout_secs: DEFAULT_HEARTBEAT_TIMEOUT_SECS,
        }
    }

    pub fn with_heartbeat_timeout_secs(mut self, secs: u64) -> Self {
        self.heartbeat_timeout_secs = secs.max(1);
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn grant(&self) -> &ClusterGrant {
        &self.grant
    }

    async fn get_exact(&self, key: &str, now_secs: u64) -> Result<Option<KeyValue>, ClusterError> {
        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Range {
                    key: key.to_string(),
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
            ClusterReply::Range { kvs, .. } => Ok(kvs.into_iter().next()),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Register a new node (granting a fresh lease) with capacity, labels, region/zone, and taints,
    /// preserving strictly monotonic `node_generation` across lease expirations via durable
    /// `os.node/last_generation` in `node-meta/<id>`.
    pub async fn register_node(
        &self,
        spec: &NodeRegistrationSpec,
        now_secs: u64,
    ) -> Result<(NodeMetaRecord, NodeRecord, u64), ClusterError> {
        let tenant = &self.grant.tenant;
        let node_k = node_key(tenant, &spec.node_id)?;
        let meta_k = node_meta_key(tenant, &spec.node_id)?;
        let prev_node_kv = self.get_exact(&node_k, now_secs).await?;
        let prev_meta_kv = self.get_exact(&meta_k, now_secs).await?;
        let prev_live_gen = prev_node_kv
            .as_ref()
            .and_then(|kv| decode_record::<NodeRecord>(kv).ok())
            .map_or(0, |r| r.node_generation);
        let prev_meta_rec = prev_meta_kv
            .as_ref()
            .and_then(|kv| decode_record::<NodeMetaRecord>(kv).ok());
        let prev_meta_gen = prev_meta_rec
            .as_ref()
            .and_then(|m| m.labels.get(NODE_META_LAST_GEN_LABEL))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let next_gen = prev_live_gen.max(prev_meta_gen).saturating_add(1);

        let lease_id = match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::LeaseGrant {
                    ttl_secs: spec.lease_ttl_secs,
                    node_id: Some(spec.node_id.clone()),
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::LeaseGranted { lease_id, .. } => lease_id,
            _ => return Err(ClusterError::new(Errno::EIO)),
        };

        let mut labels = spec.labels.clone();
        labels.insert(NODE_META_LAST_GEN_LABEL.into(), next_gen.to_string());
        let meta = NodeMetaRecord {
            node_id: spec.node_id.clone(),
            host_kind: spec.host_kind.clone(),
            labels,
            capabilities: spec.capabilities.clone(),
            capacity: spec.capacity,
            region: spec.region.clone(),
            zone: spec.zone.clone(),
            taints: spec.taints.clone(),
            enrolled_at: prev_meta_rec.map_or(now_secs, |m| m.enrolled_at.max(1)),
        };
        let node = NodeRecord {
            node_id: spec.node_id.clone(),
            node_generation: next_gen,
            instance_id: spec.instance_id.clone(),
            lease_id,
            status: "ready".into(),
            heartbeat_at: now_secs,
        };
        let mut txn = build_register_node_txn(
            tenant,
            &meta,
            &node,
            prev_node_kv.as_ref().map(|kv| kv.mod_revision),
        )?;
        // Also CAS-guard durable node-meta so concurrent re-registration cannot reuse a generation.
        if let ClusterCall::Txn { ref mut compare, .. } = txn {
            compare.push(match prev_meta_kv.as_ref() {
                Some(kv) => Compare {
                    key: meta_k,
                    op: CompareOp::Equal,
                    target: CompareTarget::ModRevision(kv.mod_revision),
                },
                None => Compare {
                    key: meta_k,
                    op: CompareOp::Equal,
                    target: CompareTarget::Version(0),
                },
            });
        }
        match self.store.rpc(&self.grant, txn, now_secs).await? {
            ClusterReply::Txn {
                revision,
                succeeded: true,
                ..
            } => Ok((meta, node, revision)),
            ClusterReply::Txn {
                succeeded: false, ..
            } => {
                let _ = self
                    .store
                    .rpc(&self.grant, ClusterCall::LeaseRevoke { lease_id }, now_secs)
                    .await;
                Err(ClusterError::because(
                    Errno::ESTALE,
                    "concurrent node registration conflict",
                ))
            }
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Renew a node's lease and advance its heartbeat timestamp (and optional status/taints).
    pub async fn heartbeat_node(
        &self,
        node_id: &str,
        lease_id: u64,
        status: Option<&str>,
        updated_taints: Option<Vec<NodeTaint>>,
        now_secs: u64,
    ) -> Result<(NodeRecord, u64), ClusterError> {
        let tenant = &self.grant.tenant;
        let node_k = node_key(tenant, node_id)?;
        let meta_k = node_meta_key(tenant, node_id)?;

        // Renew the underlying lease first (fail closed if lease expired or unauthorized).
        self.store
            .rpc(&self.grant, ClusterCall::LeaseKeepAlive { lease_id }, now_secs)
            .await?;

        let Some(node_kv) = self.get_exact(&node_k, now_secs).await? else {
            return Err(ClusterError::because(Errno::ENOENT, "node record missing"));
        };
        if node_kv.lease_id != lease_id {
            return Err(ClusterError::because(Errno::ESTALE, "node lease mismatch"));
        }
        let mut node: NodeRecord = decode_record(&node_kv)?;
        if node.lease_id != lease_id {
            return Err(ClusterError::because(Errno::ESTALE, "node lease mismatch"));
        }
        if let Some(st) = status {
            node.status = st.to_string();
        }
        node.heartbeat_at = now_secs;
        node.validate()?;

        let mut compares = vec![
            Compare {
                key: node_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(node_kv.mod_revision),
            },
            Compare {
                key: node_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::Lease(lease_id),
            },
        ];
        let mut ops = vec![TxnOp::Put {
            key: node_k,
            value_b64: encode_record(&node)?,
            lease_id,
            prev_kv: false,
        }];

        if let Some(taints) = updated_taints {
            let Some(meta_kv) = self.get_exact(&meta_k, now_secs).await? else {
                return Err(ClusterError::because(Errno::ENOENT, "node-meta missing"));
            };
            let mut meta: NodeMetaRecord = decode_record(&meta_kv)?;
            meta.taints = taints;
            meta.validate()?;
            compares.push(Compare {
                key: meta_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(meta_kv.mod_revision),
            });
            ops.push(TxnOp::Put {
                key: meta_k,
                value_b64: encode_record(&meta)?,
                lease_id: 0,
                prev_kv: false,
            });
        }

        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: compares,
                    success: ops,
                    failure: vec![],
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Txn {
                revision,
                succeeded: true,
                ..
            } => Ok((node, revision)),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Err(ClusterError::because(
                Errno::ESTALE,
                "node heartbeat fenced by concurrent update",
            )),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Admit a declarative workload spec into `ClusterState` (strictly tenant/org/namespace-scoped).
    pub async fn submit_workload(
        &self,
        spec: &ScheduledWorkloadSpec,
        now_secs: u64,
    ) -> Result<u64, ClusterError> {
        spec.validate()?;
        check_grant_scope(
            &self.grant,
            &spec.tenant,
            &spec.namespace,
            spec.org_id.as_deref(),
        )?;
        let key = scheduled_workload_key(&spec.tenant, &spec.namespace, &spec.workload_id)?;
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
                    success: vec![TxnOp::Put {
                        key,
                        value_b64: encode_record(spec)?,
                        lease_id: 0,
                        prev_kv: false,
                    }],
                    failure: vec![],
                },
                now_secs,
            )
            .await?;
        match reply {
            ClusterReply::Txn {
                revision,
                succeeded: true,
                ..
            } => Ok(revision),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Err(ClusterError::because(
                Errno::EEXIST,
                "scheduled workload already exists",
            )),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Load a single-revision MVCC-pinned snapshot of all live nodes, metadata, allocations,
    /// workloads, bindings, and placement epoch strictly inside `self.grant.tenant`.
    pub async fn snapshot_cluster_state_pinned(
        &self,
        now_secs: u64,
    ) -> Result<
        (
            Vec<NodeSchedulableView>,
            BTreeMap<String, (NodeMetaRecord, u64)>,
            BTreeMap<String, (NodeAllocationRecord, u64)>,
            Vec<(ScheduledWorkloadSpec, u64)>,
            BTreeMap<String, (WorkloadBinding, u64)>,
            Option<(u64, u64)>,
        ),
        ClusterError,
    > {
        let tenant = &self.grant.tenant;
        // First scan pins the consistent MVCC revision for every subsequent prefix read.
        let (pinned_rev, meta_kvs) =
            scan_prefix(&self.store, &self.grant, &format!("/t/{tenant}/node-meta/"), 256, now_secs)
                .await?;
        let (_, node_kvs) = scan_prefix_at(
            &self.store,
            &self.grant,
            &format!("/t/{tenant}/nodes/"),
            256,
            pinned_rev,
            now_secs,
        )
        .await?;
        let (_, alloc_kvs) = scan_prefix_at(
            &self.store,
            &self.grant,
            &format!("/t/{tenant}/scheduler/nodes/"),
            256,
            pinned_rev,
            now_secs,
        )
        .await?;
        let (_, wl_kvs) = scan_prefix_at(
            &self.store,
            &self.grant,
            &format!("/t/{tenant}/scheduler/workloads/"),
            256,
            pinned_rev,
            now_secs,
        )
        .await?;
        let (_, bind_kvs) = scan_prefix_at(
            &self.store,
            &self.grant,
            &format!("/t/{tenant}/scheduler/bindings/"),
            256,
            pinned_rev,
            now_secs,
        )
        .await?;
        let epoch_k = scheduler_epoch_key(tenant)?;
        let epoch_state = match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Range {
                    key: epoch_k,
                    range_end: RangeEnd::Exact,
                    revision: pinned_rev,
                    limit: Some(1),
                    keys_only: false,
                    count_only: false,
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Range { kvs, .. } => kvs.into_iter().next().and_then(|kv| {
                decode_record::<u64>(&kv)
                    .ok()
                    .map(|ep| (ep, kv.mod_revision))
            }),
            _ => None,
        };

        let mut metas: BTreeMap<String, (NodeMetaRecord, u64)> = BTreeMap::new();
        for kv in meta_kvs {
            if let Ok(m) = decode_record::<NodeMetaRecord>(&kv)
                && m.validate().is_ok()
            {
                metas.insert(m.node_id.clone(), (m, kv.mod_revision));
            }
        }

        let mut allocs: BTreeMap<String, (NodeAllocationRecord, u64)> = BTreeMap::new();
        for kv in alloc_kvs {
            if let Ok(a) = decode_record::<NodeAllocationRecord>(&kv)
                && a.tenant == *tenant
                && a.validate().is_ok()
            {
                allocs.insert(a.node_id.clone(), (a, kv.mod_revision));
            }
        }

        let mut live_nodes = Vec::new();
        for kv in node_kvs {
            if let Ok(rec) = decode_record::<NodeRecord>(&kv)
                && rec.validate().is_ok()
                && rec.lease_id == kv.lease_id
                && let Some((meta, meta_rev)) = metas.get(&rec.node_id)
            {
                let (allocation, alloc_rev) = match allocs.get(&rec.node_id) {
                    Some((a, rev)) => (a.clone(), Some(*rev)),
                    None => (NodeAllocationRecord::empty(tenant, &rec.node_id, now_secs), None),
                };
                live_nodes.push(NodeSchedulableView {
                    tenant: tenant.clone(),
                    meta: meta.clone(),
                    meta_mod_revision: *meta_rev,
                    record: rec,
                    node_mod_revision: kv.mod_revision,
                    allocation,
                    allocation_mod_revision: alloc_rev,
                });
            }
        }
        live_nodes.sort_by(|a, b| a.meta.node_id.cmp(&b.meta.node_id));

        let mut workloads = Vec::new();
        for kv in wl_kvs {
            if kv.key.ends_with("/canceled") {
                continue;
            }
            if let Ok(spec) = decode_record::<ScheduledWorkloadSpec>(&kv)
                && spec.tenant == *tenant
                && spec.validate().is_ok()
            {
                workloads.push((spec, kv.mod_revision));
            }
        }
        workloads.sort_by(|a, b| {
            (&a.0.namespace, &a.0.workload_id).cmp(&(&b.0.namespace, &b.0.workload_id))
        });

        let mut bindings = BTreeMap::new();
        for kv in bind_kvs {
            if let Ok(b) = decode_record::<WorkloadBinding>(&kv)
                && b.tenant == *tenant
                && b.validate().is_ok()
            {
                bindings.insert(
                    binding_map_key(&b.namespace, &b.workload_id),
                    (b, kv.mod_revision),
                );
            }
        }

        Ok((live_nodes, metas, allocs, workloads, bindings, epoch_state))
    }

    /// Load a consistent snapshot of all live nodes, allocations, workloads, and bindings
    /// strictly inside `self.grant.tenant`.
    pub async fn snapshot_cluster_state(
        &self,
        now_secs: u64,
    ) -> Result<
        (
            Vec<NodeSchedulableView>,
            BTreeMap<String, NodeMetaRecord>,
            BTreeMap<String, (NodeAllocationRecord, u64)>,
            Vec<(ScheduledWorkloadSpec, u64)>,
            BTreeMap<String, (WorkloadBinding, u64)>,
        ),
        ClusterError,
    > {
        let (live_nodes, metas_rev, allocs, workloads, bindings, _) =
            self.snapshot_cluster_state_pinned(now_secs).await?;
        let metas = metas_rev
            .into_iter()
            .map(|(k, (m, _))| (k, m))
            .collect();
        Ok((live_nodes, metas, allocs, workloads, bindings))
    }

    /// Atomically evict an active binding and release its committed node capacity in one CAS `Txn`.
    /// Returns `Ok(Some((updated_alloc, new_revision)))` on commit, or `Ok(None)` on CAS conflict.
    pub async fn evict_binding_cas(
        &self,
        binding: &WorkloadBinding,
        binding_mod_rev: u64,
        node_alloc: Option<&(NodeAllocationRecord, u64)>,
        reason: &str,
        now_secs: u64,
    ) -> Result<Option<(Option<NodeAllocationRecord>, u64)>, ClusterError> {
        check_grant_scope(
            &self.grant,
            &binding.tenant,
            &binding.namespace,
            binding.org_id.as_deref(),
        )?;
        let bind_k = workload_binding_key(&binding.tenant, &binding.namespace, &binding.workload_id)?;
        let alloc_k = node_allocation_key(&binding.tenant, &binding.node_id)?;
        let bkey = binding_map_key(&binding.namespace, &binding.workload_id);

        let mut evicted = binding.clone();
        evicted.phase = BindingPhase::Evicted;
        evicted.ready = false;
        evicted.updated_at = now_secs;
        evicted.eviction_reason = Some(reason.to_string());

        let mut compares = vec![Compare {
            key: bind_k.clone(),
            op: CompareOp::Equal,
            target: CompareTarget::ModRevision(binding_mod_rev),
        }];
        let mut success = vec![TxnOp::Put {
            key: bind_k,
            value_b64: encode_record(&evicted)?,
            lease_id: 0,
            prev_kv: false,
        }];

        let mut updated_alloc = None;
        if let Some((alloc, alloc_rev)) = node_alloc {
            let mut next_alloc = alloc.clone();
            next_alloc.active_bindings.remove(&bkey);
            next_alloc.allocation_epoch = next_alloc.allocation_epoch.saturating_add(1);
            next_alloc.updated_at = now_secs;
            next_alloc.recompute_totals()?;
            compares.push(Compare {
                key: alloc_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(*alloc_rev),
            });
            success.push(TxnOp::Put {
                key: alloc_k,
                value_b64: encode_record(&next_alloc)?,
                lease_id: 0,
                prev_kv: false,
            });
            updated_alloc = Some(next_alloc);
        }

        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: compares,
                    success,
                    failure: vec![],
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Txn {
                revision,
                succeeded: true,
                ..
            } => Ok(Some((updated_alloc, revision))),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Ok(None),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Attempt one CAS-fenced placement of `spec` onto the deterministically chosen node.
    /// Returns [`BindOutcome::Conflict`] if a concurrent scheduler mutated the node's capacity,
    /// metadata, placement epoch (for cross-node anti-affinity/spread), or binding first.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_bind_workload_cas(
        &self,
        spec: &ScheduledWorkloadSpec,
        wl_mod_rev: u64,
        prev_binding: Option<&(WorkloadBinding, u64)>,
        nodes: &[NodeSchedulableView],
        all_bindings: &[WorkloadBinding],
        now_secs: u64,
    ) -> Result<BindOutcome, ClusterError> {
        let epoch_k = scheduler_epoch_key(&spec.tenant)?;
        let epoch_state = self.get_exact(&epoch_k, now_secs).await?.and_then(|kv| {
            decode_record::<u64>(&kv)
                .ok()
                .map(|ep| (ep, kv.mod_revision))
        });
        let (outcome, _, _, _) = self
            .try_bind_workload_cas_with_epoch(
                spec,
                wl_mod_rev,
                prev_binding,
                nodes,
                all_bindings,
                epoch_state,
                now_secs,
            )
            .await?;
        Ok(outcome)
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_bind_workload_cas_with_epoch(
        &self,
        spec: &ScheduledWorkloadSpec,
        wl_mod_rev: u64,
        prev_binding: Option<&(WorkloadBinding, u64)>,
        nodes: &[NodeSchedulableView],
        all_bindings: &[WorkloadBinding],
        placement_epoch: Option<(u64, u64)>,
        now_secs: u64,
    ) -> Result<(BindOutcome, Option<NodeAllocationRecord>, Option<u64>, Option<(u64, u64)>), ClusterError> {
        spec.validate()?;
        check_grant_scope(
            &self.grant,
            &spec.tenant,
            &spec.namespace,
            spec.org_id.as_deref(),
        )?;

        let chosen_id = match select_node(
            spec,
            nodes,
            all_bindings,
            now_secs,
            self.heartbeat_timeout_secs,
        ) {
            PlacementDecision::Selected { node_id, .. } => node_id,
            PlacementDecision::Unschedulable { reasons } => {
                return Ok((BindOutcome::Unschedulable(reasons), None, None, placement_epoch));
            }
        };

        let Some(node) = nodes.iter().find(|n| n.meta.node_id == chosen_id) else {
            return Ok((BindOutcome::Conflict, None, None, placement_epoch));
        };

        let next_gen = prev_binding
            .map(|(b, _)| b.schedule_generation)
            .unwrap_or(0)
            .saturating_add(1);
        let next_epoch = prev_binding
            .map(|(b, _)| b.lease_epoch)
            .unwrap_or(0)
            .max(node.allocation.allocation_epoch)
            .max(node.node_mod_revision)
            .saturating_add(1);

        let binding = WorkloadBinding {
            tenant: spec.tenant.clone(),
            namespace: spec.namespace.clone(),
            workload_id: spec.workload_id.clone(),
            org_id: spec.org_id.clone(),
            node_id: node.meta.node_id.clone(),
            node_generation: node.record.node_generation,
            node_lease_id: node.record.lease_id,
            schedule_generation: next_gen,
            lease_epoch: next_epoch,
            phase: BindingPhase::Bound,
            ready: false,
            pod_ip_v4: None,
            pod_ip_v6: None,
            labels: spec.labels.clone(),
            requests: spec.requests,
            bound_at: now_secs,
            updated_at: now_secs,
            eviction_reason: None,
        };
        binding.validate()?;

        let mut next_alloc = node.allocation.clone();
        next_alloc.active_bindings.insert(
            binding_map_key(&spec.namespace, &spec.workload_id),
            CommittedBindingEntry {
                namespace: spec.namespace.clone(),
                workload_id: spec.workload_id.clone(),
                schedule_generation: next_gen,
                lease_epoch: next_epoch,
                requests: spec.requests,
                labels: spec.labels.clone(),
            },
        );
        next_alloc.allocation_epoch = next_alloc.allocation_epoch.saturating_add(1);
        next_alloc.updated_at = now_secs;
        next_alloc.recompute_totals()?;
        if next_alloc.committed_pods > node.meta.capacity.max_pods
            || next_alloc.committed_cpu_millicores > node.meta.capacity.cpu_millicores
            || next_alloc.committed_memory_bytes > node.meta.capacity.memory_bytes
            || next_alloc.committed_ephemeral_bytes > node.meta.capacity.ephemeral_bytes
        {
            return Ok((BindOutcome::Conflict, None, None, placement_epoch));
        }

        let wl_k = scheduled_workload_key(&spec.tenant, &spec.namespace, &spec.workload_id)?;
        let bind_k = workload_binding_key(&spec.tenant, &spec.namespace, &spec.workload_id)?;
        let node_k = node_key(&spec.tenant, &node.meta.node_id)?;
        let meta_k = node_meta_key(&spec.tenant, &node.meta.node_id)?;
        let alloc_k = node_allocation_key(&spec.tenant, &node.meta.node_id)?;
        let cancel_k =
            scheduled_workload_canceled_key(&spec.tenant, &spec.namespace, &spec.workload_id)?;
        let epoch_k = scheduler_epoch_key(&spec.tenant)?;
        let next_placement_epoch = placement_epoch.map_or(1, |(ep, _)| ep.saturating_add(1));

        let mut compares = vec![
            Compare {
                key: cancel_k,
                op: CompareOp::Equal,
                target: CompareTarget::Version(0),
            },
            Compare {
                key: wl_k,
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(wl_mod_rev),
            },
            Compare {
                key: meta_k,
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(node.meta_mod_revision),
            },
            Compare {
                key: node_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(node.node_mod_revision),
            },
            Compare {
                key: node_k,
                op: CompareOp::Equal,
                target: CompareTarget::Lease(node.record.lease_id),
            },
        ];
        match node.allocation_mod_revision {
            Some(rev) => compares.push(Compare {
                key: alloc_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(rev),
            }),
            None => compares.push(Compare {
                key: alloc_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::Version(0),
            }),
        }
        match prev_binding {
            Some((_, rev)) => compares.push(Compare {
                key: bind_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(*rev),
            }),
            None => compares.push(Compare {
                key: bind_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::Version(0),
            }),
        }
        // Serialize cross-node anti-affinity and topology spread decisions on tenant placement epoch.
        match placement_epoch {
            Some((_, rev)) => compares.push(Compare {
                key: epoch_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(rev),
            }),
            None => compares.push(Compare {
                key: epoch_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::Version(0),
            }),
        }

        let reply = self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: compares,
                    success: vec![
                        TxnOp::Put {
                            key: alloc_k,
                            value_b64: encode_record(&next_alloc)?,
                            lease_id: 0,
                            prev_kv: false,
                        },
                        TxnOp::Put {
                            key: bind_k,
                            value_b64: encode_record(&binding)?,
                            lease_id: 0,
                            prev_kv: false,
                        },
                        TxnOp::Put {
                            key: epoch_k,
                            value_b64: encode_record(&next_placement_epoch)?,
                            lease_id: 0,
                            prev_kv: false,
                        },
                    ],
                    failure: vec![],
                },
                now_secs,
            )
            .await?;

        match reply {
            ClusterReply::Txn {
                revision,
                succeeded: true,
                ..
            } => Ok((
                BindOutcome::Bound(binding),
                Some(next_alloc),
                Some(revision),
                Some((next_placement_epoch, revision)),
            )),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Ok((BindOutcome::Conflict, None, None, placement_epoch)),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Execute one full controller reconcile pass:
    /// 1. Detect dead/expired/not-ready nodes or untolerated `NoExecute` taints -> atomically evict
    ///    all affected stale bindings (refreshing per-node allocation revisions between same-node
    ///    evictions so every stale binding is evicted in the same sweep).
    /// 2. Deterministically schedule all pending or evicted workloads using an incrementally
    ///    updated working view (rescanning only on actual CAS conflict).
    pub async fn reconcile_once(&self, now_secs: u64) -> Result<ReconcileReport, ClusterError> {
        let mut report = ReconcileReport::default();

        // Phase 1: Evict bindings on dead/expired/not_ready nodes or nodes with untolerated NoExecute taints.
        let (mut live_nodes, _metas, mut allocs, mut workloads, mut bindings, mut placement_epoch) =
            self.snapshot_cluster_state_pinned(now_secs).await?;
        let live_by_id: BTreeMap<String, NodeSchedulableView> = live_nodes
            .iter()
            .map(|n| (n.meta.node_id.clone(), n.clone()))
            .collect();
        let wl_by_key: BTreeMap<String, ScheduledWorkloadSpec> = workloads
            .iter()
            .map(|(w, _)| (binding_map_key(&w.namespace, &w.workload_id), w.clone()))
            .collect();

        let active_to_evict: Vec<(String, WorkloadBinding, u64, String)> = bindings
            .iter()
            .filter_map(|(bkey, (binding, bind_rev))| {
                if !binding.phase.is_active() {
                    return None;
                }
                let reason = match live_by_id.get(&binding.node_id) {
                    None => Some("node lease expired or missing".into()),
                    Some(node) => {
                        if node.record.lease_id != binding.node_lease_id
                            || node.record.node_generation != binding.node_generation
                        {
                            Some("node generation or lease rotated".into())
                        } else if !node.is_heartbeat_fresh(now_secs, self.heartbeat_timeout_secs) {
                            Some(format!(
                                "node heartbeat expired or unhealthy (status={})",
                                node.record.status
                            ))
                        } else if let Some(wl) = wl_by_key.get(bkey) {
                            has_untolerated_taint(
                                &node.meta.taints,
                                &wl.tolerations,
                                TaintEffect::NoExecute,
                            )
                            .map(|k| format!("untolerated NoExecute taint: {k}"))
                        } else {
                            None
                        }
                    }
                };
                reason.map(|r| (bkey.clone(), binding.clone(), *bind_rev, r))
            })
            .collect();

        let mut evicted_any = false;
        for (bkey, binding, bind_rev, reason) in active_to_evict {
            let mut cur_bind = binding;
            let mut cur_bind_rev = bind_rev;
            for _retry in 0..3 {
                let alloc_entry = allocs.get(&cur_bind.node_id).cloned();
                match self
                    .evict_binding_cas(
                        &cur_bind,
                        cur_bind_rev,
                        alloc_entry.as_ref(),
                        &reason,
                        now_secs,
                    )
                    .await?
                {
                    Some((maybe_new_alloc, new_rev)) => {
                        if let Some(new_alloc) = maybe_new_alloc {
                            allocs.insert(cur_bind.node_id.clone(), (new_alloc.clone(), new_rev));
                            if let Some(n) = live_nodes
                                .iter_mut()
                                .find(|n| n.meta.node_id == cur_bind.node_id)
                            {
                                n.allocation = new_alloc;
                                n.allocation_mod_revision = Some(new_rev);
                            }
                        }
                        let mut evicted_b = cur_bind.clone();
                        evicted_b.phase = BindingPhase::Evicted;
                        evicted_b.ready = false;
                        evicted_b.updated_at = now_secs;
                        evicted_b.eviction_reason = Some(reason.clone());
                        bindings.insert(bkey.clone(), (evicted_b, new_rev));
                        report.evicted.push(bkey.clone());
                        evicted_any = true;
                        break;
                    }
                    None => {
                        // Refresh both binding and node allocation before retrying CAS conflict.
                        let bind_k = workload_binding_key(
                            &cur_bind.tenant,
                            &cur_bind.namespace,
                            &cur_bind.workload_id,
                        )?;
                        let Some(b_kv) = self.get_exact(&bind_k, now_secs).await? else {
                            break;
                        };
                        let fresh_b: WorkloadBinding = decode_record(&b_kv)?;
                        if !fresh_b.phase.is_active() {
                            bindings.insert(bkey.clone(), (fresh_b, b_kv.mod_revision));
                            break;
                        }
                        cur_bind = fresh_b;
                        cur_bind_rev = b_kv.mod_revision;
                        let alloc_k = node_allocation_key(&cur_bind.tenant, &cur_bind.node_id)?;
                        if let Some(a_kv) = self.get_exact(&alloc_k, now_secs).await?
                            && let Ok(fresh_a) = decode_record::<NodeAllocationRecord>(&a_kv)
                        {
                            allocs.insert(cur_bind.node_id.clone(), (fresh_a, a_kv.mod_revision));
                        }
                    }
                }
            }
        }

        // If evictions mutated state, refresh once cleanly; otherwise reuse the pinned snapshot directly.
        if evicted_any {
            let refreshed = self.snapshot_cluster_state_pinned(now_secs).await?;
            live_nodes = refreshed.0;
            workloads = refreshed.3;
            bindings = refreshed.4;
            placement_epoch = refreshed.5;
        }

        // Phase 2: Filter upfront to ONLY workloads needing placement; update working view on success
        // and rescan from ClusterState strictly on CAS conflict.
        let pending_keys: Vec<String> = workloads
            .iter()
            .filter(|(w, _)| {
                if !matches!(w.desired_state.as_str(), "pending" | "running") {
                    return false;
                }
                let bkey = binding_map_key(&w.namespace, &w.workload_id);
                !bindings
                    .get(&bkey)
                    .is_some_and(|(b, _)| b.phase.is_active() || b.phase.is_terminal())
            })
            .map(|(w, _)| binding_map_key(&w.namespace, &w.workload_id))
            .collect();

        for bkey in pending_keys {
            for _attempt in 0..MAX_BIND_CAS_RETRIES {
                let Some((spec, wl_rev)) = workloads
                    .iter()
                    .find(|(w, _)| binding_map_key(&w.namespace, &w.workload_id) == bkey)
                    .cloned()
                else {
                    break;
                };
                let prev = bindings.get(&bkey).cloned();
                if let Some((ref b, _)) = prev
                    && (b.phase.is_active() || b.phase.is_terminal())
                {
                    break;
                }
                let all_b: Vec<WorkloadBinding> =
                    bindings.values().map(|(b, _)| b.clone()).collect();
                let (outcome, new_alloc, new_rev, next_epoch) = self
                    .try_bind_workload_cas_with_epoch(
                        &spec,
                        wl_rev,
                        prev.as_ref(),
                        &live_nodes,
                        &all_b,
                        placement_epoch,
                        now_secs,
                    )
                    .await?;
                match outcome {
                    BindOutcome::Bound(binding) => {
                        let rev = new_rev.unwrap_or(0);
                        if let Some(alloc) = new_alloc
                            && let Some(n) = live_nodes
                                .iter_mut()
                                .find(|n| n.meta.node_id == binding.node_id)
                        {
                            n.allocation = alloc;
                            n.allocation_mod_revision = Some(rev);
                        }
                        placement_epoch = next_epoch;
                        report.bound.push((
                            bkey.clone(),
                            binding.node_id.clone(),
                            binding.schedule_generation,
                        ));
                        bindings.insert(bkey.clone(), (binding, rev));
                        break;
                    }
                    BindOutcome::Conflict => {
                        let refreshed = self.snapshot_cluster_state_pinned(now_secs).await?;
                        live_nodes = refreshed.0;
                        workloads = refreshed.3;
                        bindings = refreshed.4;
                        placement_epoch = refreshed.5;
                        continue;
                    }
                    BindOutcome::Unschedulable(reasons) => {
                        report.unschedulable.insert(bkey.clone(), reasons);
                        break;
                    }
                }
            }
        }

        Ok(report)
    }

    /// Return all active (`Bound` or `Running`) bindings assigned to this node's exact fenced
    /// `(node_id, node_generation, node_lease_id)`.
    pub async fn list_bound_workloads_for_node(
        &self,
        node_id: &str,
        node_generation: u64,
        node_lease_id: u64,
        now_secs: u64,
    ) -> Result<Vec<WorkloadBinding>, ClusterError> {
        let tenant = &self.grant.tenant;
        let (_, bind_kvs) = scan_prefix(
            &self.store,
            &self.grant,
            &format!("/t/{tenant}/scheduler/bindings/"),
            256,
            now_secs,
        )
        .await?;
        let mut out = Vec::new();
        for kv in bind_kvs {
            if let Ok(b) = decode_record::<WorkloadBinding>(&kv)
                && b.tenant == *tenant
                && b.node_id == node_id
                && b.node_generation == node_generation
                && b.node_lease_id == node_lease_id
                && b.phase.is_active()
            {
                out.push(b);
            }
        }
        out.sort_by(|a, b| {
            (&a.namespace, &a.workload_id).cmp(&(&b.namespace, &b.workload_id))
        });
        Ok(out)
    }

    /// Fenced pod status transition reported by a `kubelet`.
    ///
    /// Rejects stale or evicted nodes fail-closed with `Errno::ESTALE` whenever the binding's
    /// `(node_id, node_generation, node_lease_id, schedule_generation, lease_epoch)` or the
    /// live node lease no longer matches. Terminal transitions (`Succeeded`/`Failed`) atomically
    /// release committed capacity from `/t/<tenant>/scheduler/nodes/<node_id>`.
    pub async fn report_binding_status(
        &self,
        report: &BindingStatusReport,
        now_secs: u64,
    ) -> Result<WorkloadBinding, ClusterError> {
        let tenant = &self.grant.tenant;
        if let Some(bound_node) = self.grant.scope.cluster_node_id.as_deref()
            && bound_node != report.node_id
        {
            return Err(ClusterError::because(
                Errno::EACCES,
                "credential cluster_node_id cannot report status for another node",
            ));
        }
        if matches!(report.phase, BindingPhase::Evicted) {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "kubelet cannot self-report Evicted phase",
            ));
        }
        let bind_k = workload_binding_key(tenant, &report.namespace, &report.workload_id)?;
        let node_k = node_key(tenant, &report.node_id)?;
        let alloc_k = node_allocation_key(tenant, &report.node_id)?;

        let Some(bind_kv) = self.get_exact(&bind_k, now_secs).await? else {
            return Err(ClusterError::because(Errno::ENOENT, "binding not found"));
        };
        let current: WorkloadBinding = decode_record(&bind_kv)?;
        check_grant_scope(
            &self.grant,
            &current.tenant,
            &current.namespace,
            current.org_id.as_deref(),
        )?;
        if !current.phase.is_active()
            || current.node_id != report.node_id
            || current.node_generation != report.node_generation
            || current.node_lease_id != report.node_lease_id
            || current.schedule_generation != report.schedule_generation
            || current.lease_epoch != report.lease_epoch
        {
            return Err(ClusterError::because(
                Errno::ESTALE,
                "stale node or superseded schedule_generation / lease_epoch rejected",
            ));
        }

        let mut next = current.clone();
        next.phase = report.phase;
        next.ready = if report.phase == BindingPhase::Running {
            report.ready
        } else {
            false
        };
        if let Some(ref v4) = report.pod_ip_v4 {
            if v4.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(ClusterError::because(Errno::EINVAL, "invalid pod_ip_v4"));
            }
            next.pod_ip_v4 = Some(v4.clone());
        }
        if let Some(ref v6) = report.pod_ip_v6 {
            if v6.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(ClusterError::because(Errno::EINVAL, "invalid pod_ip_v6"));
            }
            next.pod_ip_v6 = Some(v6.clone());
        }
        next.updated_at = now_secs;
        next.validate()?;

        let mut compares = vec![
            Compare {
                key: node_k,
                op: CompareOp::Equal,
                target: CompareTarget::Lease(report.node_lease_id),
            },
            Compare {
                key: bind_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(bind_kv.mod_revision),
            },
        ];
        let mut success = vec![TxnOp::Put {
            key: bind_k,
            value_b64: encode_record(&next)?,
            lease_id: 0,
            prev_kv: false,
        }];

        if next.phase.is_terminal()
            && let Some(alloc_kv) = self.get_exact(&alloc_k, now_secs).await?
        {
            let mut alloc: NodeAllocationRecord = decode_record(&alloc_kv)?;
            alloc
                .active_bindings
                .remove(&binding_map_key(&report.namespace, &report.workload_id));
            alloc.allocation_epoch = alloc.allocation_epoch.saturating_add(1);
            alloc.updated_at = now_secs;
            alloc.recompute_totals()?;
            compares.push(Compare {
                key: alloc_k.clone(),
                op: CompareOp::Equal,
                target: CompareTarget::ModRevision(alloc_kv.mod_revision),
            });
            success.push(TxnOp::Put {
                key: alloc_k,
                value_b64: encode_record(&alloc)?,
                lease_id: 0,
                prev_kv: false,
            });
        }

        match self
            .store
            .rpc(
                &self.grant,
                ClusterCall::Txn {
                    compare: compares,
                    success,
                    failure: vec![],
                },
                now_secs,
            )
            .await?
        {
            ClusterReply::Txn {
                succeeded: true, ..
            } => Ok(next),
            ClusterReply::Txn {
                succeeded: false, ..
            } => Err(ClusterError::because(
                Errno::ESTALE,
                "binding status update fenced by expired lease or concurrent reschedule",
            )),
            _ => Err(ClusterError::new(Errno::EIO)),
        }
    }

    /// Return the set of currently alive node IDs (helper shared with service discovery).
    pub async fn live_node_ids(&self, now_secs: u64) -> Result<BTreeSet<String>, ClusterError> {
        let tenant = &self.grant.tenant;
        let (_, node_kvs) =
            scan_prefix(&self.store, &self.grant, &format!("/t/{tenant}/nodes/"), 256, now_secs)
                .await?;
        let mut ids = BTreeSet::new();
        for kv in node_kvs {
            if let Ok(rec) = decode_record::<NodeRecord>(&kv)
                && rec.lease_id == kv.lease_id
                && rec.status == "ready"
                && now_secs.saturating_sub(rec.heartbeat_at) <= self.heartbeat_timeout_secs
            {
                ids.insert(rec.node_id);
            }
        }
        Ok(ids)
    }
}
