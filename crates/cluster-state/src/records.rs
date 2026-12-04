//! Typed cluster records stored in `ClusterState` (Contract §2.13 & §2.16: scoped references
//! only — zero bulk payload bytes and zero credentials).
use crate::wire::ClusterError;
use abi::Errno;
use abi::auth_v2::valid_cluster_record_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Durable node metadata stored at `/t/<tenant>/node-meta/<node_id>` (not lease-bound).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeMetaRecord {
    pub node_id: String,
    pub host_kind: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    pub enrolled_at: u64,
}

impl NodeMetaRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_cluster_record_id(&self.node_id)
            || !matches!(
                self.host_kind.as_str(),
                "browser" | "os-native" | "container"
            )
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid node metadata record",
            ));
        }
        Ok(())
    }
}

/// Ephemeral lease-bound node liveness record stored at `/t/<tenant>/nodes/<node_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeRecord {
    pub node_id: String,
    pub node_generation: u64,
    pub instance_id: String,
    pub lease_id: u64,
    pub status: String,
    pub heartbeat_at: u64,
}

impl NodeRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_cluster_record_id(&self.node_id)
            || !abi::auth_v2::valid_id(&self.instance_id)
            || self.node_generation == 0
            || self.lease_id == 0
            || !matches!(self.status.as_str(), "ready" | "draining" | "not_ready")
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid node liveness record",
            ));
        }
        Ok(())
    }
}

/// Admitted workload specification & state stored at `/t/<tenant>/workloads/<workload_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRecord {
    pub workload_id: String,
    /// Scoped immutable image reference (e.g. `oci:<repo>@sha256:<hex>`).
    pub image_ref: String,
    /// Optional scoped immutable input snapshot reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_snapshot_ref: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    pub desired_state: String,
    pub current_attempt: u64,
    pub created_at: u64,
}

impl WorkloadRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_cluster_record_id(&self.workload_id)
            || self.image_ref.is_empty()
            || self.image_ref.len() > 512
            || !matches!(
                self.desired_state.as_str(),
                "pending" | "running" | "succeeded" | "failed" | "canceled"
            )
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid workload record",
            ));
        }
        Ok(())
    }
}

/// Fenced execution attempt stored at `/t/<tenant>/attempts/<workload_id>/<attempt_generation>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRecord {
    pub workload_id: String,
    pub attempt_generation: u64,
    pub node_id: String,
    pub node_generation: u64,
    pub node_lease_id: u64,
    pub state: String,
    pub claimed_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
}

impl AttemptRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_cluster_record_id(&self.workload_id)
            || !valid_cluster_record_id(&self.node_id)
            || self.attempt_generation == 0
            || self.node_generation == 0
            || self.node_lease_id == 0
            || !matches!(
                self.state.as_str(),
                "claimed" | "running" | "succeeded" | "failed" | "aborted" | "canceled"
            )
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid attempt record",
            ));
        }
        Ok(())
    }
}

/// At-most-once terminal result stored at `/t/<tenant>/results/<workload_id>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultRecord {
    pub workload_id: String,
    pub attempt_generation: u64,
    pub node_id: String,
    pub node_generation: u64,
    pub exit_code: i32,
    /// Scoped immutable output reference (never bulk payload bytes or credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub published_at: u64,
}

impl ResultRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_cluster_record_id(&self.workload_id)
            || !valid_cluster_record_id(&self.node_id)
            || self.attempt_generation == 0
            || self.node_generation == 0
            || self.output_ref.as_ref().is_some_and(|s| s.len() > 512)
            || self.summary.as_ref().is_some_and(|s| s.len() > 1024)
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid result record",
            ));
        }
        Ok(())
    }
}

/// Dispatch notice stored at `/t/<tenant>/outbox/<outbox_id>` (Contract §2.13: notice only,
/// zero task bulk data and zero credentials).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboxRecord {
    pub outbox_id: String,
    pub workload_id: String,
    pub attempt_generation: u64,
    pub kind: String,
    pub created_at: u64,
}

impl OutboxRecord {
    pub fn validate(&self) -> Result<(), ClusterError> {
        if !valid_cluster_record_id(&self.outbox_id)
            || !valid_cluster_record_id(&self.workload_id)
            || !matches!(
                self.kind.as_str(),
                "attempt_ready" | "workload_canceled" | "result_published"
            )
        {
            return Err(ClusterError::because(
                Errno::EINVAL,
                "invalid outbox record",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_records_round_trip_and_deny_unknown_fields() {
        let meta = NodeMetaRecord {
            node_id: "node-1".into(),
            host_kind: "os-native".into(),
            labels: BTreeMap::from([("arch".into(), "wasm32".into())]),
            capabilities: vec!["wasix".into()],
            enrolled_at: 100,
        };
        meta.validate().unwrap();
        let meta_json = serde_json::to_string(&meta).unwrap();
        assert_eq!(
            serde_json::from_str::<NodeMetaRecord>(&meta_json).unwrap(),
            meta
        );
        assert!(
            serde_json::from_str::<NodeMetaRecord>(&meta_json.replace('}', r#","token":"x"}"#))
                .is_err()
        );

        let node = NodeRecord {
            node_id: "node-1".into(),
            node_generation: 1,
            instance_id: "inst-1".into(),
            lease_id: 7,
            status: "ready".into(),
            heartbeat_at: 101,
        };
        node.validate().unwrap();

        let wl = WorkloadRecord {
            workload_id: "wl-1".into(),
            image_ref: "oci:org/app@sha256:00".into(),
            input_snapshot_ref: Some("remote:snapshot:vol1@s1".into()),
            labels: BTreeMap::new(),
            desired_state: "pending".into(),
            current_attempt: 0,
            created_at: 102,
        };
        wl.validate().unwrap();

        let att = AttemptRecord {
            workload_id: "wl-1".into(),
            attempt_generation: 1,
            node_id: "node-1".into(),
            node_generation: 1,
            node_lease_id: 7,
            state: "claimed".into(),
            claimed_at: 103,
            finished_at: None,
        };
        att.validate().unwrap();

        let res = ResultRecord {
            workload_id: "wl-1".into(),
            attempt_generation: 1,
            node_id: "node-1".into(),
            node_generation: 1,
            exit_code: 0,
            output_ref: Some("remote:snapshot:out@r1".into()),
            summary: Some("ok".into()),
            published_at: 104,
        };
        res.validate().unwrap();

        let ob = OutboxRecord {
            outbox_id: "ob-1".into(),
            workload_id: "wl-1".into(),
            attempt_generation: 1,
            kind: "attempt_ready".into(),
            created_at: 102,
        };
        ob.validate().unwrap();
    }
}
