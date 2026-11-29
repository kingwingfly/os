//! Wire protocol types, key grammar, and hard bounds for `Boundary::ClusterState` v1
//! (Phase 9.1a #83).
use abi::Errno;
pub use abi::cluster_state::{
    CLUSTER_MAX_PREFIX_GRANTS, CLUSTER_NAME_MAX_BYTES, default_cluster_name, valid_cluster_name,
    valid_tenant_name,
};
use abi::contract::Boundary;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

/// Active `Boundary::ClusterState` wire protocol version (`contract::CLUSTER_STATE_VERSION`).
pub const CLUSTER_STATE_PROTOCOL: u32 = abi::contract::CLUSTER_STATE_VERSION;

pub const CLUSTER_KEY_MAX_BYTES: usize = 512;
pub const CLUSTER_VALUE_MAX_BYTES: usize = 256 * 1024;
pub const CLUSTER_RPC_BODY_MAX_BYTES: usize = 1024 * 1024;
pub const CLUSTER_WS_FRAME_MAX_BYTES: usize = 64 * 1024;
pub const CLUSTER_TXN_MAX_COMPARES: usize = 64;
pub const CLUSTER_TXN_MAX_OPS: usize = 64;
pub const CLUSTER_TXN_MAX_WRITE_BYTES: usize = 512 * 1024;
pub const CLUSTER_RANGE_DEFAULT_LIMIT: u32 = 256;
pub const CLUSTER_RANGE_MAX_LIMIT: u32 = 1024;
pub const CLUSTER_WATCH_MAX_PER_SOCKET: usize = 16;
pub const CLUSTER_WATCH_MAX_SOCKETS: usize = 256;
pub const CLUSTER_WATCH_CATCHUP_BATCH: u32 = 128;
pub const CLUSTER_WATCH_TICKET_TTL_SECS: u64 = 30;
pub const CLUSTER_LEASE_MIN_TTL_SECS: u64 = 5;
pub const CLUSTER_LEASE_MAX_TTL_SECS: u64 = 3600;
pub const CLUSTER_MAX_KEYS_PER_LEASE: usize = 256;
pub const CLUSTER_MAX_LEASES_PER_TENANT: usize = 1024;
pub const CLUSTER_MAX_LIVE_KEYS_PER_TENANT: usize = 16_384;
pub const CLUSTER_MAX_LIVE_BYTES_PER_TENANT: u64 = 64 * 1024 * 1024;

/// Validate one path segment of a cluster key (`[A-Za-z0-9._:@-]`, non-empty, never `.` or `..`).
pub fn valid_key_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

/// Validate an exact cluster key: `/t/<tenant>/<seg>[/<seg>...]`, no trailing `/`, `<= 512` bytes.
pub fn valid_cluster_key(key: &str) -> bool {
    if key.is_empty() || key.len() > CLUSTER_KEY_MAX_BYTES || key.ends_with('/') {
        return false;
    }
    let Some(rest) = key.strip_prefix("/t/") else {
        return false;
    };
    let Some((tenant, rel)) = rest.split_once('/') else {
        return false;
    };
    valid_tenant_name(tenant) && !rel.is_empty() && rel.split('/').all(valid_key_segment)
}

/// Validate a cluster range/watch key: `/t/<tenant>/` or `/t/<tenant>/<rel>[/]`, `<= 512` bytes.
pub fn valid_cluster_range_key(key: &str) -> bool {
    if key.is_empty() || key.len() > CLUSTER_KEY_MAX_BYTES {
        return false;
    }
    let Some(rest) = key.strip_prefix("/t/") else {
        return false;
    };
    let Some((tenant, rel)) = rest.split_once('/') else {
        return false;
    };
    if !valid_tenant_name(tenant) {
        return false;
    }
    if rel.is_empty() {
        return true;
    }
    let trimmed = rel.strip_suffix('/').unwrap_or(rel);
    !trimmed.is_empty() && trimmed.split('/').all(valid_key_segment)
}

/// Split a valid cluster key or range key into `(tenant, relative_key)`.
/// For `/t/<tenant>/`, returns `Some((tenant, ""))`.
pub fn split_tenant_key(key: &str) -> Option<(&str, &str)> {
    if !valid_cluster_range_key(key) {
        return None;
    }
    let rest = key.strip_prefix("/t/")?;
    rest.split_once('/')
}

/// Compute the exclusive byte-lexicographic upper bound for prefix scans (`[prefix, end)`).
pub fn prefix_range_end(prefix: &str) -> Option<String> {
    if prefix.is_empty() {
        return None;
    }
    let mut bytes = prefix.as_bytes().to_vec();
    while let Some(last) = bytes.last_mut() {
        if *last < 0xff {
            *last += 1;
            return String::from_utf8(bytes).ok();
        }
        bytes.pop();
    }
    None
}

/// Encode raw bytes as standard base64 for cluster values.
pub fn encode_value_b64(bytes: &[u8]) -> Result<String, ClusterError> {
    if bytes.len() > CLUSTER_VALUE_MAX_BYTES {
        return Err(ClusterError::because(
            Errno::EFBIG,
            format!("value exceeds {CLUSTER_VALUE_MAX_BYTES} byte limit"),
        ));
    }
    Ok(STANDARD.encode(bytes))
}

/// Decode standard base64 cluster value bytes, enforcing `CLUSTER_VALUE_MAX_BYTES`.
pub fn decode_value_b64(value_b64: &str) -> Result<Vec<u8>, ClusterError> {
    let max_b64 = CLUSTER_VALUE_MAX_BYTES.div_ceil(3) * 4 + 4;
    if value_b64.len() > max_b64 {
        return Err(ClusterError::because(
            Errno::EFBIG,
            format!("value exceeds {CLUSTER_VALUE_MAX_BYTES} byte limit"),
        ));
    }
    let bytes = STANDARD
        .decode(value_b64)
        .map_err(|_| ClusterError::because(Errno::EINVAL, "invalid base64 value"))?;
    if bytes.len() > CLUSTER_VALUE_MAX_BYTES {
        return Err(ClusterError::because(
            Errno::EFBIG,
            format!("value exceeds {CLUSTER_VALUE_MAX_BYTES} byte limit"),
        ));
    }
    Ok(bytes)
}

/// Upper-bound specification for `Range`, `DeleteRange`, and `Watch`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RangeEnd {
    #[default]
    Exact,
    Prefix,
    Key(String),
    OpenEnded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactedError {
    pub floor: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterError {
    pub errno: Errno,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compacted: Option<CompactedError>,
}

impl ClusterError {
    pub fn new(errno: Errno) -> Self {
        Self {
            errno,
            detail: None,
            compacted: None,
        }
    }

    pub fn because(errno: Errno, detail: impl Into<String>) -> Self {
        Self {
            errno,
            detail: Some(detail.into()),
            compacted: None,
        }
    }

    pub fn compacted(floor: u64) -> Self {
        Self {
            errno: Errno::ESTALE,
            detail: Some(format!(
                "requested revision has been compacted; floor is {floor}"
            )),
            compacted: Some(CompactedError { floor }),
        }
    }
}

impl From<Errno> for ClusterError {
    fn from(errno: Errno) -> Self {
        Self::new(errno)
    }
}

impl std::fmt::Display for ClusterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.detail.as_deref().unwrap_or(self.errno.text()))
    }
}

impl std::error::Error for ClusterError {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValue {
    pub key: String,
    pub value_b64: String,
    pub create_revision: u64,
    pub mod_revision: u64,
    pub version: u64,
    #[serde(default)]
    pub lease_id: u64,
}

impl KeyValue {
    pub fn decode_value(&self) -> Result<Vec<u8>, ClusterError> {
        decode_value_b64(&self.value_b64)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterRpcRequest {
    pub version: u32,
    #[serde(default = "default_cluster_name")]
    pub cluster: String,
    pub call: ClusterCall,
}

impl ClusterRpcRequest {
    pub fn decode(bytes: &[u8]) -> Result<Self, ClusterError> {
        if bytes.len() > CLUSTER_RPC_BODY_MAX_BYTES {
            return Err(ClusterError::because(
                Errno::EFBIG,
                "cluster RPC body exceeds maximum size",
            ));
        }
        #[derive(Deserialize)]
        struct Envelope {
            version: u32,
        }
        let Envelope { version } = serde_json::from_slice(bytes)
            .map_err(|_| ClusterError::because(Errno::EINVAL, "invalid cluster RPC envelope"))?;
        if version != CLUSTER_STATE_PROTOCOL {
            return Err(ClusterError::because(
                Errno::EPROTONOSUPPORT,
                format!("ClusterState protocol v{CLUSTER_STATE_PROTOCOL} required"),
            ));
        }
        let req: Self = serde_json::from_slice(bytes)
            .map_err(|_| ClusterError::because(Errno::EINVAL, "invalid cluster RPC request"))?;
        if !valid_cluster_name(&req.cluster) {
            return Err(ClusterError::because(Errno::EINVAL, "invalid cluster name"));
        }
        Ok(req)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Equal,
    NotEqual,
    Less,
    Greater,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CompareTarget {
    Version(u64),
    CreateRevision(u64),
    ModRevision(u64),
    Value(String),
    Lease(u64),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Compare {
    pub key: String,
    pub op: CompareOp,
    pub target: CompareTarget,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TxnOp {
    Range {
        key: String,
        #[serde(default)]
        range_end: RangeEnd,
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        keys_only: bool,
        #[serde(default)]
        count_only: bool,
    },
    Put {
        key: String,
        value_b64: String,
        #[serde(default)]
        lease_id: u64,
        #[serde(default)]
        prev_kv: bool,
    },
    DeleteRange {
        key: String,
        #[serde(default)]
        range_end: RangeEnd,
        #[serde(default)]
        prev_kv: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum TxnOpReply {
    Range {
        kvs: Vec<KeyValue>,
        more: bool,
        count: u64,
    },
    Put {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prev_kv: Option<KeyValue>,
    },
    DeleteRange {
        deleted: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        prev_kvs: Vec<KeyValue>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClusterCall {
    Hello {
        versions: Vec<u32>,
    },
    Range {
        key: String,
        #[serde(default)]
        range_end: RangeEnd,
        #[serde(default)]
        revision: u64,
        #[serde(default)]
        limit: Option<u32>,
        #[serde(default)]
        keys_only: bool,
        #[serde(default)]
        count_only: bool,
    },
    Txn {
        #[serde(default)]
        compare: Vec<Compare>,
        #[serde(default)]
        success: Vec<TxnOp>,
        #[serde(default)]
        failure: Vec<TxnOp>,
    },
    LeaseGrant {
        ttl_secs: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_id: Option<String>,
    },
    LeaseKeepAlive {
        lease_id: u64,
    },
    LeaseRevoke {
        lease_id: u64,
    },
    LeaseTimeToLive {
        lease_id: u64,
        #[serde(default)]
        keys: bool,
    },
    Compact {
        revision: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClusterReply {
    Welcome {
        boundary: Boundary,
        version: u32,
        cluster: String,
        tenant: String,
        revision: u64,
        compacted_floor: u64,
    },
    Range {
        revision: u64,
        compacted_floor: u64,
        kvs: Vec<KeyValue>,
        more: bool,
        count: u64,
    },
    Txn {
        revision: u64,
        compacted_floor: u64,
        succeeded: bool,
        responses: Vec<TxnOpReply>,
    },
    LeaseGranted {
        revision: u64,
        lease_id: u64,
        ttl_secs: u64,
        expires_at: u64,
    },
    LeaseKeptAlive {
        revision: u64,
        lease_id: u64,
        ttl_secs: u64,
        expires_at: u64,
    },
    LeaseRevoked {
        revision: u64,
        lease_id: u64,
        deleted: u64,
    },
    LeaseTtl {
        revision: u64,
        lease_id: u64,
        granted_ttl_secs: u64,
        remaining_ttl_secs: u64,
        expires_at: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        keys: Vec<String>,
    },
    Compacted {
        revision: u64,
        compacted_floor: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchTicketRequest {
    pub version: u32,
    #[serde(default = "default_cluster_name")]
    pub cluster: String,
}

impl WatchTicketRequest {
    pub fn decode(bytes: &[u8]) -> Result<Self, ClusterError> {
        if bytes.is_empty() {
            return Ok(Self {
                version: CLUSTER_STATE_PROTOCOL,
                cluster: default_cluster_name(),
            });
        }
        if bytes.len() > 4096 {
            return Err(ClusterError::because(
                Errno::EFBIG,
                "watch ticket request too large",
            ));
        }
        #[derive(Deserialize)]
        struct Envelope {
            version: u32,
        }
        let Envelope { version } = serde_json::from_slice(bytes)
            .map_err(|_| ClusterError::because(Errno::EINVAL, "invalid watch ticket request"))?;
        if version != CLUSTER_STATE_PROTOCOL {
            return Err(ClusterError::because(
                Errno::EPROTONOSUPPORT,
                format!("ClusterState protocol v{CLUSTER_STATE_PROTOCOL} required"),
            ));
        }
        let req: Self = serde_json::from_slice(bytes)
            .map_err(|_| ClusterError::because(Errno::EINVAL, "invalid watch ticket request"))?;
        if !valid_cluster_name(&req.cluster) {
            return Err(ClusterError::because(Errno::EINVAL, "invalid cluster name"));
        }
        Ok(req)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchTicketReply {
    pub ticket: String,
    pub expires_at: u64,
    pub cluster: String,
    pub tenant: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchEventType {
    Put,
    Delete,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchEvent {
    pub event_type: WatchEventType,
    pub revision: u64,
    pub kv: KeyValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_kv: Option<KeyValue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum WatchClientFrame {
    Hello {
        versions: Vec<u32>,
    },
    Subscribe {
        watch_id: u64,
        key: String,
        #[serde(default)]
        range_end: RangeEnd,
        #[serde(default)]
        from_revision: u64,
        #[serde(default)]
        prev_kv: bool,
    },
    Pull {
        watch_id: u64,
        #[serde(default)]
        limit: Option<u32>,
    },
    Cancel {
        watch_id: u64,
    },
    Ping {
        #[serde(default)]
        seq: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WatchServerFrame {
    Welcome {
        boundary: Boundary,
        version: u32,
        cluster: String,
        tenant: String,
        revision: u64,
        compacted_floor: u64,
    },
    Subscribed {
        watch_id: u64,
        revision: u64,
        compacted_floor: u64,
        start_revision: u64,
    },
    Events {
        watch_id: u64,
        revision: u64,
        compacted_floor: u64,
        events: Vec<WatchEvent>,
        more: bool,
    },
    Compacted {
        watch_id: u64,
        floor: u64,
        revision: u64,
    },
    Canceled {
        watch_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Pong {
        seq: u64,
        revision: u64,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        watch_id: Option<u64>,
        error: ClusterError,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_and_tenant_grammar_is_strict() {
        assert!(valid_tenant_name("u0"));
        assert!(valid_tenant_name("u1000"));
        assert!(valid_tenant_name("org-default"));
        assert!(valid_tenant_name("org-acme-1"));
        assert!(!valid_tenant_name("org-"));
        assert!(!valid_tenant_name("org-Bad"));
        assert!(!valid_tenant_name("org--bad"));
        assert!(!valid_tenant_name("u00"));
        assert!(!valid_tenant_name("u"));
        assert!(!valid_tenant_name("root"));
        assert!(!valid_tenant_name("u-1"));

        assert!(valid_cluster_key("/t/u0/nodes/node-1"));
        assert!(valid_cluster_key("/t/u1000/workloads/job:2@v1.0_a"));
        assert!(!valid_cluster_key("/t/u0/"));
        assert!(!valid_cluster_key("/t/u0/nodes/"));
        assert!(!valid_cluster_key("/t/u0/nodes//a"));
        assert!(!valid_cluster_key("/t/u0/nodes/../secret"));
        assert!(!valid_cluster_key("/t/u0/nodes/./a"));
        assert!(!valid_cluster_key("/t/u0/nodes/bad key"));
        assert!(!valid_cluster_key("/nodes/n1"));

        assert!(valid_cluster_range_key("/t/u0/"));
        assert!(valid_cluster_range_key("/t/u0/nodes/"));
        assert!(valid_cluster_range_key("/t/u0/nodes/n1"));
        assert!(!valid_cluster_range_key("/t/u0//"));
        assert!(!valid_cluster_range_key("/t/u0/nodes//"));
        assert!(!valid_cluster_range_key("/t/u0"));

        assert_eq!(split_tenant_key("/t/u0/nodes/n1"), Some(("u0", "nodes/n1")));
        assert_eq!(split_tenant_key("/t/u0/nodes/"), Some(("u0", "nodes/")));
        assert_eq!(split_tenant_key("/t/u0/"), Some(("u0", "")));
        assert_eq!(split_tenant_key("/t/u0/../x"), None);
    }

    #[test]
    fn prefix_range_end_computes_exact_upper_bound() {
        assert_eq!(prefix_range_end("/t/u0/").as_deref(), Some("/t/u00"));
        assert_eq!(
            prefix_range_end("/t/u0/nodes/").as_deref(),
            Some("/t/u0/nodes0")
        );
        assert_eq!(prefix_range_end("/t/u0/a").as_deref(), Some("/t/u0/b"));
        assert_eq!(prefix_range_end(""), None);
        assert!("/t/u0/nodes/n1" >= "/t/u0/nodes/" && "/t/u0/nodes/n1" < "/t/u0/nodes0");
        assert!(!("/t/u0/nodes-2/n1" >= "/t/u0/nodes/"));
        assert!(!("/t/u0/nodes0/n1" < "/t/u0/nodes0"));
    }

    #[test]
    fn rpc_decode_checks_version_first_and_denies_unknown_fields() {
        let future = br#"{"version":99,"cluster":"default","call":{"op":"brand_new_op"}}"#;
        let err = ClusterRpcRequest::decode(future).unwrap_err();
        assert_eq!(err.errno, Errno::EPROTONOSUPPORT);

        let unknown_outer =
            br#"{"version":1,"cluster":"default","tenant":"u9","call":{"op":"hello","versions":[1]}}"#;
        assert_eq!(
            ClusterRpcRequest::decode(unknown_outer).unwrap_err().errno,
            Errno::EINVAL
        );

        let unknown_inner =
            br#"{"version":1,"cluster":"default","call":{"op":"hello","versions":[1],"extra":true}}"#;
        assert_eq!(
            ClusterRpcRequest::decode(unknown_inner).unwrap_err().errno,
            Errno::EINVAL
        );

        let valid =
            br#"{"version":1,"call":{"op":"range","key":"/t/u0/nodes/","range_end":"prefix"}}"#;
        let req = ClusterRpcRequest::decode(valid).unwrap();
        assert_eq!(req.version, 1);
        assert_eq!(req.cluster, "default");
        assert!(matches!(
            req.call,
            ClusterCall::Range {
                range_end: RangeEnd::Prefix,
                ..
            }
        ));
    }
}
