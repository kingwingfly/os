//! Minimal shared cluster/tenant identifier primitives referenced by `abi::auth_v2` and
//! `/dev/vdN` volume grants.
//!
//! Full `Boundary::ClusterState` RPC envelopes, watch frames, and typed cluster records
//! (`NodeRecord`, `WorkloadRecord`, `AttemptRecord`, etc.) live in `crates/cluster-state`
//! (`os-cluster-state`).

pub const CLUSTER_NAME_MAX_BYTES: usize = 64;
pub const CLUSTER_MAX_PREFIX_GRANTS: usize = 32;

pub fn default_cluster_name() -> String {
    "default".into()
}

/// Validate a cluster instance name (e.g. `"default"`, `"prod-us1"`).
pub fn valid_cluster_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= CLUSTER_NAME_MAX_BYTES
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Validate canonical tenant identifier (`u<u32>` with no leading zeroes except `u0`,
/// or `org-<slug>` for multi-sysroot Organizations).
pub fn valid_tenant_name(tenant: &str) -> bool {
    if let Some(id_str) = tenant.strip_prefix('u') {
        return id_str
            .parse::<u32>()
            .ok()
            .is_some_and(|id| tenant == format!("u{id}"));
    }
    if let Some(slug) = tenant.strip_prefix("org-") {
        return crate::sysroot::valid_slug(slug);
    }
    false
}
