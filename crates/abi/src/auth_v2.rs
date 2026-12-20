//! ServiceAuth v2 wire protocol for narrowed remote service authentication,
//! instance host fencing, remote credential minting/derivation/revocation,
//! and per-credential remote `io.max` accounting (`docs/architecture/contract.md` §2.3, §2.7, §2.10).
use crate::contract::{Boundary, Hello, InstanceIdentity, SERVICE_AUTH_VERSION, negotiate};
use crate::{Errno, Error};
use serde::{Deserialize, Serialize};

/// Current `ServiceAuth` wire protocol version (`contract::SERVICE_AUTH_VERSION`).
pub const VERSION: u32 = SERVICE_AUTH_VERSION;

/// Negotiated `ServiceAuth` handshake reply (`contract::Hello` -> `Welcome`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    pub boundary: Boundary,
    pub version: u32,
}

/// Bounded host-attachment lease in seconds. When an instance host vanishes
/// without cleanly detaching, remote leases & open-refs expire within this bound.
pub const INSTANCE_LEASE_SECONDS: u64 = 90;

/// Maximum tokens accepted in a single renew or revoke request.
pub const TOKENS_MAX: usize = 256;

/// Maximum length of an `instance_id`, `host_proof`, or `cgroup` path.
pub const ID_MAX: usize = 128;

/// Explicit remote capabilities granted to a minted or derived service credential.
/// Local `uid 0` NEVER synthesizes a remote root credential; every remote capability
/// must be minted from an authenticated cloud session or explicitly attenuated from
/// a parent remote credential.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteScope {
    /// Cloud filesystem (`/api/fs`, `/api/file`, `/api/pwrite`, `/api/sys` cloud paths).
    #[serde(default)]
    pub cloud_fs: bool,
    /// Explicitly attached remote device drivers (`archive`, `media`, `snd`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    /// Server-hosted container jobs.
    #[serde(default)]
    pub containers: bool,
    /// Shared-mount relay transport.
    #[serde(default)]
    pub relay: bool,
    #[serde(default)]
    pub volumes: bool,
    /// An empty list grants all volumes in the authenticated tenant when volumes is enabled.
    #[serde(default)]
    pub volume_ids: Vec<String>,
    #[serde(default)]
    pub volumes_ro: bool,
    /// Specific volume IDs restricted to read-only access even when `volumes_ro == false`
    /// (e.g. a read-only Cloud `/boot` ESP unioned alongside a writable Cloud root volume;
    /// `#134` R2-H13).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ro_volume_ids: Vec<String>,
    /// Pull manifests, blobs, tags, and referrers from the OCI v1.1 registry (`/v2/`).
    #[serde(default)]
    pub registry_pull: bool,
    /// Push manifests, blobs, and referrers to (or delete from) the OCI v1.1 registry (`/v2/`).
    #[serde(default)]
    pub registry_push: bool,
    /// Permitted repository names or prefix globs (`"app/web"`, `"team/*"`).
    /// Empty list grants all repositories in the authenticated tenant when pull/push is enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub registry_repos: Vec<String>,
    /// Read (`Range`, `Txn` compare/range) keys in `ClusterState`.
    #[serde(default)]
    pub cluster_read: bool,
    /// Mutate (`Txn` put/delete) keys in `ClusterState`.
    #[serde(default)]
    pub cluster_write: bool,
    /// Subscribe to key/prefix change streams (`Watch`) in `ClusterState`.
    #[serde(default)]
    pub cluster_watch: bool,
    /// Grant, keep alive, revoke, and inspect node/object leases (`Lease*`) in `ClusterState`.
    #[serde(default)]
    pub cluster_lease: bool,
    /// Compact MVCC revision history (`Compact`; admin-only unrestricted).
    #[serde(default)]
    pub cluster_compact: bool,
    /// Permitted tenant-relative key patterns (`"nodes/node-1"`, `"workloads/*"`, `"workloads/"`).
    /// Empty list grants all keys in the authenticated tenant when cluster capabilities are enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cluster_prefixes: Vec<String>,
    /// Optional node binding restricting node-record writes (`/t/<tenant>/nodes/<id>`,
    /// `/t/<tenant>/node-meta/<id>`) and lease ownership to this node identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_node_id: Option<String>,
    /// Explicit outbound stream egress policy (`#86` Phase 10a; default-deny when `None` or empty).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<crate::net_ctl::NetScope>,
    /// Explicit tenant L3 overlay / `/dev/net/tun` capability (`#87` Phase 10b; default-deny when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<crate::overlay::OverlayScope>,
    /// Optional Organization boundary pinning (`#116` Track B1, e.g. `"org:acme"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// Optional Namespace boundary pinning (`#116` Track B1, e.g. `"ns:acme:prod"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_id: Option<String>,
    /// Optional Cloud Sysroot pinning (`#116` Track B1, e.g. `"sr:acme:prod:app"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysroot_id: Option<String>,
    /// Force read-only access on pinned cloud sysroots (`#116` Track B1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sysroot_ro: bool,
    /// Compiled org IAM policy epoch when this credential was minted (`#116` Track B2).
    /// Checked during hybrid epoch revocation whenever org IAM / Deny policies mutate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_epoch: Option<u64>,
}

/// Validate a single cluster key segment or record identifier (e.g. `node_id`, `workload_id`).
/// Non-empty, `<= 128` bytes, never `.` or `..`, ASCII `[A-Za-z0-9._:@-]`.
pub fn valid_cluster_record_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= ID_MAX
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'-'))
}

fn valid_cluster_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= 512
        && !rel.starts_with('/')
        && !rel.ends_with('/')
        && rel.split('/').all(valid_cluster_record_id)
}

/// If `pattern` is a valid subtree prefix (`"foo/*"` or `"foo/"`), returns its base path (`"foo"`).
fn cluster_prefix_base(pattern: &str) -> Option<&str> {
    if let Some(base) = pattern.strip_suffix("/*") {
        valid_cluster_rel_path(base).then_some(base)
    } else if let Some(base) = pattern.strip_suffix('/') {
        valid_cluster_rel_path(base).then_some(base)
    } else {
        None
    }
}

/// Validate a tenant-relative `RemoteScope.cluster_prefixes` entry (no regexes, zero ReDoS risk).
/// Accepts either an exact relative key (`"nodes/n1"`) or a subtree prefix (`"nodes/*"` / `"nodes/"`).
pub fn valid_cluster_prefix_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 512 || pattern.starts_with('/') {
        return false;
    }
    if let Some(base) = pattern.strip_suffix("/*") {
        valid_cluster_rel_path(base)
    } else if let Some(base) = pattern.strip_suffix('/') {
        valid_cluster_rel_path(base)
    } else {
        valid_cluster_rel_path(pattern)
    }
}

/// Match a tenant-relative cluster key (e.g. `"nodes/n1"`) against a validated prefix pattern.
pub fn cluster_prefix_matches(pattern: &str, rel_key: &str) -> bool {
    if !valid_cluster_prefix_pattern(pattern) || !valid_cluster_rel_path(rel_key) {
        return false;
    }
    if let Some(base) = cluster_prefix_base(pattern) {
        rel_key
            .strip_prefix(base)
            .and_then(|rest| rest.strip_prefix('/'))
            .is_some_and(|tail| !tail.is_empty())
    } else {
        pattern == rel_key
    }
}

/// True when every tenant-relative key matched by `inner` is also matched by `outer`.
pub fn cluster_prefix_covers(outer: &str, inner: &str) -> bool {
    if !valid_cluster_prefix_pattern(outer) || !valid_cluster_prefix_pattern(inner) {
        return false;
    }
    match (cluster_prefix_base(outer), cluster_prefix_base(inner)) {
        (Some(ob), Some(ib)) => {
            ib == ob
                || ib
                    .strip_prefix(ob)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|tail| !tail.is_empty())
        }
        (Some(_), None) => cluster_prefix_matches(outer, inner),
        (None, Some(_)) => false,
        (None, None) => outer == inner,
    }
}

/// Match an OCI repository name against either an exact repository name (`"team/app"`)
/// or a prefix glob (`"team/*"`). No regexes (zero ReDoS risk).
pub fn repo_pattern_matches(pattern: &str, repo: &str) -> bool {
    if pattern.is_empty() || repo.is_empty() {
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        !prefix.is_empty()
            && repo
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix('/'))
                .is_some_and(|tail| !tail.is_empty())
    } else {
        pattern == repo
    }
}

/// True when every repository matched by `inner` is also matched by `outer`.
pub fn repo_pattern_covers(outer: &str, inner: &str) -> bool {
    if outer.is_empty() || inner.is_empty() {
        return false;
    }
    if outer == inner {
        return true;
    }
    if let Some(outer_prefix) = outer.strip_suffix("/*") {
        if outer_prefix.is_empty() {
            return false;
        }
        if let Some(inner_prefix) = inner.strip_suffix("/*") {
            return inner_prefix == outer_prefix
                || inner_prefix
                    .strip_prefix(outer_prefix)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|tail| !tail.is_empty());
        }
        return repo_pattern_matches(outer, inner);
    }
    false
}

impl RemoteScope {
    /// Whether the child grants only capabilities permitted by this ceiling.
    pub fn contains(&self, child: &RemoteScope) -> bool {
        let Self {
            cloud_fs,
            devices,
            containers,
            relay,
            volumes,
            volume_ids,
            volumes_ro,
            ro_volume_ids,
            registry_pull,
            registry_push,
            registry_repos,
            cluster_read,
            cluster_write,
            cluster_watch,
            cluster_lease,
            cluster_compact,
            cluster_prefixes,
            cluster_node_id,
            net,
            overlay,
            org_id,
            namespace_id,
            sysroot_id,
            sysroot_ro,
            policy_epoch,
        } = child;
        fn covers_list(
            parent: &[String],
            child: &[String],
            covers: impl Fn(&str, &str) -> bool,
        ) -> bool {
            parent.is_empty()
                || (!child.is_empty() && child.iter().all(|c| parent.iter().any(|p| covers(p, c))))
        }
        fn retains_id(parent: &Option<String>, child: &Option<String>) -> bool {
            child.as_deref().is_none_or(valid_cluster_record_id) && retains(parent, child)
        }
        fn retains<T: Eq>(parent: &Option<T>, child: &Option<T>) -> bool {
            parent.is_none() || parent == child
        }
        let has_any_cap = *cloud_fs
            || !devices.is_empty()
            || *containers
            || *relay
            || *volumes
            || *registry_pull
            || *registry_push
            || child.has_cluster()
            || net.is_some()
            || overlay.is_some();
        let ro_volumes_ok = ro_volume_ids.iter().all(|id| valid_id(id))
            && (!has_any_cap
                || *volumes_ro
                || (!*volumes && *sysroot_ro)
                || self
                    .ro_volume_ids
                    .iter()
                    .all(|ro_id| ro_volume_ids.iter().any(|c| c == ro_id)));
        (!cloud_fs || self.cloud_fs)
            && devices.iter().all(|d| self.allows_device(d))
            && (!containers || self.containers)
            && (!relay || self.relay)
            && (!volumes
                || (self.volumes
                    && (!self.volumes_ro || *volumes_ro)
                    && covers_list(&self.volume_ids, volume_ids, |a, b| a == b)))
            && ro_volumes_ok
            && (!registry_pull || self.registry_pull)
            && (!registry_push || self.registry_push)
            && (!(*registry_pull || *registry_push)
                || covers_list(&self.registry_repos, registry_repos, repo_pattern_covers))
            && (!cluster_read || self.cluster_read)
            && (!cluster_write || self.cluster_write)
            && (!cluster_watch || self.cluster_watch)
            && (!cluster_lease || self.cluster_lease)
            && (!cluster_compact
                || (self.cluster_compact
                    && self.cluster_prefixes.is_empty()
                    && cluster_prefixes.is_empty()
                    && self.cluster_node_id.is_none()
                    && cluster_node_id.is_none()))
            && (!child.has_cluster()
                || (self.cluster_prefixes.len() <= crate::cluster_state::CLUSTER_MAX_PREFIX_GRANTS
                    && self
                        .cluster_prefixes
                        .iter()
                        .all(|p| valid_cluster_prefix_pattern(p))
                    && cluster_prefixes.len() <= crate::cluster_state::CLUSTER_MAX_PREFIX_GRANTS
                    && cluster_prefixes
                        .iter()
                        .all(|p| valid_cluster_prefix_pattern(p))
                    && covers_list(
                        &self.cluster_prefixes,
                        cluster_prefixes,
                        cluster_prefix_covers,
                    )))
            && retains_id(&self.cluster_node_id, cluster_node_id)
            && net
                .as_ref()
                .is_none_or(|c| self.net.as_ref().is_some_and(|p| p.contains(c)))
            && overlay
                .as_ref()
                .is_none_or(|c| self.overlay.as_ref().is_some_and(|p| p.contains(c)))
            && retains_id(&self.org_id, org_id)
            && retains_id(&self.namespace_id, namespace_id)
            && retains_id(&self.sysroot_id, sysroot_id)
            && (!self.sysroot_ro || *sysroot_ro)
            && retains(&self.policy_epoch, policy_epoch)
    }

    pub fn cloud_only() -> Self {
        Self {
            cloud_fs: true,
            devices: Vec::new(),
            containers: false,
            relay: false,
            ..Self::default()
        }
    }

    pub fn full() -> Self {
        Self {
            cloud_fs: true,
            devices: vec!["archive".into(), "media".into(), "snd".into()],
            containers: true,
            relay: true,
            volumes: true,
            registry_pull: true,
            registry_push: true,
            registry_repos: Vec::new(),
            cluster_read: true,
            cluster_write: true,
            cluster_watch: true,
            cluster_lease: true,
            cluster_compact: true,
            cluster_prefixes: Vec::new(),
            cluster_node_id: None,
            ..Self::default()
        }
    }

    /// Maximum scope ceiling for an enrolled worker node (`kubelet`).
    /// Never grants `cloud_fs`, remote `devices`, `containers`, `relay`, or `cluster_compact`,
    /// binds `cluster_node_id` strictly to `node_id`, enforces read-only remote volumes, and
    /// limits cluster prefixes to canonical worker trees (`nodes/*`, `node-meta/<node_id>`,
    /// `workloads/*`, `attempts/*`, `results/*`, `outbox/*`).
    /// Always intersect with the caller's requested/parent scope via `.attenuate()`.
    pub fn node_ceiling(node_id: &str) -> Self {
        if !valid_cluster_record_id(node_id) {
            return Self::default();
        }
        Self {
            cloud_fs: false,
            devices: Vec::new(),
            containers: false,
            relay: false,
            volumes: true,
            volume_ids: Vec::new(),
            volumes_ro: true,
            ro_volume_ids: Vec::new(),
            registry_pull: true,
            registry_push: true,
            registry_repos: Vec::new(),
            cluster_read: true,
            cluster_write: true,
            cluster_watch: true,
            cluster_lease: true,
            cluster_compact: false,
            cluster_prefixes: vec![
                "nodes/*".into(),
                format!("node-meta/{node_id}"),
                "workloads/*".into(),
                "attempts/*".into(),
                "results/*".into(),
                "outbox/*".into(),
                "overlay/*".into(),
                "scheduler/bindings/*".into(),
                format!("scheduler/nodes/{node_id}"),
                "services/*".into(),
                "endpointslices/*".into(),
                "service-vips/*".into(),
            ],
            cluster_node_id: Some(node_id.to_string()),
            net: None,
            overlay: Some(crate::overlay::OverlayScope::node_ceiling()),
            org_id: None,
            namespace_id: None,
            sysroot_id: None,
            sysroot_ro: false,
            policy_epoch: None,
        }
    }

    pub fn has_net(&self) -> bool {
        self.net.as_ref().is_some_and(|n| !n.is_empty())
    }

    pub fn has_overlay(&self) -> bool {
        self.overlay.as_ref().is_some_and(|o| !o.is_empty())
    }

    pub fn is_empty(&self) -> bool {
        !self.cloud_fs
            && self.devices.is_empty()
            && !self.containers
            && !self.relay
            && !self.volumes
            && !self.registry_pull
            && !self.registry_push
            && !self.cluster_read
            && !self.cluster_write
            && !self.cluster_watch
            && !self.cluster_lease
            && !self.cluster_compact
            && !self.has_net()
            && !self.has_overlay()
    }

    pub fn has_cluster(&self) -> bool {
        self.cluster_read
            || self.cluster_write
            || self.cluster_watch
            || self.cluster_lease
            || self.cluster_compact
    }

    pub fn allows_cluster_prefix(&self, rel_key: &str) -> bool {
        self.cluster_prefixes.is_empty()
            || self
                .cluster_prefixes
                .iter()
                .any(|p| cluster_prefix_matches(p, rel_key))
    }

    /// Returns `true` when `id` is restricted to read-only access under this scope
    /// (either globally via `volumes_ro` or per-volume via `ro_volume_ids`).
    pub fn is_volume_read_only(&self, id: &str) -> bool {
        self.volumes_ro || self.ro_volume_ids.iter().any(|v| v == id)
    }

    pub fn allows_volume(&self, id: &str, write: bool) -> bool {
        self.volumes
            && !(write && self.is_volume_read_only(id))
            && (self.volume_ids.is_empty() || self.volume_ids.iter().any(|v| v == id))
    }

    pub fn allows_registry(&self, repo: &str, push: bool) -> bool {
        let enabled = if push {
            self.registry_push
        } else {
            self.registry_pull
        };
        enabled
            && (self.registry_repos.is_empty()
                || self
                    .registry_repos
                    .iter()
                    .any(|p| repo_pattern_matches(p, repo)))
    }

    pub fn allows_device(&self, driver: &str) -> bool {
        self.devices.iter().any(|d| d == driver)
    }

    /// Returns `true` when intersecting `self` and `requested` into `effective` does NOT erase a
    /// non-empty positive `volume_ids` pin from either side (via `volumes: false` or disjoint
    /// `volume_ids`) while retaining control-plane capabilities (`R6-H12`, `R8-H3`). A pure single
    /// exact-repo OCI registry transport scope (`!cloud_fs && !volumes && registry_repos.len() == 1`
    /// without `*`) is permitted strictly when the server records a monotonic
    /// `volume_pin_restricted` bit so `has_narrow_resource_pin()` stays enforced on control-plane
    /// routes.
    pub fn preserves_volume_pin_for_control(
        &self,
        requested: &RemoteScope,
        effective: &RemoteScope,
    ) -> bool {
        fn one_way(pin_side: &RemoteScope, other: &RemoteScope, effective: &RemoteScope) -> bool {
            if pin_side.volume_ids.is_empty()
                || (effective.volumes && !effective.volume_ids.is_empty())
            {
                return true;
            }
            // Disjoint positive volume_ids intersection collapsed to empty: always reject.
            if other.volumes && !other.volume_ids.is_empty() {
                return false;
            }
            if effective.cloud_fs
                || effective.containers
                || effective.relay
                || !effective.devices.is_empty()
                || effective.cluster_read
                || effective.cluster_write
                || effective.cluster_watch
                || effective.cluster_lease
                || effective.cluster_compact
            {
                return false;
            }
            if effective.registry_pull || effective.registry_push {
                let single_exact_repo = effective.registry_repos.len() == 1
                    && !effective.registry_repos[0].contains('*');
                if !single_exact_repo {
                    return false;
                }
            }
            true
        }
        one_way(self, requested, effective) && one_way(requested, self, effective)
    }

    /// Monotonic attenuation without `NetScope` intersection (always collapses `net` to `None`,
    /// failing closed). Callers supporting outbound network policies should use
    /// `os_net_policy::RemoteScopeExt::attenuate` (which delegates to [`Self::attenuate_with_net`]).
    pub fn attenuate_without_net(&self, requested: &RemoteScope) -> RemoteScope {
        self.attenuate_with_net(requested, |_, _| None)
    }

    /// Monotonic attenuation: a derived scope can never exceed its parent scope.
    pub fn attenuate_with_net(
        &self,
        requested: &RemoteScope,
        attenuate_net: impl FnOnce(
            &crate::net_ctl::NetScope,
            &crate::net_ctl::NetScope,
        ) -> Option<crate::net_ctl::NetScope>,
    ) -> RemoteScope {
        let volume_ids = if self.volume_ids.is_empty() {
            requested.volume_ids.clone()
        } else if requested.volume_ids.is_empty() {
            self.volume_ids.clone()
        } else {
            requested
                .volume_ids
                .iter()
                .filter(|id| self.volume_ids.contains(id))
                .cloned()
                .collect()
        };
        let registry_repos = if self.registry_repos.is_empty() {
            requested.registry_repos.clone()
        } else if requested.registry_repos.is_empty() {
            self.registry_repos.clone()
        } else {
            let mut out = Vec::new();
            for r in &requested.registry_repos {
                if self
                    .registry_repos
                    .iter()
                    .any(|p| repo_pattern_covers(p, r))
                    && !out.contains(r)
                {
                    out.push(r.clone());
                }
            }
            for p in &self.registry_repos {
                if requested
                    .registry_repos
                    .iter()
                    .any(|r| repo_pattern_covers(r, p))
                    && !out.contains(p)
                {
                    out.push(p.clone());
                }
            }
            out
        };
        let has_repo = self.registry_repos.is_empty()
            || requested.registry_repos.is_empty()
            || !registry_repos.is_empty();
        let max_prefixes = crate::cluster_state::CLUSTER_MAX_PREFIX_GRANTS;
        let prefixes_valid = self.cluster_prefixes.len() <= max_prefixes
            && requested.cluster_prefixes.len() <= max_prefixes
            && self
                .cluster_prefixes
                .iter()
                .all(|p| valid_cluster_prefix_pattern(p))
            && requested
                .cluster_prefixes
                .iter()
                .all(|r| valid_cluster_prefix_pattern(r));
        let (raw_cluster_prefixes, prefix_ok) = if !prefixes_valid {
            (Vec::new(), false)
        } else if self.cluster_prefixes.is_empty() {
            let mut out: Vec<String> = Vec::new();
            for r in &requested.cluster_prefixes {
                if !out
                    .iter()
                    .any(|e| cluster_prefix_covers(e, r) && cluster_prefix_covers(r, e))
                {
                    out.push(r.clone());
                }
            }
            if out.len() <= max_prefixes {
                (out, true)
            } else {
                (Vec::new(), false)
            }
        } else if requested.cluster_prefixes.is_empty() {
            let mut out: Vec<String> = Vec::new();
            for p in &self.cluster_prefixes {
                if !out
                    .iter()
                    .any(|e| cluster_prefix_covers(e, p) && cluster_prefix_covers(p, e))
                {
                    out.push(p.clone());
                }
            }
            if out.len() <= max_prefixes {
                (out, true)
            } else {
                (Vec::new(), false)
            }
        } else {
            let mut out: Vec<String> = Vec::new();
            for r in &requested.cluster_prefixes {
                if self
                    .cluster_prefixes
                    .iter()
                    .any(|p| cluster_prefix_covers(p, r))
                    && !out
                        .iter()
                        .any(|e| cluster_prefix_covers(e, r) && cluster_prefix_covers(r, e))
                {
                    out.push(r.clone());
                }
            }
            for p in &self.cluster_prefixes {
                if requested
                    .cluster_prefixes
                    .iter()
                    .any(|r| cluster_prefix_covers(r, p))
                    && !out
                        .iter()
                        .any(|e| cluster_prefix_covers(e, p) && cluster_prefix_covers(p, e))
                {
                    out.push(p.clone());
                }
            }
            if !out.is_empty() && out.len() <= max_prefixes {
                (out, true)
            } else {
                (Vec::new(), false)
            }
        };
        let (raw_node_id, node_ok) = match (&self.cluster_node_id, &requested.cluster_node_id) {
            (None, None) => (None, true),
            (None, Some(r)) => {
                if valid_cluster_record_id(r) {
                    (Some(r.clone()), true)
                } else {
                    (None, false)
                }
            }
            (Some(p), None) => {
                if valid_cluster_record_id(p) {
                    (Some(p.clone()), true)
                } else {
                    (None, false)
                }
            }
            (Some(p), Some(r)) if p == r && valid_cluster_record_id(p) => (Some(p.clone()), true),
            (Some(_), Some(_)) => (None, false),
        };
        let narrow_opt_id = |parent: &Option<String>, req: &Option<String>| -> (Option<String>, bool) {
            match (parent, req) {
                (None, None) => (None, true),
                (None, Some(r)) if valid_cluster_record_id(r) => (Some(r.clone()), true),
                (Some(p), None) if valid_cluster_record_id(p) => (Some(p.clone()), true),
                (Some(p), Some(r)) if p == r && valid_cluster_record_id(p) => {
                    (Some(p.clone()), true)
                }
                _ => (None, false),
            }
        };
        let (org_id, org_ok) = narrow_opt_id(&self.org_id, &requested.org_id);
        let (namespace_id, ns_ok) = narrow_opt_id(&self.namespace_id, &requested.namespace_id);
        let (sysroot_id, sr_ok) = narrow_opt_id(&self.sysroot_id, &requested.sysroot_id);
        let epoch_ok = self.policy_epoch.is_none()
            || requested.policy_epoch.is_none()
            || self.policy_epoch == requested.policy_epoch;
        let tenant_ok = org_ok && ns_ok && sr_ok && epoch_ok;
        if !tenant_ok {
            return RemoteScope::default();
        }
        let cluster_ok = prefix_ok && node_ok;
        let (cluster_prefixes, cluster_node_id) = if cluster_ok {
            (raw_cluster_prefixes, raw_node_id)
        } else {
            (Vec::new(), None)
        };
        let volumes = self.volumes
            && requested.volumes
            && (self.volume_ids.is_empty()
                || requested.volume_ids.is_empty()
                || !volume_ids.is_empty());
        let volume_ids = if volumes { volume_ids } else { Vec::new() };
        // Phase 3 R5/R6 (R4-H11 + R5-H5): Always preserve ALL inherited `ro_volume_ids` as a
        // monotonic write-denial list regardless of intermediate positive `volume_ids` narrowing
        // or `volumes == false` control-plane stripping, so chained attenuation
        // (`[esp, work]` -> `[work]` -> `volumes: false`) can NEVER erase read-only ESP protection.
        let mut ro_volume_ids = Vec::new();
        for id in self.ro_volume_ids.iter().chain(requested.ro_volume_ids.iter()) {
            if valid_id(id) && !ro_volume_ids.contains(id) {
                ro_volume_ids.push(id.clone());
            }
        }
        let registry_pull = self.registry_pull && requested.registry_pull && has_repo;
        let registry_push = self.registry_push && requested.registry_push && has_repo;
        let registry_repos = if registry_pull || registry_push {
            registry_repos
        } else {
            Vec::new()
        };
        RemoteScope {
            volumes,
            volume_ids,
            volumes_ro: self.volumes_ro || requested.volumes_ro,
            ro_volume_ids,
            registry_pull,
            registry_push,
            registry_repos,
            cluster_read: self.cluster_read && requested.cluster_read && cluster_ok,
            cluster_write: self.cluster_write && requested.cluster_write && cluster_ok,
            cluster_watch: self.cluster_watch && requested.cluster_watch && cluster_ok,
            cluster_lease: self.cluster_lease && requested.cluster_lease && cluster_ok,
            cluster_compact: self.cluster_compact
                && requested.cluster_compact
                && cluster_ok
                && cluster_prefixes.is_empty()
                && cluster_node_id.is_none(),
            cluster_prefixes,
            cluster_node_id,
            cloud_fs: self.cloud_fs && requested.cloud_fs,
            devices: requested
                .devices
                .iter()
                .filter(|d| self.allows_device(d))
                .cloned()
                .collect(),
            containers: self.containers && requested.containers,
            relay: self.relay && requested.relay,
            net: match (&self.net, &requested.net) {
                (Some(parent_net), Some(req_net)) => attenuate_net(parent_net, req_net),
                _ => None,
            },
            overlay: match (&self.overlay, &requested.overlay) {
                (Some(parent_ov), Some(req_ov)) => parent_ov.attenuate(req_ov),
                _ => None,
            },
            org_id,
            namespace_id,
            sysroot_id,
            sysroot_ro: self.sysroot_ro || requested.sysroot_ro,
            policy_epoch: self.policy_epoch.or(requested.policy_epoch),
        }
    }
}

/// Lazy first-remote-use instance attachment & host fencing.
/// One live host per `instance_id`; presenting a mismatched or stale `host_proof`
/// fails closed with `ESTALE` / `EACCES`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachInstance {
    pub instance: InstanceIdentity,
    /// Opaque secret proof generated locally by the owning host; the server stores
    /// only its SHA-256 hash.
    pub host_proof: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachResult {
    pub version: u32,
    pub instance_id: String,
    pub lease_seconds: u64,
    pub host_epoch: u64,
}

/// Mint a remote service credential bound to an attached `(instance_id, host_proof)`
/// from the caller's authenticated cloud session cookie (never from local uid claims).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintServiceCred {
    pub instance_id: String,
    pub host_proof: String,
    #[serde(default)]
    pub scope: RemoteScope,
    #[serde(default = "default_true")]
    pub cloud_access: bool,
    #[serde(default = "default_umask")]
    pub umask: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// Whether the cloud session's active sudo timestamp elevates this credential to remote root.
    #[serde(default)]
    pub sudo: bool,
    /// Optional initial server-side read bytes-per-second quota installed atomically at mint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbps: Option<u64>,
    /// Optional initial server-side write bytes-per-second quota installed atomically at mint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wbps: Option<u64>,
}

/// Derive a monotonically attenuated remote credential from an existing live parent token
/// (for re-exec attenuation or explicit privilege-drop remote identity binding).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeriveServiceCred {
    pub instance_id: String,
    pub host_proof: String,
    pub parent_token: String,
    #[serde(default)]
    pub scope: RemoteScope,
    #[serde(default = "default_true")]
    pub cloud_access: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub umask: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cgroup: Option<String>,
    #[serde(default)]
    pub revoke_parent: bool,
    /// Optional server-side read bytes-per-second quota installed atomically on derive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbps: Option<u64>,
    /// Optional server-side write bytes-per-second quota installed atomically on derive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wbps: Option<u64>,
    /// Optional caller-requested expiry ceiling (Unix epoch seconds). The authority strictly
    /// clamps the derived credential to `min(parent_expires, now + PROCESS_TOKEN_TTL, requested_expires)`
    /// (also bounded by lineage max lifetime) and rejects `requested_expires <= now` (`EINVAL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_expires: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceCredIssued {
    pub version: u32,
    pub token: String,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub umask: u16,
    pub cloud_access: bool,
    pub scope: RemoteScope,
    pub expires: u64,
    pub instance_id: String,
    pub lineage: String,
}

/// Renew an attached instance's lease and its active remote service tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewInstance {
    pub instance_id: String,
    pub host_proof: String,
    #[serde(default)]
    pub active_tokens: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewResult {
    pub version: u32,
    pub lease_seconds: u64,
    /// Token hashes (or raw tokens echoed from `active_tokens`) that are no longer valid
    /// (e.g. account locked, password changed, deleted, or revoked).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked: Vec<String>,
}

/// Immediately revoke one or more remote service tokens when their last local process
/// holder exits, is SIGKILLed, or drops local privilege.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeTokens {
    pub instance_id: String,
    pub host_proof: String,
    pub tokens: Vec<String>,
}

/// Detach an instance cleanly on orderly shutdown, revoking all of its remote credentials
/// and releasing its host fence immediately.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetachInstance {
    pub instance_id: String,
    pub host_proof: String,
}

/// Register or update server-side remote `io.max` accounting policy for a remote service
/// credential (enforced by the server on every remote storage/container/relay I/O regardless
/// of client claims).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteIoQuota {
    pub instance_id: String,
    pub host_proof: String,
    pub token: String,
    pub cgroup: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wbps: Option<u64>,
}

/// Minimum and maximum TTL (seconds) for single-use worker node bootstrap tokens.
pub const BOOTSTRAP_TTL_MIN_SECS: u64 = 30;
pub const BOOTSTRAP_TTL_MAX_SECS: u64 = 900;

/// Mint a single-use, time-bounded worker node enrollment bootstrap token (`osbt_<64hex>`).
/// Requires a live authenticated non-guest cloud session + attached instance; NEVER usable
/// directly on `/api/cluster/*`, `/v2/*`, `/api/volumes/*`, or `/api/fs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintBootstrapToken {
    pub instance_id: String,
    pub host_proof: String,
    pub node_id: String,
    #[serde(default = "crate::cluster_state::default_cluster_name")]
    pub cluster: String,
    #[serde(default = "default_bootstrap_ttl")]
    pub ttl_secs: u64,
    #[serde(default = "RemoteScope::full")]
    pub scope: RemoteScope,
    #[serde(default)]
    pub sudo: bool,
}

/// Exchange a single-use bootstrap token (cookie-less) for an isolated `node.<enrollment_id>`
/// host-fenced `ServiceAuth v2` credential bound to `instance` + `host_proof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeBootstrapToken {
    pub bootstrap_token: String,
    pub instance: InstanceIdentity,
    pub host_proof: String,
}

/// Revoke all enrolled `node.*` credentials (and active leases/watches) for `node_id`
/// (or a specific `enrollment_id`). Requires a live authenticated cloud session + attached instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeNode {
    pub instance_id: String,
    pub host_proof: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_id: Option<String>,
}

/// Issued single-use bootstrap token returned by `Request::MintBootstrapToken`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapTokenIssued {
    pub version: u32,
    pub bootstrap_token: String,
    pub node_id: String,
    pub cluster: String,
    pub tenant: String,
    pub expires: u64,
    pub scope: RemoteScope,
}

/// Issued enrolled worker-node credential returned by `Request::ExchangeBootstrapToken`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCredIssued {
    pub version: u32,
    pub token: String,
    pub enrollment_id: String,
    pub ns: String,
    pub node_id: String,
    pub cluster: String,
    pub tenant: String,
    pub instance_id: String,
    pub scope: RemoteScope,
    pub lease_seconds: u64,
    pub expires: u64,
}

/// Wire request envelope for `/api/service-auth`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum Request {
    Hello(Hello),
    AttachInstance(AttachInstance),
    MintServiceCred(MintServiceCred),
    DeriveServiceCred(DeriveServiceCred),
    RenewInstance(RenewInstance),
    RevokeTokens(RevokeTokens),
    DetachInstance(DetachInstance),
    SetRemoteIoQuota(RemoteIoQuota),
    MintBootstrapToken(MintBootstrapToken),
    ExchangeBootstrapToken(ExchangeBootstrapToken),
    RevokeNode(RevokeNode),
}

/// Wire response envelope for `/api/service-auth`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum Response {
    Welcome(Welcome),
    Attached(AttachResult),
    Cred(ServiceCredIssued),
    Renewed(RenewResult),
    Revoked { count: usize },
    Detached { revoked: usize },
    QuotaSet,
    BootstrapToken(BootstrapTokenIssued),
    NodeEnrolled(NodeCredIssued),
    NodeRevoked { revoked: usize },
}

fn default_bootstrap_ttl() -> u64 {
    300
}

fn default_true() -> bool {
    true
}

fn default_umask() -> u16 {
    0o022
}

/// Validate a `Hello` message for `Boundary::ServiceAuth` version `VERSION` (2).
/// Returns `Errno::EPROTONOSUPPORT` on boundary or version mismatch (Contract §2.10).
pub fn negotiate_hello(hello: &Hello) -> Result<Welcome, Error> {
    let ours = Hello {
        boundary: Boundary::ServiceAuth,
        versions: vec![VERSION],
    };
    let Some(version) = negotiate(&ours, hello) else {
        return Err(Error::because(
            Errno::EPROTONOSUPPORT,
            format!("ServiceAuth v{VERSION} required"),
        ));
    };
    Ok(Welcome {
        boundary: Boundary::ServiceAuth,
        version,
    })
}

/// Validate an identifier (`instance_id`, `host_proof`, etc.) for non-empty safe ASCII.
pub fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= ID_MAX
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_negotiation_accepts_v2_and_refuses_mismatch_with_eprotonosupport() {
        let ok = negotiate_hello(&Hello {
            boundary: Boundary::ServiceAuth,
            versions: vec![1, 2],
        })
        .unwrap();
        assert_eq!(ok.boundary, Boundary::ServiceAuth);
        assert_eq!(ok.version, 2);

        let old = negotiate_hello(&Hello {
            boundary: Boundary::ServiceAuth,
            versions: vec![1],
        })
        .unwrap_err();
        assert_eq!(old.errno, Errno::EPROTONOSUPPORT);

        let wrong_boundary = negotiate_hello(&Hello {
            boundary: Boundary::HostAdapter,
            versions: vec![2],
        })
        .unwrap_err();
        assert_eq!(wrong_boundary.errno, Errno::EPROTONOSUPPORT);
    }

    #[test]
    fn scope_attenuation_is_strictly_monotonic() {
        let parent = RemoteScope {
            cloud_fs: true,
            devices: vec!["archive".into(), "media".into()],
            containers: false,
            relay: true,
            ..Default::default()
        };
        let requested = RemoteScope {
            cloud_fs: true,
            devices: vec!["archive".into(), "snd".into()],
            containers: true,
            relay: false,
            ..Default::default()
        };
        let child = parent.attenuate_without_net(&requested);
        assert!(child.cloud_fs);
        assert_eq!(child.devices, vec!["archive".to_string()]);
        assert!(!child.containers);
        assert!(!child.relay);
    }

    #[test]
    fn contains_checks_wildcards_read_only_pins_and_optional_network_grants() {
        use crate::net_ctl::{EgressRule, HostMatch, NetScope, PortRange, TlsPolicy};
        use crate::overlay::OverlayScope;
        let parent = RemoteScope {
            volumes: true,
            volumes_ro: true,
            volume_ids: vec!["v".into()],
            registry_pull: true,
            registry_repos: vec!["team/*".into()],
            cluster_read: true,
            cluster_prefixes: vec!["nodes/*".into()],
            org_id: Some("org:test".into()),
            policy_epoch: Some(3),
            net: Some(NetScope {
                rules: vec![EgressRule {
                    host: HostMatch::Suffix("example.com".into()),
                    ports: vec![PortRange { start: 80, end: 90 }],
                    tls: TlsPolicy::Any,
                }],
                quota: Default::default(),
            }),
            overlay: Some(OverlayScope {
                allowed_peer_cidrs: vec!["10.0.0.0/8".into()],
                ..OverlayScope::default_network()
            }),
            ..Default::default()
        };
        let mut child = parent.clone();
        child.registry_repos = vec!["team/app".into()];
        child.cluster_prefixes = vec!["nodes/n1".into()];
        let rule = &mut child.net.as_mut().unwrap().rules[0];
        rule.host = HostMatch::Exact("app.example.com".into());
        rule.ports = vec![PortRange { start: 82, end: 82 }];
        rule.tls = TlsPolicy::TlsOnly;
        child.overlay.as_mut().unwrap().allowed_peer_cidrs = vec!["10.2.3.0/24".into()];
        assert!(parent.contains(&child));
        assert!(!child.contains(&parent));
        assert!(!parent.contains(&RemoteScope {
            volumes_ro: false,
            ..child.clone()
        }));
        assert!(!parent.contains(&RemoteScope {
            volume_ids: vec![],
            ..child.clone()
        }));
        assert!(!parent.contains(&RemoteScope {
            org_id: None,
            ..child.clone()
        }));
        let offline = RemoteScope {
            net: None,
            overlay: None,
            ..child.clone()
        };
        assert!(parent.contains(&offline));
        assert!(!offline.contains(&child));
    }

    #[test]
    fn volume_grants_only_narrow() {
        let full = RemoteScope::full();
        let a = RemoteScope {
            volume_ids: vec!["a".into()],
            volumes_ro: true,
            ..full.clone()
        };
        let b = RemoteScope {
            volume_ids: vec!["b".into()],
            ..full.clone()
        };
        assert_eq!(a.attenuate_without_net(&full), a);
        assert_eq!(full.attenuate_without_net(&a), a);
        assert!(!a.allows_volume("a", true));
        assert!(a.allows_volume("a", false));
        assert!(!a.attenuate_without_net(&b).volumes);
        assert!(
            !a.attenuate_without_net(&b)
                .attenuate_without_net(&full)
                .volumes
        );
    }

    #[test]
    fn registry_scope_attenuation_is_exact_and_monotonic() {
        let full = RemoteScope::full();
        assert!(full.allows_registry("team/app", false));
        assert!(full.allows_registry("team/app", true));
        assert!(!full.is_empty());

        let team_ro = RemoteScope {
            registry_pull: true,
            registry_push: false,
            registry_repos: vec!["team/*".into()],
            ..Default::default()
        };
        assert!(!team_ro.is_empty());
        assert!(team_ro.allows_registry("team/app", false));
        assert!(team_ro.allows_registry("team/sub/app", false));
        assert!(!team_ro.allows_registry("team/app", true));
        assert!(!team_ro.allows_registry("team", false));
        assert!(!team_ro.allows_registry("other/app", false));

        // Full -> team_ro narrows cleanly
        let n1 = full.attenuate_without_net(&team_ro);
        assert_eq!(n1, team_ro);
        // Attempting to widen back with full never grants push or other repos
        let n2 = team_ro.attenuate_without_net(&full);
        assert_eq!(n2, team_ro);

        // prefix/* ∩ exact -> exact
        let exact_app = RemoteScope {
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["team/app".into()],
            ..Default::default()
        };
        let inter1 = team_ro.attenuate_without_net(&exact_app);
        assert!(inter1.registry_pull);
        assert!(!inter1.registry_push);
        assert_eq!(inter1.registry_repos, vec!["team/app".to_string()]);

        // exact ∩ prefix/* -> exact
        let inter2 = exact_app.attenuate_without_net(&team_ro);
        assert!(inter2.registry_pull);
        assert!(!inter2.registry_push);
        assert_eq!(inter2.registry_repos, vec!["team/app".to_string()]);

        // a/* ∩ a/b/* -> a/b/*
        let a_glob = RemoteScope {
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["a/*".into()],
            ..Default::default()
        };
        let ab_glob = RemoteScope {
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["a/b/*".into()],
            ..Default::default()
        };
        assert_eq!(a_glob.attenuate_without_net(&ab_glob).registry_repos, vec!["a/b/*"]);
        assert_eq!(ab_glob.attenuate_without_net(&a_glob).registry_repos, vec!["a/b/*"]);

        // Disjoint repos collapse BOTH registry_pull and registry_push to false
        let other = RemoteScope {
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["other/*".into()],
            ..Default::default()
        };
        let disjoint = a_glob.attenuate_without_net(&other);
        assert!(!disjoint.registry_pull);
        assert!(!disjoint.registry_push);
        assert!(disjoint.registry_repos.is_empty());
        // Never revives on subsequent attenuation
        let after_disjoint = disjoint.attenuate_without_net(&full);
        assert!(!after_disjoint.registry_pull);
        assert!(!after_disjoint.registry_push);
    }

    #[test]
    fn cluster_scope_attenuation_is_exact_and_monotonic() {
        assert!(valid_cluster_record_id("node-1"));
        assert!(valid_cluster_record_id("wl:2@v1.0_a"));
        assert!(!valid_cluster_record_id(""));
        assert!(!valid_cluster_record_id("."));
        assert!(!valid_cluster_record_id(".."));
        assert!(!valid_cluster_record_id("a/b"));

        assert!(valid_cluster_prefix_pattern("nodes/*"));
        assert!(valid_cluster_prefix_pattern("nodes/"));
        assert!(valid_cluster_prefix_pattern("nodes/n1"));
        assert!(!valid_cluster_prefix_pattern(""));
        assert!(!valid_cluster_prefix_pattern("/nodes/*"));
        assert!(!valid_cluster_prefix_pattern("*"));
        assert!(!valid_cluster_prefix_pattern("nodes/../x"));
        assert!(!valid_cluster_prefix_pattern("nodes//a"));

        assert!(cluster_prefix_matches("nodes/*", "nodes/n1"));
        assert!(cluster_prefix_matches("nodes/", "nodes/n1"));
        assert!(!cluster_prefix_matches("nodes/*", "nodes"));
        assert!(!cluster_prefix_matches("nodes/*", "nodes2/n1"));
        assert!(cluster_prefix_matches("nodes/n1", "nodes/n1"));
        assert!(!cluster_prefix_matches("nodes/n1", "nodes/n1/sub"));

        assert!(cluster_prefix_covers("a/*", "a/b/*"));
        assert!(cluster_prefix_covers("a/*", "a/b/c"));
        assert!(cluster_prefix_covers("a/*", "a/"));
        assert!(cluster_prefix_covers("a/", "a/*"));
        assert!(!cluster_prefix_covers("a/b/*", "a/*"));
        assert!(!cluster_prefix_covers("a/b", "a/b/*"));

        let full = RemoteScope::full();
        assert!(full.cluster_compact);
        assert!(full.has_cluster());
        assert!(!full.is_empty());

        // Prefix restriction drops cluster_compact automatically.
        let prefixed = RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_watch: true,
            cluster_lease: true,
            cluster_compact: true,
            cluster_prefixes: vec!["workloads/*".into()],
            ..Default::default()
        };
        let n1 = full.attenuate_without_net(&prefixed);
        assert!(n1.cluster_read && n1.cluster_write && n1.cluster_watch && n1.cluster_lease);
        assert!(!n1.cluster_compact);
        assert_eq!(n1.cluster_prefixes, vec!["workloads/*"]);
        assert_eq!(n1.attenuate_without_net(&full), n1);

        // Node binding narrows monotonically and drops cluster_compact.
        let node1 = RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_lease: true,
            cluster_compact: true,
            cluster_node_id: Some("node-1".into()),
            ..Default::default()
        };
        let bound = full.attenuate_without_net(&node1);
        assert!(bound.cluster_read && bound.cluster_write && bound.cluster_lease);
        assert!(!bound.cluster_compact);
        assert_eq!(bound.cluster_node_id.as_deref(), Some("node-1"));
        assert_eq!(bound.attenuate_without_net(&full), bound);

        // Conflicting node IDs collapse all cluster capabilities and clear node_id.
        let node2 = RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_lease: true,
            cluster_node_id: Some("node-2".into()),
            ..Default::default()
        };
        let conflict = bound.attenuate_without_net(&node2);
        assert!(!conflict.has_cluster());
        assert!(conflict.cluster_node_id.is_none());
        assert!(conflict.cluster_prefixes.is_empty());
        assert!(!conflict.attenuate_without_net(&full).has_cluster());

        // Disjoint prefixes collapse all cluster capabilities and clear prefixes.
        let other_prefix = RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_prefixes: vec!["nodes/*".into()],
            ..Default::default()
        };
        let disjoint = n1.attenuate_without_net(&other_prefix);
        assert!(!disjoint.has_cluster());
        assert!(disjoint.cluster_prefixes.is_empty());
        assert!(!disjoint.attenuate_without_net(&full).has_cluster());

        // Invalid requested node_id or prefix fails closed.
        let bad_node = RemoteScope {
            cluster_read: true,
            cluster_node_id: Some("../evil".into()),
            ..Default::default()
        };
        assert!(!full.attenuate_without_net(&bad_node).has_cluster());
        let bad_prefix = RemoteScope {
            cluster_read: true,
            cluster_prefixes: vec!["/t/u0/secret".into()],
            ..Default::default()
        };
        assert!(!full.attenuate_without_net(&bad_prefix).has_cluster());

        // Mixed [valid, invalid] or > CLUSTER_MAX_PREFIX_GRANTS prefixes fail closed (never revive).
        let mixed_parent = RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_prefixes: vec!["workloads/*".into(), "/t/u0/evil".into()],
            ..Default::default()
        };
        assert!(!mixed_parent.attenuate_without_net(&full).has_cluster());
        assert!(!full.attenuate_without_net(&mixed_parent).has_cluster());

        let oversized = RemoteScope {
            cluster_read: true,
            cluster_prefixes: (0..=crate::cluster_state::CLUSTER_MAX_PREFIX_GRANTS)
                .map(|i| format!("p{i}/*"))
                .collect(),
            ..Default::default()
        };
        assert!(!oversized.attenuate_without_net(&full).has_cluster());
        assert!(!full.attenuate_without_net(&oversized).has_cluster());

        // Intersection whose result would exceed CLUSTER_MAX_PREFIX_GRANTS also fails closed.
        let mut p_many = vec!["a/*".to_string()];
        p_many.extend((0..20).map(|i| format!("b/k{i}")));
        let mut r_many = vec!["b/*".to_string()];
        r_many.extend((0..20).map(|i| format!("a/k{i}")));
        let parent_many = RemoteScope {
            cluster_read: true,
            cluster_prefixes: p_many,
            ..Default::default()
        };
        let req_many = RemoteScope {
            cluster_read: true,
            cluster_prefixes: r_many,
            ..Default::default()
        };
        let overflow_inter = parent_many.attenuate_without_net(&req_many);
        assert!(!overflow_inter.has_cluster());
        assert!(overflow_inter.cluster_prefixes.is_empty());
    }

    #[test]
    fn request_and_response_round_trip() {
        let req = Request::AttachInstance(AttachInstance {
            instance: InstanceIdentity {
                instance: "inst-abc".into(),
                host: "browser".into(),
            },
            host_proof: "proof-deadbeef".into(),
        });
        let raw = serde_json::to_string(&req).unwrap();
        assert_eq!(serde_json::from_str::<Request>(&raw).unwrap(), req);

        let resp = Response::Attached(AttachResult {
            version: VERSION,
            instance_id: "inst-abc".into(),
            lease_seconds: INSTANCE_LEASE_SECONDS,
            host_epoch: 1,
        });
        let raw_resp = serde_json::to_string(&resp).unwrap();
        assert_eq!(serde_json::from_str::<Response>(&raw_resp).unwrap(), resp);
    }

    #[test]
    fn node_ceiling_is_strictly_bounded_and_monotonic() {
        let ceil = RemoteScope::node_ceiling("node-alpha");
        assert!(!ceil.cloud_fs);
        assert!(ceil.devices.is_empty());
        assert!(!ceil.containers);
        assert!(!ceil.relay);
        assert!(!ceil.cluster_compact);
        assert!(ceil.volumes && ceil.volumes_ro);
        assert!(ceil.allows_volume("vol-1", false));
        assert!(!ceil.allows_volume("vol-1", true));
        assert!(ceil.registry_pull && ceil.registry_push);
        assert!(
            ceil.cluster_read && ceil.cluster_write && ceil.cluster_watch && ceil.cluster_lease
        );
        assert_eq!(ceil.cluster_node_id.as_deref(), Some("node-alpha"));
        assert!(ceil.allows_cluster_prefix("nodes/node-alpha"));
        assert!(ceil.allows_cluster_prefix("nodes/node-beta"));
        assert!(ceil.allows_cluster_prefix("node-meta/node-alpha"));
        assert!(!ceil.allows_cluster_prefix("node-meta/node-beta"));
        assert!(ceil.allows_cluster_prefix("workloads/wl-1"));
        assert!(ceil.allows_cluster_prefix("attempts/wl-1/1"));
        assert!(ceil.allows_cluster_prefix("results/wl-1"));
        assert!(ceil.allows_cluster_prefix("outbox/ob-1"));
        assert!(!ceil.allows_cluster_prefix("secrets/root"));

        assert!(ceil.allows_cluster_prefix("overlay/ipam/v4/10-64-0-2"));
        assert!(ceil.has_overlay());

        // Intersecting with `RemoteScope::full()` NEVER widens any capability, and strips
        // `overlay` because `RemoteScope::full()` is strictly default-deny for `overlay`.
        let full = RemoteScope::full();
        let mut ceil_no_overlay = ceil.clone();
        ceil_no_overlay.overlay = None;
        assert_eq!(ceil.attenuate_without_net(&full), ceil_no_overlay);
        assert_eq!(full.attenuate_without_net(&ceil), ceil_no_overlay);

        // Requesting another node's ID collapses all cluster capabilities.
        let spoof = RemoteScope {
            cluster_read: true,
            cluster_write: true,
            cluster_node_id: Some("node-beta".into()),
            ..Default::default()
        };
        let denied = ceil.attenuate_without_net(&spoof);
        assert!(!denied.has_cluster());
        assert!(denied.cluster_node_id.is_none());

        // Per-attempt derived storage credential strips ALL cluster & cloud_fs rights.
        let attempt_req = RemoteScope {
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["tasks/*".into()],
            volumes: true,
            volumes_ro: true,
            ..Default::default()
        };
        let attempt = ceil.attenuate_without_net(&attempt_req);
        assert!(!attempt.has_cluster());
        assert!(!attempt.cloud_fs);
        assert!(attempt.registry_pull && attempt.registry_push);
        assert_eq!(attempt.registry_repos, vec!["tasks/*"]);
        assert!(attempt.volumes && attempt.volumes_ro);
        assert!(!attempt.attenuate_without_net(&full).has_cluster());

        // Invalid node_id produces an empty scope.
        assert!(RemoteScope::node_ceiling("../evil").is_empty());

        // Round-trip new bootstrap & node revocation envelopes.
        let req = Request::MintBootstrapToken(MintBootstrapToken {
            instance_id: "inst-1".into(),
            host_proof: "proof-1".into(),
            node_id: "node-alpha".into(),
            cluster: "default".into(),
            ttl_secs: 120,
            scope: ceil.clone(),
            sudo: false,
        });
        assert_eq!(
            serde_json::from_str::<Request>(&serde_json::to_string(&req).unwrap()).unwrap(),
            req
        );
        let ex = Request::ExchangeBootstrapToken(ExchangeBootstrapToken {
            bootstrap_token: "osbt_0123".into(),
            instance: InstanceIdentity {
                instance: "inst-node".into(),
                host: "os-native".into(),
            },
            host_proof: "proof-node".into(),
        });
        assert_eq!(
            serde_json::from_str::<Request>(&serde_json::to_string(&ex).unwrap()).unwrap(),
            ex
        );
        let rev = Request::RevokeNode(RevokeNode {
            instance_id: "inst-1".into(),
            host_proof: "proof-1".into(),
            node_id: "node-alpha".into(),
            enrollment_id: Some("enr-1".into()),
        });
        assert_eq!(
            serde_json::from_str::<Request>(&serde_json::to_string(&rev).unwrap()).unwrap(),
            rev
        );
    }

    #[test]
    fn tenant_sysroot_pinning_is_monotonic_and_fails_closed_on_mismatch() {
        let base = RemoteScope {
            cloud_fs: true,
            volumes: true,
            org_id: Some("org:acme".into()),
            namespace_id: Some("ns:acme:prod".into()),
            ..Default::default()
        };
        // Narrowing from org+ns to a specific sysroot + RO succeeds.
        let req = RemoteScope {
            cloud_fs: true,
            volumes: true,
            sysroot_id: Some("sr:acme:prod:web".into()),
            sysroot_ro: true,
            ..Default::default()
        };
        let pinned = base.attenuate_without_net(&req);
        assert!(pinned.cloud_fs);
        assert!(pinned.volumes);
        assert_eq!(pinned.org_id.as_deref(), Some("org:acme"));
        assert_eq!(pinned.namespace_id.as_deref(), Some("ns:acme:prod"));
        assert_eq!(pinned.sysroot_id.as_deref(), Some("sr:acme:prod:web"));
        assert!(pinned.sysroot_ro);

        // Cannot clear sysroot_ro or switch orgs.
        let re_rw = pinned.attenuate_without_net(&RemoteScope::full());
        assert!(re_rw.sysroot_ro);
        assert_eq!(re_rw.org_id.as_deref(), Some("org:acme"));
        assert_eq!(re_rw.sysroot_id.as_deref(), Some("sr:acme:prod:web"));

        let cross_org = pinned.attenuate_without_net(&RemoteScope {
            cloud_fs: true,
            volumes: true,
            org_id: Some("org:other".into()),
            ..Default::default()
        });
        assert!(cross_org.is_empty());
        assert!(cross_org.org_id.is_none());
    }

    #[test]
    fn remote_scope_and_service_auth_requests_reject_unknown_fields() {
        // Valid minimal & scoped payloads succeed.
        assert_eq!(
            serde_json::from_str::<RemoteScope>("{}").unwrap(),
            RemoteScope::default()
        );
        let valid_scope: RemoteScope = serde_json::from_str(
            r#"{"volumes":true,"volume_ids":["v1"],"volumes_ro":true,"registry_pull":true,"registry_repos":["team/*"]}"#,
        )
        .unwrap();
        assert_eq!(valid_scope.volume_ids, vec!["v1"]);
        assert!(valid_scope.volumes_ro);

        // Misspelled security-sensitive restriction fields MUST fail closed instead of silently
        // widening scope (e.g. `volume_id` instead of `volume_ids` would otherwise default to
        // empty = all tenant volumes!).
        for bad_scope in [
            r#"{"volumes":true,"volume_id":["v1"]}"#,
            r#"{"volumes":true,"volume_ids":["v1"],"volumes_readonly":true}"#,
            r#"{"registry_pull":true,"registry_repo":["team/*"]}"#,
            r#"{"cluster_read":true,"cluster_prefix":["nodes/*"]}"#,
            r#"{"cloud_fs":true,"sysroot_readonly":true}"#,
            r#"{"cloud_fs":true,"org":"org:acme"}"#,
            r#"{"unknown_flag":true}"#,
        ] {
            assert!(
                serde_json::from_str::<RemoteScope>(bad_scope).is_err(),
                "RemoteScope must reject unknown field in {bad_scope}"
            );
        }

        // Containing ServiceAuth v2 request structs MUST also reject unknown fields (top-level and
        // nested inside `scope`).
        for bad_req in [
            r#"{"attach_instance":{"instance":{"instance":"i","host":"h"},"host_proof":"p","extra":1}}"#,
            r#"{"mint_service_cred":{"instance_id":"i","host_proof":"p","extra":1}}"#,
            r#"{"mint_service_cred":{"instance_id":"i","host_proof":"p","scope":{"volumes":true,"volume_id":["v1"]}}}"#,
            r#"{"derive_service_cred":{"instance_id":"i","host_proof":"p","parent_token":"t","requested_expiry":123}}"#,
            r#"{"derive_service_cred":{"instance_id":"i","host_proof":"p","parent_token":"t","scope":{"volumes":true,"volume_id":["v1"]}}}"#,
            r#"{"renew_instance":{"instance_id":"i","host_proof":"p","active_tokens":[],"extra":1}}"#,
            r#"{"revoke_tokens":{"instance_id":"i","host_proof":"p","tokens":[],"extra":1}}"#,
            r#"{"detach_instance":{"instance_id":"i","host_proof":"p","extra":1}}"#,
            r#"{"set_remote_io_quota":{"instance_id":"i","host_proof":"p","token":"t","cgroup":"/user","extra":1}}"#,
            r#"{"mint_bootstrap_token":{"instance_id":"i","host_proof":"p","node_id":"n1","extra":1}}"#,
            r#"{"mint_bootstrap_token":{"instance_id":"i","host_proof":"p","node_id":"n1","scope":{"cluster_read":true,"cluster_prefix":["nodes/*"]}}}"#,
            r#"{"exchange_bootstrap_token":{"bootstrap_token":"osbt_1","instance":{"instance":"i","host":"h"},"host_proof":"p","extra":1}}"#,
            r#"{"revoke_node":{"instance_id":"i","host_proof":"p","node_id":"n1","extra":1}}"#,
        ] {
            assert!(
                serde_json::from_str::<Request>(bad_req).is_err(),
                "ServiceAuth Request must reject unknown field in {bad_req}"
            );
        }
    }

    #[test]
    fn derive_service_cred_requested_expires_round_trip() {
        let without = DeriveServiceCred {
            instance_id: "inst-1".into(),
            host_proof: "proof-1".into(),
            parent_token: "parent-tok".into(),
            scope: RemoteScope::cloud_only(),
            cloud_access: true,
            umask: None,
            cgroup: Some("/user".into()),
            revoke_parent: false,
            rbps: None,
            wbps: None,
            requested_expires: None,
        };
        let raw_without = serde_json::to_string(&Request::DeriveServiceCred(without.clone())).unwrap();
        assert!(
            !raw_without.contains("requested_expires"),
            "None requested_expires must be omitted on the wire: {raw_without}"
        );
        assert_eq!(
            serde_json::from_str::<Request>(&raw_without).unwrap(),
            Request::DeriveServiceCred(without.clone())
        );

        let with = DeriveServiceCred {
            requested_expires: Some(1_700_000_120),
            ..without
        };
        let raw_with = serde_json::to_string(&Request::DeriveServiceCred(with.clone())).unwrap();
        assert!(raw_with.contains("\"requested_expires\":1700000120"));
        assert_eq!(
            serde_json::from_str::<Request>(&raw_with).unwrap(),
            Request::DeriveServiceCred(with)
        );
    }

    #[test]
    fn r2_h13_ro_volume_ids_keeps_esp_read_only_alongside_rw_root() {
        let unioned = RemoteScope {
            volumes: true,
            volumes_ro: false,
            volume_ids: vec!["sr_acme_default_root".into(), "sr_acme_default_esp".into()],
            ro_volume_ids: vec!["sr_acme_default_esp".into()],
            ..Default::default()
        };
        assert!(unioned.allows_volume("sr_acme_default_root", true));
        assert!(unioned.allows_volume("sr_acme_default_root", false));
        assert!(unioned.allows_volume("sr_acme_default_esp", false));
        assert!(!unioned.allows_volume("sr_acme_default_esp", true));
        assert!(unioned.is_volume_read_only("sr_acme_default_esp"));
        assert!(!unioned.is_volume_read_only("sr_acme_default_root"));

        // Attenuation preserves ro_volume_ids monotonically on ESP and drops unused entries when
        // narrowing exclusively to the writable root.
        let esp_req = RemoteScope {
            volumes: true,
            volumes_ro: false,
            volume_ids: vec!["sr_acme_default_esp".into()],
            ..Default::default()
        };
        let esp_derived = unioned.attenuate_without_net(&esp_req);
        assert!(!esp_derived.allows_volume("sr_acme_default_esp", true));
        assert!(esp_derived.allows_volume("sr_acme_default_esp", false));
        assert_eq!(esp_derived.ro_volume_ids, vec!["sr_acme_default_esp"]);

        let root_req = RemoteScope {
            volumes: true,
            volumes_ro: false,
            volume_ids: vec!["sr_acme_default_root".into()],
            ..Default::default()
        };
        let root_derived = unioned.attenuate_without_net(&root_req);
        assert!(root_derived.allows_volume("sr_acme_default_root", true));
        assert!(!root_derived.allows_volume("sr_acme_default_esp", false));
        assert!(root_derived.is_volume_read_only("sr_acme_default_esp"));
        assert_eq!(
            root_derived.ro_volume_ids,
            vec!["sr_acme_default_esp"],
            "R5-H5: narrowing volume_ids to a writable sibling must retain inherited ro_volume_ids"
        );
        // Dropping an inherited ro_volume_id when narrowing volume_ids must fail contains().
        let dropped_ro_root = RemoteScope {
            ro_volume_ids: Vec::new(),
            ..root_derived.clone()
        };
        assert!(!unioned.contains(&dropped_ro_root));
        // Chained attenuation: `[esp, root]` -> `[root]` -> `volumes: false` control-plane scope
        // must STILL carry `sr_acme_default_esp` in `ro_volume_ids`.
        let root_with_cfs = RemoteScope {
            cloud_fs: true,
            ..unioned.clone()
        }
        .attenuate_without_net(&RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["sr_acme_default_root".into()],
            ..Default::default()
        });
        assert_eq!(root_with_cfs.volume_ids, vec!["sr_acme_default_root"]);
        assert_eq!(root_with_cfs.ro_volume_ids, vec!["sr_acme_default_esp"]);
        let chained_ctrl = root_with_cfs.attenuate_without_net(&RemoteScope {
            cloud_fs: true,
            ..Default::default()
        });
        assert!(!chained_ctrl.volumes);
        assert!(chained_ctrl.volume_ids.is_empty());
        assert_eq!(chained_ctrl.ro_volume_ids, vec!["sr_acme_default_esp"]);
        assert!(root_with_cfs.contains(&chained_ctrl));

        // `contains` rejects widening an ro_volume_id back to writable!
        let widened = RemoteScope {
            ro_volume_ids: Vec::new(),
            ..unioned.clone()
        };
        assert!(!unioned.contains(&widened));
        assert!(unioned.contains(&esp_derived));
        assert!(unioned.contains(&root_derived));

        // Phase 3 R5 (R4-H11): Dropping `volumes: false` clears `volume_ids` while monotonically
        // preserving `ro_volume_ids` as a standalone write-denial list for sysroot/IAM mutations.
        let ctrl = RemoteScope {
            cloud_fs: true,
            ..Default::default()
        };
        let parent_full = RemoteScope {
            cloud_fs: true,
            ..unioned.clone()
        };
        let stripped = parent_full.attenuate_without_net(&ctrl);
        assert!(!stripped.volumes);
        assert!(stripped.volume_ids.is_empty());
        assert_eq!(stripped.ro_volume_ids, vec!["sr_acme_default_esp"]);
        assert!(parent_full.contains(&stripped));
        assert!(
            !parent_full.contains(&ctrl),
            "dropping ro_volume_ids on volumes=false cloud_fs scope must fail contains()"
        );
        assert_eq!(parent_full.attenuate_without_net(&stripped), stripped);
        assert!(parent_full.contains(&RemoteScope::default()));
        // Standalone `ro_volume_ids` merges monotonically across further attenuation.
        let extra_ro = RemoteScope {
            cloud_fs: true,
            ro_volume_ids: vec!["sr_acme_default_esp2".into()],
            ..Default::default()
        };
        let merged = stripped.attenuate_without_net(&extra_ro);
        assert_eq!(
            merged.ro_volume_ids,
            vec!["sr_acme_default_esp", "sr_acme_default_esp2"]
        );
        assert!(stripped.contains(&merged));
        assert!(!merged.contains(&stripped));
    }

    #[test]
    fn r7_r6_h12_preserves_volume_pin_for_control() {
        let parent = RemoteScope {
            volumes: true,
            volume_ids: vec!["v1".into()],
            cloud_fs: true,
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["acme/*".into()],
            containers: true,
            relay: true,
            cluster_read: true,
            ..Default::default()
        };
        for req in [
            RemoteScope {
                volumes: false,
                cloud_fs: true,
                ..Default::default()
            },
            RemoteScope {
                volumes: true,
                volume_ids: vec!["v2".into()],
                cloud_fs: true,
                ..Default::default()
            },
            RemoteScope {
                volumes: false,
                registry_pull: true,
                ..Default::default()
            },
            RemoteScope {
                volumes: false,
                registry_push: true,
                registry_repos: vec!["acme/*".into()],
                ..Default::default()
            },
            RemoteScope {
                volumes: false,
                containers: true,
                ..Default::default()
            },
            RemoteScope {
                volumes: false,
                relay: true,
                ..Default::default()
            },
            RemoteScope {
                volumes: false,
                cluster_read: true,
                ..Default::default()
            },
        ] {
            let eff = parent.attenuate_without_net(&req);
            assert!(
                !parent.preserves_volume_pin_for_control(&req, &eff),
                "expected rejection for req={req:?} -> eff={eff:?}"
            );
        }
        let same_vol = RemoteScope {
            volumes: true,
            volume_ids: vec!["v1".into()],
            cloud_fs: true,
            ..Default::default()
        };
        assert!(
            parent.preserves_volume_pin_for_control(&same_vol, &parent.attenuate_without_net(&same_vol))
        );
        let single_repo = RemoteScope {
            volumes: false,
            registry_pull: true,
            registry_repos: vec!["acme/app".into()],
            ..Default::default()
        };
        assert!(parent.preserves_volume_pin_for_control(
            &single_repo,
            &parent.attenuate_without_net(&single_repo)
        ));
        // R8-H3: Symmetric check rejects intersecting a `volumes: false` `cloud_fs` parent with a
        // volume-pinned request/cap that would erase `requested.volume_ids` while keeping control.
        let unpinned_cfs = RemoteScope {
            cloud_fs: true,
            volumes: false,
            ..Default::default()
        };
        let pinned_req = RemoteScope {
            cloud_fs: true,
            volumes: true,
            volume_ids: vec!["v1".into()],
            ..Default::default()
        };
        let dropped_req_eff = unpinned_cfs.attenuate_without_net(&pinned_req);
        assert!(dropped_req_eff.volume_ids.is_empty() && dropped_req_eff.cloud_fs);
        assert!(!unpinned_cfs.preserves_volume_pin_for_control(&pinned_req, &dropped_req_eff));
        assert!(!pinned_req.preserves_volume_pin_for_control(&unpinned_cfs, &dropped_req_eff));
    }
}
