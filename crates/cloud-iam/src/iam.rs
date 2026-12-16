//! GCP-Style IAM, Governed Tags, Safe CEL-Subset Conditions, Explicit Deny,
//! and OS Login POSIX Identity / `root_squash` ABI (`#116` Track B Phase B2).
//!
//! Pure, deterministic, ReDoS-free types and evaluators shared across the Cloudflare Worker
//! (`crates/worker`) and userspace CLI (`crates/utilities/src/iamctl.rs`).
use abi::sysroot::{OrgRole, valid_slug};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------------------
// Constants & Validation Limits
// ---------------------------------------------------------------------------

pub const MAX_CONDITION_LEN: usize = 512;
pub const MAX_CONDITION_TOKENS: usize = 128;
pub const MAX_CONDITION_DEPTH: usize = 16;
pub const MAX_ROLE_PERMISSIONS: usize = 64;
pub const MAX_DESCRIPTION_LEN: usize = 256;
pub const MAX_TITLE_LEN: usize = 128;
pub const MAX_DENY_PRINCIPALS: usize = 64;
pub const MAX_DENY_PERMISSIONS: usize = 64;
pub const MAX_DENY_RULES_PER_POLICY: usize = 16;
pub const MAX_TAG_SHORT_NAME_LEN: usize = 63;

/// Base POSIX UID/GID for GCP OS Login cloud users (disjoint from local 0..999 & 1000..99999).
pub const OSLOGIN_UID_BASE: u32 = 100_000;
/// Base POSIX GID for GCP OS Login org groups.
pub const OSLOGIN_GROUP_GID_BASE: u32 = 150_000;
/// Base POSIX UID/GID for Service Accounts (Phase B3).
pub const OSLOGIN_SA_UID_BASE: u32 = 200_000;
/// Squashed UID/GID used when `root_squash` strips remote `uid 0` without `sysroot.roots.posix_root`.
pub const OSLOGIN_NOBODY_UID: u32 = 65_534;
pub const OSLOGIN_NOBODY_GID: u32 = 65_534;
/// Default synthetic writer GID on secondary `cloudfs` sysroots.
pub const OSLOGIN_DEFAULT_WRITER_GID: u32 = 2_000;
/// Minimum permitted explicit `fs_group` GID (excludes system GIDs `0..1000`).
pub const OSLOGIN_FSGROUP_MIN: u32 = 1_000;
/// Maximum permitted explicit `fs_group` GID (strictly below `OSLOGIN_NOBODY_GID = 65_534`,
/// and disjoint from OS Login user `100_000+`, org-group `150_000+`, and SA `200_000+` ranges).
pub const OSLOGIN_FSGROUP_MAX: u32 = OSLOGIN_NOBODY_GID - 1;

/// Returns `true` iff `gid` is in the permitted non-reserved `fs_group` range (`1000..65534`).
pub const fn valid_fs_group(gid: u32) -> bool {
    gid >= OSLOGIN_FSGROUP_MIN && gid <= OSLOGIN_FSGROUP_MAX
}

// ---------------------------------------------------------------------------
// Canonical Permissions Catalog
// ---------------------------------------------------------------------------

// Varlink / ACP Control-Plane Permissions (Phase 6 #137)
pub const PERM_VARLINK_INTROSPECT: &str = "varlink.introspect";
pub const PERM_VARLINK_MANAGER_READ: &str = "varlink.manager.read";
pub const PERM_VARLINK_MANAGER_MANAGE: &str = "varlink.manager.manage";
pub const PERM_VARLINK_BOOT_READ: &str = "varlink.boot.read";
pub const PERM_VARLINK_BOOT_MANAGE: &str = "varlink.boot.manage";
pub const PERM_VARLINK_BOOT_FACTORY_RESET: &str = "varlink.boot.factory_reset";
pub const PERM_VARLINK_SYSUPDATE_READ: &str = "varlink.sysupdate.read";
pub const PERM_VARLINK_SYSUPDATE_MANAGE: &str = "varlink.sysupdate.manage";
pub const PERM_VARLINK_EXT_READ: &str = "varlink.ext.read";
pub const PERM_VARLINK_EXT_MANAGE: &str = "varlink.ext.manage";
pub const PERM_VARLINK_HOME_READ: &str = "varlink.home.read";
pub const PERM_VARLINK_HOME_MANAGE: &str = "varlink.home.manage";
pub const PERM_VARLINK_CREDS_READ: &str = "varlink.credentials.read";
pub const PERM_VARLINK_CREDS_MANAGE: &str = "varlink.credentials.manage";
pub const PERM_VARLINK_REPART_READ: &str = "varlink.repart.read";
pub const PERM_VARLINK_REPART_MANAGE: &str = "varlink.repart.manage";

pub const ALL_PERMISSIONS: &[&str] = &[
    // Organization & Membership
    "org.get",
    "org.members.list",
    "org.members.manage",
    "org.owners.manage",
    "org.groups.list",
    "org.groups.manage",
    // IAM Roles, Policies, Deny, Tags, OS Login, Service Accounts, Audit
    "iam.roles.list",
    "iam.roles.manage",
    "iam.policies.get",
    "iam.policies.set",
    "iam.policies.test",
    "iam.deny.get",
    "iam.deny.set",
    "iam.tags.list",
    "iam.tags.manage",
    "iam.tags.bind",
    "iam.oslogin.get",
    "iam.oslogin.manage",
    "iam.serviceAccounts.list",
    "iam.serviceAccounts.manage",
    "iam.serviceAccounts.actAs",
    "iam.audit.read",
    // Namespaces
    "namespace.list",
    "namespace.create",
    "namespace.delete",
    // Sysroots
    "sysroot.roots.list",
    "sysroot.roots.create",
    "sysroot.roots.mount_ro",
    "sysroot.roots.mount_rw",
    "sysroot.roots.snapshot",
    "sysroot.roots.fork",
    "sysroot.roots.delete",
    "sysroot.roots.posix_root",
    // Volumes
    "volume.read",
    "volume.write",
    "volume.admin",
    // OCI Registry
    "registry.pull",
    "registry.push",
    "registry.admin",
    // ClusterState
    "cluster.read",
    "cluster.write",
    "cluster.watch",
    "cluster.lease",
    "cluster.compact",
    "cluster.admin",
    // Relay
    "relay.use",
    // Varlink / ACP Control Plane (Phase 6 #137)
    PERM_VARLINK_INTROSPECT,
    PERM_VARLINK_MANAGER_READ,
    PERM_VARLINK_MANAGER_MANAGE,
    PERM_VARLINK_BOOT_READ,
    PERM_VARLINK_BOOT_MANAGE,
    PERM_VARLINK_BOOT_FACTORY_RESET,
    PERM_VARLINK_SYSUPDATE_READ,
    PERM_VARLINK_SYSUPDATE_MANAGE,
    PERM_VARLINK_EXT_READ,
    PERM_VARLINK_EXT_MANAGE,
    PERM_VARLINK_HOME_READ,
    PERM_VARLINK_HOME_MANAGE,
    PERM_VARLINK_CREDS_READ,
    PERM_VARLINK_CREDS_MANAGE,
    PERM_VARLINK_REPART_READ,
    PERM_VARLINK_REPART_MANAGE,
];

pub fn valid_permission(perm: &str) -> bool {
    ALL_PERMISSIONS.contains(&perm)
}

/// Permission pattern accepted inside Deny rules: either an exact permission in `ALL_PERMISSIONS`,
/// a wildcard `"*"`, or a service prefix wildcard `"sysroot.roots.*"` / `"iam.*"`.
pub fn valid_deny_permission_pattern(pat: &str) -> bool {
    if pat == "*" || valid_permission(pat) {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(".*") {
        let dot_prefix = format!("{prefix}.");
        return !prefix.is_empty()
            && ALL_PERMISSIONS
                .iter()
                .any(|p| p.starts_with(dot_prefix.as_str()));
    }
    false
}

pub fn deny_permission_matches(pat: &str, perm: &str) -> bool {
    if pat == "*" || pat == perm {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(".*") {
        let dot_prefix = format!("{prefix}.");
        return perm.starts_with(dot_prefix.as_str());
    }
    false
}

// ---------------------------------------------------------------------------
// Predefined Roles & Custom Roles
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleDescriptor {
    pub id: String,
    pub title: String,
    pub description: String,
    pub predefined: bool,
    pub permissions: Vec<String>,
}

pub const ROLE_OWNER: &str = "roles/owner";
pub const ROLE_ORG_ADMIN: &str = "roles/org.admin";
pub const ROLE_IAM_ADMIN: &str = "roles/iam.admin";
pub const ROLE_IAM_TAG_ADMIN: &str = "roles/iam.tagAdmin";
pub const ROLE_NAMESPACE_ADMIN: &str = "roles/namespace.admin";
pub const ROLE_SYSROOT_ADMIN: &str = "roles/sysroot.admin";
pub const ROLE_SYSROOT_WRITER: &str = "roles/sysroot.writer";
pub const ROLE_SYSROOT_READER: &str = "roles/sysroot.reader";
pub const ROLE_CLUSTER_OPERATOR: &str = "roles/cluster.operator";
pub const ROLE_REGISTRY_WRITER: &str = "roles/registry.writer";
pub const ROLE_REGISTRY_READER: &str = "roles/registry.reader";
pub const ROLE_OSLOGIN_USER: &str = "roles/oslogin.user";
pub const ROLE_OSLOGIN_ADMIN: &str = "roles/oslogin.admin";

/// Map a Phase B1 `OrgRole` membership entry to its baseline GCP-style predefined IAM role.
pub const fn org_role_to_iam_role(role: OrgRole) -> &'static str {
    match role {
        OrgRole::Owner => ROLE_OWNER,
        OrgRole::Admin => ROLE_ORG_ADMIN,
        OrgRole::Member => ROLE_SYSROOT_WRITER,
        OrgRole::Viewer => ROLE_SYSROOT_READER,
    }
}

pub fn predefined_roles() -> Vec<RoleDescriptor> {
    let all = |exclude: &[&str]| -> Vec<String> {
        ALL_PERMISSIONS
            .iter()
            .filter(|p| !exclude.contains(p))
            .map(|p| (*p).to_owned())
            .collect()
    };
    let list = |items: &[&str]| -> Vec<String> { items.iter().map(|p| (*p).to_owned()).collect() };
    vec![
        RoleDescriptor {
            id: ROLE_OWNER.into(),
            title: "Organization Owner".into(),
            description: "Full administrative control over the organization, IAM, tags, sysroots, and owners.".into(),
            predefined: true,
            permissions: all(&[]),
        },
        RoleDescriptor {
            id: ROLE_ORG_ADMIN.into(),
            title: "Organization Administrator".into(),
            description: "Full administrative control over the organization except managing Owners.".into(),
            predefined: true,
            permissions: all(&["org.owners.manage"]),
        },
        RoleDescriptor {
            id: ROLE_IAM_ADMIN.into(),
            title: "IAM Administrator".into(),
            description: "Manage custom IAM roles, Allow bindings, Deny policies, OS Login, and read audit logs.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "org.members.list",
                "org.groups.list",
                "iam.roles.list",
                "iam.roles.manage",
                "iam.policies.get",
                "iam.policies.set",
                "iam.policies.test",
                "iam.deny.get",
                "iam.deny.set",
                "iam.tags.list",
                "iam.oslogin.get",
                "iam.oslogin.manage",
                "iam.serviceAccounts.list",
                "iam.serviceAccounts.manage",
                "iam.audit.read",
            ]),
        },
        RoleDescriptor {
            id: ROLE_IAM_TAG_ADMIN.into(),
            title: "Governed Tag Administrator".into(),
            description: "Create Governed Tag keys/values and bind or unbind tags across Org, Namespace, and Sysroot resources.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "namespace.list",
                "sysroot.roots.list",
                "iam.tags.list",
                "iam.tags.manage",
                "iam.tags.bind",
            ]),
        },
        RoleDescriptor {
            id: ROLE_NAMESPACE_ADMIN.into(),
            title: "Namespace Administrator".into(),
            description: "Manage namespaces and all sysroots, volumes, registry repos, and cluster state within them.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "namespace.list",
                "namespace.create",
                "namespace.delete",
                "sysroot.roots.list",
                "sysroot.roots.create",
                "sysroot.roots.mount_ro",
                "sysroot.roots.mount_rw",
                "sysroot.roots.snapshot",
                "sysroot.roots.fork",
                "sysroot.roots.delete",
                "volume.read",
                "volume.write",
                "registry.pull",
                "registry.push",
                "cluster.read",
                "cluster.write",
                "cluster.watch",
                "cluster.lease",
                "relay.use",
                "iam.tags.list",
                "iam.oslogin.get",
            ]),
        },
        RoleDescriptor {
            id: ROLE_SYSROOT_ADMIN.into(),
            title: "Sysroot Administrator".into(),
            description: "Full sysroot lifecycle and POSIX root (`root_squash` exemption) access.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "namespace.list",
                "sysroot.roots.list",
                "sysroot.roots.create",
                "sysroot.roots.mount_ro",
                "sysroot.roots.mount_rw",
                "sysroot.roots.snapshot",
                "sysroot.roots.fork",
                "sysroot.roots.delete",
                "sysroot.roots.posix_root",
                "volume.read",
                "volume.write",
                "volume.admin",
                "relay.use",
                "iam.tags.list",
                "iam.oslogin.get",
            ]),
        },
        RoleDescriptor {
            id: ROLE_SYSROOT_WRITER.into(),
            title: "Sysroot Writer".into(),
            description: "Create, mount RW, snapshot, and fork sysroots without POSIX root exemption.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "org.members.list",
                "org.groups.list",
                "namespace.list",
                "sysroot.roots.list",
                "sysroot.roots.create",
                "sysroot.roots.mount_ro",
                "sysroot.roots.mount_rw",
                "sysroot.roots.snapshot",
                "sysroot.roots.fork",
                "volume.read",
                "volume.write",
                "registry.pull",
                "registry.push",
                "cluster.read",
                "cluster.write",
                "cluster.watch",
                "cluster.lease",
                "relay.use",
                "iam.roles.list",
                "iam.tags.list",
                "iam.policies.get",
                "iam.policies.test",
                "iam.deny.get",
                "iam.oslogin.get",
                PERM_VARLINK_INTROSPECT,
                PERM_VARLINK_MANAGER_READ,
                PERM_VARLINK_BOOT_READ,
                PERM_VARLINK_SYSUPDATE_READ,
                PERM_VARLINK_EXT_READ,
                PERM_VARLINK_HOME_READ,
                PERM_VARLINK_CREDS_READ,
                PERM_VARLINK_REPART_READ,
            ]),
        },
        RoleDescriptor {
            id: ROLE_SYSROOT_READER.into(),
            title: "Sysroot Reader".into(),
            description: "Read-only access to list and mount sysroots, volumes, registry images, and cluster state.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "org.members.list",
                "org.groups.list",
                "namespace.list",
                "sysroot.roots.list",
                "sysroot.roots.mount_ro",
                "volume.read",
                "registry.pull",
                "cluster.read",
                "cluster.watch",
                "iam.roles.list",
                "iam.tags.list",
                "iam.policies.get",
                "iam.policies.test",
                "iam.deny.get",
                "iam.oslogin.get",
                PERM_VARLINK_INTROSPECT,
                PERM_VARLINK_MANAGER_READ,
                PERM_VARLINK_BOOT_READ,
                PERM_VARLINK_SYSUPDATE_READ,
                PERM_VARLINK_EXT_READ,
                PERM_VARLINK_HOME_READ,
                PERM_VARLINK_CREDS_READ,
                PERM_VARLINK_REPART_READ,
            ]),
        },
        RoleDescriptor {
            id: ROLE_CLUSTER_OPERATOR.into(),
            title: "Cluster Operator".into(),
            description: "Operate heterogeneous nodes, leases, and workloads in ClusterState.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "namespace.list",
                "cluster.read",
                "cluster.write",
                "cluster.watch",
                "cluster.lease",
                "registry.pull",
                "volume.read",
                PERM_VARLINK_INTROSPECT,
                PERM_VARLINK_MANAGER_READ,
                PERM_VARLINK_MANAGER_MANAGE,
                PERM_VARLINK_BOOT_READ,
                PERM_VARLINK_BOOT_MANAGE,
                PERM_VARLINK_SYSUPDATE_READ,
                PERM_VARLINK_SYSUPDATE_MANAGE,
                PERM_VARLINK_EXT_READ,
                PERM_VARLINK_EXT_MANAGE,
                PERM_VARLINK_HOME_READ,
                PERM_VARLINK_CREDS_READ,
                PERM_VARLINK_REPART_READ,
            ]),
        },
        RoleDescriptor {
            id: ROLE_REGISTRY_WRITER.into(),
            title: "Registry Writer".into(),
            description: "Pull and push OCI / .cowpack images in the organization registry.".into(),
            predefined: true,
            permissions: list(&["org.get", "registry.pull", "registry.push"]),
        },
        RoleDescriptor {
            id: ROLE_REGISTRY_READER.into(),
            title: "Registry Reader".into(),
            description: "Pull OCI / .cowpack images from the organization registry.".into(),
            predefined: true,
            permissions: list(&["org.get", "registry.pull"]),
        },
        RoleDescriptor {
            id: ROLE_OSLOGIN_USER.into(),
            title: "OS Login User".into(),
            description: "Non-root POSIX login and sysroot mount access using OS Login UID/GID.".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "iam.oslogin.get",
                "sysroot.roots.list",
                "sysroot.roots.mount_ro",
                "sysroot.roots.mount_rw",
            ]),
        },
        RoleDescriptor {
            id: ROLE_OSLOGIN_ADMIN.into(),
            title: "OS Login Admin".into(),
            description: "Manage OS Login POSIX profiles and exercise POSIX root (`root_squash` exempt).".into(),
            predefined: true,
            permissions: list(&[
                "org.get",
                "iam.oslogin.get",
                "iam.oslogin.manage",
                "sysroot.roots.list",
                "sysroot.roots.mount_ro",
                "sysroot.roots.mount_rw",
                "sysroot.roots.posix_root",
            ]),
        },
    ]
}

pub fn predefined_role_permissions(role_id: &str) -> Option<Vec<String>> {
    predefined_roles()
        .into_iter()
        .find(|r| r.id == role_id)
        .map(|r| r.permissions)
}

pub fn custom_role_id_for(org_slug: &str, role_slug: &str) -> String {
    format!("orgs/{org_slug}/roles/{role_slug}")
}

pub fn valid_role_id_for_org(org_slug: &str, role_id: &str) -> bool {
    if predefined_role_permissions(role_id).is_some() {
        return true;
    }
    let prefix = format!("orgs/{org_slug}/roles/");
    role_id
        .strip_prefix(&prefix)
        .is_some_and(valid_slug)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRoleRecord {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCustomRoleReq {
    pub slug: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub permissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateCustomRoleReq {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub permissions: Vec<String>,
}

// ---------------------------------------------------------------------------
// Principals & Resource Hierarchy
// ---------------------------------------------------------------------------

/// Validate a username segment inside `user:<username>`.
pub fn valid_username_seg(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Reserved POSIX/system usernames that OS Login users may NEVER claim via `posix_username`.
pub const RESERVED_OSLOGIN_USERNAMES: &[&str] = &[
    "root",
    "admin",
    "administrator",
    "nobody",
    "nogroup",
    "guest",
    "wheel",
    "sudo",
    "users",
    "daemon",
    "bin",
    "sys",
    "sync",
    "games",
    "man",
    "lp",
    "mail",
    "news",
    "uucp",
    "proxy",
    "www-data",
    "backup",
    "list",
    "irc",
    "gnats",
    "operator",
    "staff",
    "shadow",
    "tty",
    "disk",
    "kmem",
    "audio",
    "video",
    "plugdev",
    "netdev",
    "adm",
    "sshd",
    "messagebus",
    "polkitd",
    "docker",
    "containerd",
];

/// Validate a user-chosen OS Login `posix_username`:
/// - `[a-z][a-z0-9._-]{0,31}` (1..=32 ASCII bytes)
/// - Not a reserved system/privilege name (`root`, `admin`, `nobody`, `wheel`, etc.)
/// - Does not collide with Service Account (`sa-*`) or `systemd-*` NSS namespaces.
pub fn valid_oslogin_posix_username(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    if raw.starts_with("sa-") || raw.starts_with("systemd-") {
        return false;
    }
    !RESERVED_OSLOGIN_USERNAMES.contains(&raw)
}

/// Canonicalize and validate an IAM principal string within `org_slug`.
/// Accepts:
/// - `user:<username>`
/// - `group:<org_slug>:<group_slug>` or shorthand `group:<group_slug>`
/// - `serviceAccount:<org_slug>:<sa_slug>` or shorthand `serviceAccount:<sa_slug>`
/// - `allOrgMembers`
/// - `allUsers`
pub fn canonicalize_principal(org_slug: &str, raw: &str) -> Option<String> {
    let s = raw.trim();
    if s == "allOrgMembers" || s == "allUsers" {
        return Some(s.to_owned());
    }
    if let Some(u) = s.strip_prefix("user:") {
        return valid_username_seg(u).then(|| format!("user:{u}"));
    }
    if let Some(rest) = s.strip_prefix("group:") {
        if let Some((o, g)) = rest.split_once(':') {
            return (o == org_slug && valid_slug(g)).then(|| format!("group:{o}:{g}"));
        }
        return valid_slug(rest).then(|| format!("group:{org_slug}:{rest}"));
    }
    if let Some(rest) = s.strip_prefix("serviceAccount:") {
        if let Some((o, sa)) = rest.split_once(':') {
            return (o == org_slug && valid_slug(sa)).then(|| format!("serviceAccount:{o}:{sa}"));
        }
        return valid_slug(rest).then(|| format!("serviceAccount:{org_slug}:{rest}"));
    }
    None
}

/// Validate a canonical resource identifier belonging to `org_slug`:
/// - `org:<org_slug>`
/// - `ns:<org_slug>:<ns_slug>`
/// - `sr:<org_slug>:<ns_slug>:<sr_slug>`
pub fn valid_resource_id_for_org(org_slug: &str, resource_id: &str) -> bool {
    if let Some(o) = resource_id.strip_prefix("org:") {
        return o == org_slug && valid_slug(o);
    }
    if let Some(rest) = resource_id.strip_prefix("ns:") {
        let mut parts = rest.split(':');
        return matches!(
            (parts.next(), parts.next(), parts.next()),
            (Some(o), Some(ns), None) if o == org_slug && valid_slug(ns)
        );
    }
    if let Some(rest) = resource_id.strip_prefix("sr:") {
        let mut parts = rest.split(':');
        return matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(o), Some(ns), Some(sr), None) if o == org_slug && valid_slug(ns) && valid_slug(sr)
        );
    }
    false
}

/// Return top-down ancestor chain for a canonical resource ID (`[org]`, `[org, ns]`, or `[org, ns, sr]`).
pub fn resource_ancestors(resource_id: &str) -> Option<Vec<String>> {
    if let Some(o) = resource_id.strip_prefix("org:") {
        return valid_slug(o).then(|| vec![format!("org:{o}")]);
    }
    if let Some(rest) = resource_id.strip_prefix("ns:") {
        let mut parts = rest.split(':');
        if let (Some(o), Some(ns), None) = (parts.next(), parts.next(), parts.next())
            && valid_slug(o)
            && valid_slug(ns)
        {
            return Some(vec![format!("org:{o}"), format!("ns:{o}:{ns}")]);
        }
        return None;
    }
    if let Some(rest) = resource_id.strip_prefix("sr:") {
        let mut parts = rest.split(':');
        if let (Some(o), Some(ns), Some(sr), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && valid_slug(o)
            && valid_slug(ns)
            && valid_slug(sr)
        {
            return Some(vec![
                format!("org:{o}"),
                format!("ns:{o}:{ns}"),
                format!("sr:{o}:{ns}:{sr}"),
            ]);
        }
        return None;
    }
    None
}

// ---------------------------------------------------------------------------
// Governed Tags (`Org → Namespace → Sysroot` Inheritance)
// ---------------------------------------------------------------------------

/// Validate a Governed Tag short name (`[a-z0-9][a-z0-9._-]{0,62}`).
pub fn valid_tag_short_name(raw: &str) -> bool {
    let b = raw.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_TAG_SHORT_NAME_LEN
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(*c, b'-' | b'_' | b'.')
        })
}

pub fn tag_key_id_for(org_slug: &str, key_short_name: &str) -> String {
    format!("tagk:{org_slug}:{key_short_name}")
}

pub fn tag_value_id_for(org_slug: &str, key_short_name: &str, val_short_name: &str) -> String {
    format!("tagv:{org_slug}:{key_short_name}:{val_short_name}")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagKeyRecord {
    pub id: String,
    pub org_id: String,
    pub short_name: String,
    pub description: String,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagValueRecord {
    pub id: String,
    pub org_id: String,
    pub key_id: String,
    pub key_short_name: String,
    pub short_name: String,
    pub description: String,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagBindingRecord {
    pub resource_id: String,
    pub org_id: String,
    pub key_id: String,
    pub key_short_name: String,
    pub value_id: String,
    pub value_short_name: String,
    pub bound_by: u32,
    pub bound_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTagKeyReq {
    pub short_name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTagValueReq {
    pub short_name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindTagReq {
    pub resource_id: String,
    pub key: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnbindTagReq {
    pub resource_id: String,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveTagEntry {
    pub key: String,
    pub value: String,
    pub source_resource_id: String,
    pub inherited: bool,
}

/// Compute effective Governed Tags on `resource_id` by walking ancestors top-down (`Org -> NS -> SR`),
/// with child bindings overriding parent bindings for the same tag key.
pub fn resolve_effective_tags(
    resource_id: &str,
    bindings: &[TagBindingRecord],
) -> BTreeMap<String, EffectiveTagEntry> {
    let mut out = BTreeMap::new();
    let Some(chain) = resource_ancestors(resource_id) else {
        return out;
    };
    for ancestor in &chain {
        for b in bindings {
            if &b.resource_id == ancestor {
                out.insert(
                    b.key_short_name.clone(),
                    EffectiveTagEntry {
                        key: b.key_short_name.clone(),
                        value: b.value_short_name.clone(),
                        source_resource_id: ancestor.clone(),
                        inherited: ancestor != resource_id,
                    },
                );
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// IAM Allow Bindings, Explicit Deny Policies & Evaluation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamCondition {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub expression: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamBindingRecord {
    pub id: String,
    pub org_id: String,
    pub resource_id: String,
    pub role: String,
    pub principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<IamCondition>,
    /// True for synthesized bindings originating from `org_members`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub synthetic: bool,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIamBindingReq {
    pub resource_id: String,
    pub role: String,
    pub principal: String,
    #[serde(default)]
    pub condition: Option<IamCondition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamDenyRule {
    pub denied_principals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exception_principals: Vec<String>,
    pub denied_permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<IamCondition>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamDenyPolicyRecord {
    pub id: String,
    pub org_id: String,
    pub resource_id: String,
    pub display_name: String,
    pub rules: Vec<IamDenyRule>,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateIamDenyPolicyReq {
    pub resource_id: String,
    #[serde(default)]
    pub display_name: String,
    pub rules: Vec<IamDenyRule>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestIamReq {
    pub resource_id: String,
    pub permission: String,
    /// Optional target username to simulate (defaults to caller; requires `iam.policies.test` for others).
    #[serde(default)]
    pub principal: Option<String>,
    #[serde(default)]
    pub backing: Option<String>,
    #[serde(default)]
    pub resource_kind: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IamEffect {
    Allow,
    Deny,
    DefaultDeny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedAllow {
    pub binding_id: String,
    pub resource_id: String,
    pub role: String,
    pub principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    pub synthetic: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedDeny {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_error: Option<String>,
    pub policy_id: String,
    pub display_name: String,
    pub resource_id: String,
    pub rule_index: usize,
    pub matched_principal: String,
    pub matched_permission: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IamExplainResult {
    pub allowed: bool,
    pub effect: IamEffect,
    pub permission: String,
    pub resource_id: String,
    pub policy_epoch: u64,
    pub principals: Vec<String>,
    pub effective_tags: BTreeMap<String, String>,
    pub matched_allow: Vec<MatchedAllow>,
    pub matched_deny: Vec<MatchedDeny>,
    pub reason: String,
}

// ---------------------------------------------------------------------------
// Bounded Safe CEL-Subset Condition Parser & Evaluator (Zero Regex / ReDoS)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionContext {
    pub resource_id: String,
    pub resource_kind: String,
    pub org_slug: String,
    pub namespace_slug: String,
    pub resource_slug: String,
    pub backing: String,
    pub effective_tags: BTreeMap<String, String>,
    pub permission: String,
    pub now_sec: u64,
}

impl ConditionContext {
    pub fn from_resource(
        resource_id: &str,
        resource_kind: Option<&str>,
        backing: Option<&str>,
        effective_tags: BTreeMap<String, String>,
        permission: &str,
        now_sec: u64,
    ) -> Self {
        let (derived_kind, org_slug, namespace_slug, resource_slug) =
            if let Some(o) = resource_id.strip_prefix("org:") {
                ("org", o.to_owned(), String::new(), o.to_owned())
            } else if let Some(rest) = resource_id.strip_prefix("ns:") {
                let mut p = rest.split(':');
                let o = p.next().unwrap_or_default().to_owned();
                let ns = p.next().unwrap_or_default().to_owned();
                ("namespace", o, ns.clone(), ns)
            } else if let Some(rest) = resource_id.strip_prefix("sr:") {
                let mut p = rest.split(':');
                let o = p.next().unwrap_or_default().to_owned();
                let ns = p.next().unwrap_or_default().to_owned();
                let sr = p.next().unwrap_or_default().to_owned();
                ("sysroot", o, ns, sr)
            } else {
                ("unknown", String::new(), String::new(), String::new())
            };
        Self {
            resource_id: resource_id.to_owned(),
            resource_kind: resource_kind.unwrap_or(derived_kind).to_owned(),
            org_slug,
            namespace_slug,
            resource_slug,
            backing: backing.unwrap_or_default().to_owned(),
            effective_tags,
            permission: permission.to_owned(),
            now_sec,
        }
    }
}

/// Format unix epoch seconds as RFC3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) without external crates.
pub fn format_rfc3339_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil_from_days algorithm (exact for all positive unix epochs).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Int(u64),
    Bool(bool),
    Dot,
    Comma,
    LParen,
    RParen,
    Bang,
    AndAnd,
    OrOr,
    EqEq,
    NotEq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CondExpr {
    BoolLit(bool),
    StrLit(String),
    IntLit(u64),
    Attr(String, String),
    MatchTag(String, String),
    HasTag(String),
    GetTag(String),
    StrMethod {
        target: Box<CondExpr>,
        method: StrMethodKind,
        arg: String,
    },
    Not(Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Or(Box<CondExpr>, Box<CondExpr>),
    Cmp {
        op: CmpOp,
        lhs: Box<CondExpr>,
        rhs: Box<CondExpr>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StrMethodKind {
    StartsWith,
    EndsWith,
    Contains,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum EvalVal {
    Bool(bool),
    Str(String),
    Int(u64),
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    if src.trim().is_empty() {
        return Err("condition expression cannot be empty".into());
    }
    if src.len() > MAX_CONDITION_LEN {
        return Err(format!(
            "condition expression exceeds {MAX_CONDITION_LEN} bytes"
        ));
    }
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        if out.len() >= MAX_CONDITION_TOKENS {
            return Err(format!(
                "condition expression exceeds {MAX_CONDITION_TOKENS} tokens"
            ));
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'.' => {
                out.push(Tok::Dot);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'&' if i + 1 < bytes.len() && bytes[i + 1] == b'&' => {
                out.push(Tok::AndAnd);
                i += 2;
            }
            b'|' if i + 1 < bytes.len() && bytes[i + 1] == b'|' => {
                out.push(Tok::OrOr);
                i += 2;
            }
            b'=' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Tok::EqEq);
                i += 2;
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Tok::NotEq);
                i += 2;
            }
            b'!' => {
                out.push(Tok::Bang);
                i += 1;
            }
            b'<' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Tok::Le);
                i += 2;
            }
            b'<' => {
                out.push(Tok::Lt);
                i += 1;
            }
            b'>' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                out.push(Tok::Ge);
                i += 2;
            }
            b'>' => {
                out.push(Tok::Gt);
                i += 1;
            }
            b'\'' | b'"' => {
                let quote = b;
                i += 1;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == b'\\' && i + 1 < bytes.len() {
                        let next = bytes[i + 1];
                        match next {
                            b'\\' | b'\'' | b'"' => s.push(next as char),
                            _ => return Err("unsupported escape sequence in string literal".into()),
                        }
                        i += 2;
                    } else if c == quote {
                        i += 1;
                        closed = true;
                        break;
                    } else if c.is_ascii_control() {
                        return Err("control character in string literal".into());
                    } else {
                        // Safe UTF-8 slice handling: step by char boundary.
                        let ch = src[i..].chars().next().ok_or("invalid UTF-8")?;
                        s.push(ch);
                        i += ch.len_utf8();
                    }
                }
                if !closed {
                    return Err("unterminated string literal".into());
                }
                out.push(Tok::Str(s));
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let v = src[start..i]
                    .parse::<u64>()
                    .map_err(|_| "invalid integer literal")?;
                out.push(Tok::Int(v));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_')
                {
                    i += 1;
                }
                let word = &src[start..i];
                match word {
                    "true" => out.push(Tok::Bool(true)),
                    "false" => out.push(Tok::Bool(false)),
                    _ => out.push(Tok::Ident(word.to_owned())),
                }
            }
            other => {
                return Err(format!(
                    "unexpected character '{}' in condition",
                    other as char
                ));
            }
        }
    }
    Ok(out)
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        if self.pos < self.toks.len() {
            let t = self.toks[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn expect(&mut self, expected: Tok, msg: &str) -> Result<(), String> {
        match self.next() {
            Some(t) if t == expected => Ok(()),
            _ => Err(msg.into()),
        }
    }

    fn parse_or(&mut self, depth: usize) -> Result<CondExpr, String> {
        if depth > MAX_CONDITION_DEPTH {
            return Err("condition nesting depth exceeded".into());
        }
        let mut lhs = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Tok::OrOr)) {
            self.next();
            let rhs = self.parse_and(depth + 1)?;
            lhs = CondExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<CondExpr, String> {
        if depth > MAX_CONDITION_DEPTH {
            return Err("condition nesting depth exceeded".into());
        }
        let mut lhs = self.parse_unary(depth + 1)?;
        while matches!(self.peek(), Some(Tok::AndAnd)) {
            self.next();
            let rhs = self.parse_unary(depth + 1)?;
            lhs = CondExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<CondExpr, String> {
        if depth > MAX_CONDITION_DEPTH {
            return Err("condition nesting depth exceeded".into());
        }
        if matches!(self.peek(), Some(Tok::Bang)) {
            self.next();
            let inner = self.parse_unary(depth + 1)?;
            return Ok(CondExpr::Not(Box::new(inner)));
        }
        self.parse_cmp(depth + 1)
    }

    fn parse_cmp(&mut self, depth: usize) -> Result<CondExpr, String> {
        if depth > MAX_CONDITION_DEPTH {
            return Err("condition nesting depth exceeded".into());
        }
        let lhs = self.parse_postfix(depth + 1)?;
        let op = match self.peek() {
            Some(Tok::EqEq) => Some(CmpOp::Eq),
            Some(Tok::NotEq) => Some(CmpOp::Ne),
            Some(Tok::Lt) => Some(CmpOp::Lt),
            Some(Tok::Le) => Some(CmpOp::Le),
            Some(Tok::Gt) => Some(CmpOp::Gt),
            Some(Tok::Ge) => Some(CmpOp::Ge),
            _ => None,
        };
        if let Some(op) = op {
            self.next();
            let rhs = self.parse_postfix(depth + 1)?;
            Ok(CondExpr::Cmp {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
            })
        } else {
            Ok(lhs)
        }
    }

    fn parse_postfix(&mut self, depth: usize) -> Result<CondExpr, String> {
        if depth > MAX_CONDITION_DEPTH {
            return Err("condition nesting depth exceeded".into());
        }
        let mut expr = self.parse_primary(depth + 1)?;
        while matches!(self.peek(), Some(Tok::Dot)) {
            self.next();
            let method_name = match self.next() {
                Some(Tok::Ident(id)) => id,
                _ => return Err("expected method name after '.'".into()),
            };
            let kind = match method_name.as_str() {
                "startsWith" => StrMethodKind::StartsWith,
                "endsWith" => StrMethodKind::EndsWith,
                "contains" => StrMethodKind::Contains,
                _ => return Err(format!("unsupported method '{method_name}'")),
            };
            self.expect(Tok::LParen, "expected '(' after method name")?;
            let arg = match self.next() {
                Some(Tok::Str(s)) => s,
                _ => return Err("string method expects a string literal argument".into()),
            };
            self.expect(Tok::RParen, "expected ')' after method argument")?;
            expr = CondExpr::StrMethod {
                target: Box::new(expr),
                method: kind,
                arg,
            };
        }
        Ok(expr)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<CondExpr, String> {
        if depth > MAX_CONDITION_DEPTH {
            return Err("condition nesting depth exceeded".into());
        }
        match self.next() {
            Some(Tok::Bool(b)) => Ok(CondExpr::BoolLit(b)),
            Some(Tok::Str(s)) => Ok(CondExpr::StrLit(s)),
            Some(Tok::Int(n)) => Ok(CondExpr::IntLit(n)),
            Some(Tok::LParen) => {
                let inner = self.parse_or(depth + 1)?;
                self.expect(Tok::RParen, "expected closing ')'")?;
                Ok(inner)
            }
            Some(Tok::Ident(root)) => {
                if root != "resource" && root != "request" {
                    return Err(format!("unknown identifier '{root}' (only 'resource' and 'request' are supported)"));
                }
                self.expect(Tok::Dot, "expected '.' after 'resource' or 'request'")?;
                let field = match self.next() {
                    Some(Tok::Ident(f)) => f,
                    _ => return Err("expected attribute or helper name after '.'".into()),
                };
                if root == "resource" && matches!(field.as_str(), "matchTag" | "hasTag" | "tag") {
                    self.expect(Tok::LParen, "expected '(' for tag helper")?;
                    let key = match self.next() {
                        Some(Tok::Str(s)) => s,
                        _ => return Err("tag helper expects string literal tag key".into()),
                    };
                    if field == "matchTag" {
                        self.expect(Tok::Comma, "resource.matchTag expects two arguments (key, value)")?;
                        let val = match self.next() {
                            Some(Tok::Str(s)) => s,
                            _ => return Err("resource.matchTag expects string literal tag value".into()),
                        };
                        self.expect(Tok::RParen, "expected ')' after resource.matchTag")?;
                        return Ok(CondExpr::MatchTag(key, val));
                    }
                    self.expect(Tok::RParen, "expected ')' after tag helper")?;
                    return Ok(if field == "hasTag" {
                        CondExpr::HasTag(key)
                    } else {
                        CondExpr::GetTag(key)
                    });
                }
                // Validate known attribute names at parse time so typos fail fast!
                let valid_attr = matches!(
                    (root.as_str(), field.as_str()),
                    (
                        "resource",
                        "id" | "kind" | "type" | "org" | "namespace" | "name" | "slug" | "backing",
                    ) | ("request", "time" | "epoch" | "permission")
                );
                if !valid_attr {
                    return Err(format!("unknown attribute '{root}.{field}'"));
                }
                Ok(CondExpr::Attr(root, field))
            }
            _ => Err("unexpected token in condition expression".into()),
        }
    }
}

/// Parse and validate a bounded CEL-subset IAM condition expression.
pub fn parse_condition(src: &str) -> Result<CondExpr, String> {
    let toks = tokenize(src)?;
    let mut parser = Parser { toks, pos: 0 };
    let expr = parser.parse_or(0)?;
    if parser.pos != parser.toks.len() {
        return Err("unexpected trailing tokens in condition expression".into());
    }
    Ok(expr)
}

#[derive(PartialEq, Eq)]
enum CondType {
    Bool,
    Str,
    Int,
}

fn condition_type(expr: &CondExpr) -> Result<CondType, String> {
    use CondExpr::*;
    use CondType::*;
    match expr {
        BoolLit(_) | MatchTag(_, _) | HasTag(_) => Ok(Bool),
        IntLit(_) => Ok(Int),
        Attr(root, field) if root == "request" && field == "epoch" => Ok(Int),
        StrLit(_) | GetTag(_) | Attr(_, _) => Ok(Str),
        StrMethod { target, .. } if condition_type(target)? == Str => Ok(Bool),
        Not(e) if condition_type(e)? == Bool => Ok(Bool),
        And(l, r) | Or(l, r) if condition_type(l)? == Bool && condition_type(r)? == Bool => {
            Ok(Bool)
        }
        Cmp { op, lhs, rhs } => {
            let ty = condition_type(lhs)?;
            if ty == condition_type(rhs)? && (ty != Bool || matches!(op, CmpOp::Eq | CmpOp::Ne)) {
                Ok(Bool)
            } else {
                Err("incompatible comparison operands".into())
            }
        }
        _ => Err("invalid operand type for condition operator".into()),
    }
}

pub fn checked_condition(src: &str) -> Result<CondExpr, String> {
    let ast = parse_condition(src)?;
    if condition_type(&ast)? != CondType::Bool {
        return Err("condition must be boolean".into());
    }
    Ok(ast)
}

fn condition_result(src: &str, ctx: &ConditionContext) -> Result<bool, String> {
    match eval_node(&checked_condition(src)?, ctx) {
        Some(EvalVal::Bool(b)) => Ok(b),
        _ => Err("condition could not be evaluated".into()),
    }
}

fn eval_node(expr: &CondExpr, ctx: &ConditionContext) -> Option<EvalVal> {
    match expr {
        CondExpr::BoolLit(b) => Some(EvalVal::Bool(*b)),
        CondExpr::StrLit(s) => Some(EvalVal::Str(s.clone())),
        CondExpr::IntLit(n) => Some(EvalVal::Int(*n)),
        CondExpr::Attr(root, field) => match (root.as_str(), field.as_str()) {
            ("resource", "id") => Some(EvalVal::Str(ctx.resource_id.clone())),
            ("resource", "kind" | "type") => Some(EvalVal::Str(ctx.resource_kind.clone())),
            ("resource", "org") => Some(EvalVal::Str(ctx.org_slug.clone())),
            ("resource", "namespace") => Some(EvalVal::Str(ctx.namespace_slug.clone())),
            ("resource", "name" | "slug") => Some(EvalVal::Str(ctx.resource_slug.clone())),
            ("resource", "backing") => Some(EvalVal::Str(ctx.backing.clone())),
            ("request", "time") => Some(EvalVal::Str(format_rfc3339_utc(ctx.now_sec))),
            ("request", "epoch") => Some(EvalVal::Int(ctx.now_sec)),
            ("request", "permission") => Some(EvalVal::Str(ctx.permission.clone())),
            _ => None,
        },
        CondExpr::MatchTag(k, v) => Some(EvalVal::Bool(
            ctx.effective_tags.get(k).is_some_and(|got| got == v),
        )),
        CondExpr::HasTag(k) => Some(EvalVal::Bool(ctx.effective_tags.contains_key(k))),
        CondExpr::GetTag(k) => Some(EvalVal::Str(
            ctx.effective_tags.get(k).cloned().unwrap_or_default(),
        )),
        CondExpr::StrMethod {
            target,
            method,
            arg,
        } => {
            let EvalVal::Str(s) = eval_node(target, ctx)? else {
                return None;
            };
            let ok = match method {
                StrMethodKind::StartsWith => s.starts_with(arg.as_str()),
                StrMethodKind::EndsWith => s.ends_with(arg.as_str()),
                StrMethodKind::Contains => s.contains(arg.as_str()),
            };
            Some(EvalVal::Bool(ok))
        }
        CondExpr::Not(inner) => match eval_node(inner, ctx)? {
            EvalVal::Bool(b) => Some(EvalVal::Bool(!b)),
            _ => None,
        },
        CondExpr::And(lhs, rhs) => match eval_node(lhs, ctx)? {
            EvalVal::Bool(false) => Some(EvalVal::Bool(false)),
            EvalVal::Bool(true) => match eval_node(rhs, ctx)? {
                EvalVal::Bool(b) => Some(EvalVal::Bool(b)),
                _ => None,
            },
            _ => None,
        },
        CondExpr::Or(lhs, rhs) => match eval_node(lhs, ctx)? {
            EvalVal::Bool(true) => Some(EvalVal::Bool(true)),
            EvalVal::Bool(false) => match eval_node(rhs, ctx)? {
                EvalVal::Bool(b) => Some(EvalVal::Bool(b)),
                _ => None,
            },
            _ => None,
        },
        CondExpr::Cmp { op, lhs, rhs } => {
            let l = eval_node(lhs, ctx)?;
            let r = eval_node(rhs, ctx)?;
            let res = match (l, r) {
                (EvalVal::Str(a), EvalVal::Str(b)) => match op {
                    CmpOp::Eq => a == b,
                    CmpOp::Ne => a != b,
                    CmpOp::Lt => a < b,
                    CmpOp::Le => a <= b,
                    CmpOp::Gt => a > b,
                    CmpOp::Ge => a >= b,
                },
                (EvalVal::Int(a), EvalVal::Int(b)) => match op {
                    CmpOp::Eq => a == b,
                    CmpOp::Ne => a != b,
                    CmpOp::Lt => a < b,
                    CmpOp::Le => a <= b,
                    CmpOp::Gt => a > b,
                    CmpOp::Ge => a >= b,
                },
                (EvalVal::Bool(a), EvalVal::Bool(b)) => match op {
                    CmpOp::Eq => a == b,
                    CmpOp::Ne => a != b,
                    _ => return None,
                },
                _ => return None,
            };
            Some(EvalVal::Bool(res))
        }
    }
}

/// Evaluate a condition expression against `ctx`. Always fails closed (`false`) on parse/type error.
pub fn eval_condition(src: &str, ctx: &ConditionContext) -> bool {
    condition_result(src, ctx).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Hierarchical IAM Evaluation (Allow + Conditions + Explicit Deny Override)
// ---------------------------------------------------------------------------

pub struct IamEvalInput<'a> {
    pub resource_id: &'a str,
    pub resource_kind: Option<&'a str>,
    pub backing: Option<&'a str>,
    pub permission: &'a str,
    pub policy_epoch: u64,
    pub now_sec: u64,
    pub principals: &'a BTreeSet<String>,
    pub bindings: &'a [IamBindingRecord],
    pub deny_policies: &'a [IamDenyPolicyRecord],
    pub custom_roles: &'a [CustomRoleRecord],
    pub tag_bindings: &'a [TagBindingRecord],
}

fn role_grants_permission(
    role_id: &str,
    permission: &str,
    custom_roles: &[CustomRoleRecord],
) -> bool {
    if let Some(perms) = predefined_role_permissions(role_id) {
        return perms.iter().any(|p| p == permission);
    }
    custom_roles
        .iter()
        .find(|r| r.id == role_id)
        .is_some_and(|r| r.permissions.iter().any(|p| p == permission))
}

/// Evaluate effective IAM authorization on `input.resource_id` across the `Org -> Namespace -> Sysroot`
/// ancestor chain. Explicit Deny policies ALWAYS override Allow bindings.
pub fn evaluate_iam(input: &IamEvalInput<'_>) -> IamExplainResult {
    let chain = resource_ancestors(input.resource_id).unwrap_or_default();
    let chain_set: BTreeSet<&str> = chain.iter().map(String::as_str).collect();
    let eff_tag_entries = resolve_effective_tags(input.resource_id, input.tag_bindings);
    let effective_tags: BTreeMap<String, String> = eff_tag_entries
        .into_iter()
        .map(|(k, v)| (k, v.value))
        .collect();
    let cond_ctx = ConditionContext::from_resource(
        input.resource_id,
        input.resource_kind,
        input.backing,
        effective_tags.clone(),
        input.permission,
        input.now_sec,
    );

    let mut matched_deny = Vec::new();
    for policy in input.deny_policies {
        if !chain_set.contains(policy.resource_id.as_str()) {
            continue;
        }
        for (rule_index, rule) in policy.rules.iter().enumerate() {
            let Some(matched_perm) = rule
                .denied_permissions
                .iter()
                .find(|pat| deny_permission_matches(pat, input.permission))
            else {
                continue;
            };
            // If any of caller's principals is explicitly exempted, this deny rule does not apply.
            if rule
                .exception_principals
                .iter()
                .any(|ex| input.principals.contains(ex))
            {
                continue;
            }
            let Some(matched_principal) = rule
                .denied_principals
                .iter()
                .find(|dp| input.principals.contains(*dp))
            else {
                continue;
            };
            let condition_error = match rule
                .condition
                .as_ref()
                .map(|c| condition_result(&c.expression, &cond_ctx))
            {
                Some(Ok(false)) => continue,
                Some(Err(reason)) => Some(reason),
                _ => None,
            };
            matched_deny.push(MatchedDeny {
                condition_error,
                policy_id: policy.id.clone(),
                display_name: policy.display_name.clone(),
                resource_id: policy.resource_id.clone(),
                rule_index,
                matched_principal: matched_principal.clone(),
                matched_permission: matched_perm.clone(),
                condition: rule.condition.as_ref().map(|c| c.expression.clone()),
            });
        }
    }

    let mut matched_allow = Vec::new();
    for binding in input.bindings {
        if !chain_set.contains(binding.resource_id.as_str()) {
            continue;
        }
        if !input.principals.contains(&binding.principal) {
            continue;
        }
        if !role_grants_permission(&binding.role, input.permission, input.custom_roles) {
            continue;
        }
        if let Some(ref cond) = binding.condition
            && !eval_condition(&cond.expression, &cond_ctx)
        {
            continue;
        }
        matched_allow.push(MatchedAllow {
            binding_id: binding.id.clone(),
            resource_id: binding.resource_id.clone(),
            role: binding.role.clone(),
            principal: binding.principal.clone(),
            condition: binding.condition.as_ref().map(|c| c.expression.clone()),
            synthetic: binding.synthetic,
        });
    }

    let (allowed, effect, reason) = if !matched_deny.is_empty() {
        let first = &matched_deny[0];
        (
            false,
            IamEffect::Deny,
            format!(
                "Explicitly denied by policy '{}' ({}) on {}",
                first.display_name, first.policy_id, first.resource_id
            ),
        )
    } else if !matched_allow.is_empty() {
        let first = &matched_allow[0];
        (
            true,
            IamEffect::Allow,
            format!(
                "Allowed by role '{}' for '{}' on {}",
                first.role, first.principal, first.resource_id
            ),
        )
    } else {
        (
            false,
            IamEffect::DefaultDeny,
            format!(
                "No IAM Allow binding grants '{}' on {}",
                input.permission, input.resource_id
            ),
        )
    };

    IamExplainResult {
        allowed,
        effect,
        permission: input.permission.to_owned(),
        resource_id: input.resource_id.to_owned(),
        policy_epoch: input.policy_epoch,
        principals: input.principals.iter().cloned().collect(),
        effective_tags,
        matched_allow,
        matched_deny,
        reason,
    }
}

// ---------------------------------------------------------------------------
// OS Login POSIX Identity & `root_squash`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsLoginProfileRecord {
    pub uid: u32,
    pub username: String,
    pub posix_uid: u32,
    pub posix_gid: u32,
    pub posix_username: String,
    pub home_dir: String,
    pub shell: String,
    pub updated_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOsLoginReq {
    #[serde(default)]
    pub posix_username: Option<String>,
    #[serde(default)]
    pub home_dir: Option<String>,
    #[serde(default)]
    pub shell: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysrootPosixConfig {
    pub sysroot_id: String,
    /// When true (default), cloud `uid 0` is squashed to `65534` (`nobody`) unless IAM explicitly
    /// grants `sysroot.roots.posix_root` on this sysroot.
    pub root_squash: bool,
    /// Optional shared `fsGroup` GID granted to all authorized writers on RWX `cloudfs` sysroots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_group: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSysrootPosixReq {
    #[serde(default)]
    pub root_squash: Option<bool>,
    /// Set to `Some(gid)` to enable an explicit shared `fsGroup` (`1000..65534`), or `Some(0)` to clear.
    #[serde(default)]
    pub fs_group: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NssPasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub gecos: String,
    pub home: String,
    pub shell: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NssGroupEntry {
    pub name: String,
    pub gid: u32,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsLoginNssResp {
    pub org_id: String,
    pub policy_epoch: u64,
    pub passwd: Vec<NssPasswdEntry>,
    pub group: Vec<NssGroupEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPosixIdentity {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub root_squashed: bool,
}

/// Deterministic OS Login POSIX UID for a cloud account ID (`100_000 + uid`).
pub fn checked_oslogin_posix_uid(cloud_uid: u32) -> Option<u32> {
    OSLOGIN_UID_BASE
        .checked_add(cloud_uid)
        .filter(|&id| id < OSLOGIN_GROUP_GID_BASE)
}

pub fn checked_oslogin_group_gid(seq: u64) -> Option<u32> {
    OSLOGIN_GROUP_GID_BASE
        .checked_add(u32::try_from(seq).ok()?)
        .filter(|&id| id < OSLOGIN_SA_UID_BASE)
}

/// Resolve the effective POSIX `(uid, gid, groups)` for a verified caller accessing a secondary
/// `cloudfs` sysroot under GCP OS Login + `root_squash` rules:
/// - If caller presents `cloud_uid == 0`:
///   - POSIX `0:0` is granted **strictly** when `has_posix_root` is true (IAM explicitly granted
///     `sysroot.roots.posix_root` and no Deny blocked it). `root_squash = false` does NOT bypass
///     the explicit IAM requirement.
///   - Otherwise: squash to `65534:65534` (`nobody`) so `uid 0` cannot bypass POSIX ACLs/owners
///     on other users' files.
/// - For non-root users: always map to their immutable OS Login POSIX UID/GID (`100_000+`),
///   plus their org group GIDs and (when writable) `fs_group` (defaulting to `ORG_WRITER_GID = 2000`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_posix_identity(
    cloud_uid: u32,
    profile_posix_uid: u32,
    profile_posix_gid: u32,
    org_group_gids: &[u32],
    read_only: bool,
    has_posix_root: bool,
    root_squash: bool,
    fs_group: Option<u32>,
) -> ResolvedPosixIdentity {
    let _ = root_squash;
    let mut groups = BTreeSet::new();
    let writer_gid = fs_group
        .filter(|&g| valid_fs_group(g))
        .unwrap_or(OSLOGIN_DEFAULT_WRITER_GID);
    if cloud_uid == 0 {
        if has_posix_root {
            groups.insert(0);
            if !read_only {
                groups.insert(writer_gid);
                groups.insert(OSLOGIN_DEFAULT_WRITER_GID);
            }
            for &g in org_group_gids {
                groups.insert(g);
            }
            return ResolvedPosixIdentity {
                uid: 0,
                gid: 0,
                groups: groups.into_iter().collect(),
                root_squashed: false,
            };
        }
        // Without explicit `sysroot.roots.posix_root`, squash uid 0 -> 65534 (nobody).
        groups.insert(OSLOGIN_NOBODY_GID);
        if !read_only {
            groups.insert(writer_gid);
            groups.insert(OSLOGIN_DEFAULT_WRITER_GID);
        }
        return ResolvedPosixIdentity {
            uid: OSLOGIN_NOBODY_UID,
            gid: OSLOGIN_NOBODY_GID,
            groups: groups.into_iter().collect(),
            root_squashed: true,
        };
    }

    groups.insert(profile_posix_gid);
    for &g in org_group_gids {
        groups.insert(g);
    }
    if !read_only {
        groups.insert(writer_gid);
        groups.insert(OSLOGIN_DEFAULT_WRITER_GID);
    }
    ResolvedPosixIdentity {
        uid: profile_posix_uid,
        gid: profile_posix_gid,
        groups: groups.into_iter().collect(),
        root_squashed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tag_binding(res: &str, key: &str, val: &str) -> TagBindingRecord {
        TagBindingRecord {
            resource_id: res.into(),
            org_id: "org:acme".into(),
            key_id: tag_key_id_for("acme", key),
            key_short_name: key.into(),
            value_id: tag_value_id_for("acme", key, val),
            value_short_name: val.into(),
            bound_by: 0,
            bound_at: 100,
        }
    }

    #[test]
    fn cel_subset_condition_parser_and_evaluator_work_and_fail_closed() {
        let mut tags = BTreeMap::new();
        tags.insert("env".into(), "prod".into());
        tags.insert("tier".into(), "gold".into());
        let ctx = ConditionContext::from_resource(
            "sr:acme:prod:app-web",
            None,
            Some("cowfs"),
            tags,
            "sysroot.roots.mount_rw",
            1_700_000_000, // 2023-11-14T22:13:20Z
        );

        assert!(eval_condition("resource.matchTag('env', 'prod')", &ctx));
        assert!(!eval_condition("resource.matchTag('env', 'dev')", &ctx));
        assert!(eval_condition(
            "resource.hasTag('tier') && resource.tag('tier') == 'gold'",
            &ctx
        ));
        assert!(eval_condition(
            "resource.kind == 'sysroot' && resource.backing == 'cowfs' && resource.slug.startsWith('app-')",
            &ctx
        ));
        assert!(eval_condition(
            "!(resource.namespace == 'dev') && request.time < '2030-01-01T00:00:00Z'",
            &ctx
        ));
        assert!(eval_condition("request.epoch >= 1700000000", &ctx));
        assert!(!eval_condition("request.time > '2030-01-01T00:00:00Z'", &ctx));

        // Malformed / oversized / unknown identifiers fail parse & fail closed.
        assert!(parse_condition("").is_err());
        assert!(parse_condition("unknown.field == 'x'").is_err());
        assert!(parse_condition("resource.badAttr == 'x'").is_err());
        assert!(parse_condition(&"(".repeat(30)).is_err());
        assert!(!eval_condition("resource.matchTag('env')", &ctx));
    }

    #[test]
    fn governed_tag_inheritance_overrides_from_org_to_ns_to_sysroot() {
        let bindings = vec![
            mk_tag_binding("org:acme", "env", "dev"),
            mk_tag_binding("org:acme", "compliance", "soc2"),
            mk_tag_binding("ns:acme:prod", "env", "prod"),
            mk_tag_binding("sr:acme:prod:web", "tier", "frontend"),
        ];
        let eff = resolve_effective_tags("sr:acme:prod:web", &bindings);
        assert_eq!(eff["env"].value, "prod");
        assert!(eff["env"].inherited);
        assert_eq!(eff["env"].source_resource_id, "ns:acme:prod");
        assert_eq!(eff["compliance"].value, "soc2");
        assert_eq!(eff["compliance"].source_resource_id, "org:acme");
        assert_eq!(eff["tier"].value, "frontend");
        assert!(!eff["tier"].inherited);
    }

    #[test]
    fn explicit_deny_overrides_allow_and_respects_exceptions_and_tags() {
        let principals = BTreeSet::from([
            "user:alice".to_owned(),
            "group:acme:devs".to_owned(),
            "allOrgMembers".to_owned(),
            "allUsers".to_owned(),
        ]);
        let tag_bindings = vec![mk_tag_binding("ns:acme:prod", "env", "prod")];
        let custom_roles = vec![CustomRoleRecord {
            id: custom_role_id_for("acme", "deployer"),
            org_id: "org:acme".into(),
            slug: "deployer".into(),
            title: "Deployer".into(),
            description: "".into(),
            permissions: vec![
                "sysroot.roots.list".into(),
                "sysroot.roots.mount_rw".into(),
                "sysroot.roots.fork".into(),
            ],
            created_by: 0,
            created_at: 100,
        }];
        let bindings = vec![IamBindingRecord {
            id: "b1".into(),
            org_id: "org:acme".into(),
            resource_id: "org:acme".into(),
            role: custom_role_id_for("acme", "deployer"),
            principal: "group:acme:devs".into(),
            condition: Some(IamCondition {
                title: "Only cowfs".into(),
                description: "".into(),
                expression: "resource.backing == 'cowfs'".into(),
            }),
            synthetic: false,
            created_by: 0,
            created_at: 100,
        }];
        // Without deny: allowed on cowfs, denied on cloudfs (condition mismatch).
        let ok = evaluate_iam(&IamEvalInput {
            resource_id: "sr:acme:prod:app",
            resource_kind: Some("sysroot"),
            backing: Some("cowfs"),
            permission: "sysroot.roots.mount_rw",
            policy_epoch: 3,
            now_sec: 1_700_000_000,
            principals: &principals,
            bindings: &bindings,
            deny_policies: &[],
            custom_roles: &custom_roles,
            tag_bindings: &tag_bindings,
        });
        assert!(ok.allowed);
        assert_eq!(ok.effect, IamEffect::Allow);

        let wrong_backing = evaluate_iam(&IamEvalInput {
            resource_id: "sr:acme:prod:app",
            resource_kind: Some("sysroot"),
            backing: Some("cloudfs"),
            permission: "sysroot.roots.mount_rw",
            policy_epoch: 3,
            now_sec: 1_700_000_000,
            principals: &principals,
            bindings: &bindings,
            deny_policies: &[],
            custom_roles: &custom_roles,
            tag_bindings: &tag_bindings,
        });
        assert!(!wrong_backing.allowed);
        assert_eq!(wrong_backing.effect, IamEffect::DefaultDeny);

        // Attach Deny policy at Org level targeting tag env=prod!
        let deny_policies = vec![IamDenyPolicyRecord {
            id: "dp1".into(),
            org_id: "org:acme".into(),
            resource_id: "org:acme".into(),
            display_name: "Freeze prod writes".into(),
            rules: vec![IamDenyRule {
                denied_principals: vec!["allOrgMembers".into()],
                exception_principals: vec!["user:breakglass".into()],
                denied_permissions: vec!["sysroot.roots.mount_rw".into()],
                condition: Some(IamCondition {
                    title: "Prod tag".into(),
                    description: "".into(),
                    expression: "resource.matchTag('env', 'prod')".into(),
                }),
            }],
            created_by: 0,
            created_at: 100,
        }];

        let denied = evaluate_iam(&IamEvalInput {
            resource_id: "sr:acme:prod:app",
            resource_kind: Some("sysroot"),
            backing: Some("cowfs"),
            permission: "sysroot.roots.mount_rw",
            policy_epoch: 4,
            now_sec: 1_700_000_000,
            principals: &principals,
            bindings: &bindings,
            deny_policies: &deny_policies,
            custom_roles: &custom_roles,
            tag_bindings: &tag_bindings,
        });
        assert!(!denied.allowed);
        assert_eq!(denied.effect, IamEffect::Deny);
        assert_eq!(denied.matched_deny.len(), 1);
        assert_eq!(denied.matched_allow.len(), 1);

        // Exception principal bypasses the Deny rule!
        let mut bg_principals = principals.clone();
        bg_principals.insert("user:breakglass".into());
        let exempted = evaluate_iam(&IamEvalInput {
            resource_id: "sr:acme:prod:app",
            resource_kind: Some("sysroot"),
            backing: Some("cowfs"),
            permission: "sysroot.roots.mount_rw",
            policy_epoch: 4,
            now_sec: 1_700_000_000,
            principals: &bg_principals,
            bindings: &bindings,
            deny_policies: &deny_policies,
            custom_roles: &custom_roles,
            tag_bindings: &tag_bindings,
        });
        assert!(exempted.allowed);
        assert_eq!(exempted.effect, IamEffect::Allow);
    }

    #[test]
    fn posix_account_ranges_are_disjoint_and_overflow_is_rejected() {
        assert_eq!(checked_oslogin_posix_uid(0), Some(100000));
        assert_eq!(checked_oslogin_posix_uid(49999), Some(149999));
        assert_eq!(checked_oslogin_posix_uid(50000), None);
        assert_eq!(checked_oslogin_posix_uid(u32::MAX), None);
        assert_eq!(checked_oslogin_group_gid(0), Some(150000));
        assert_eq!(checked_oslogin_group_gid(49999), Some(199999));
        assert_eq!(checked_oslogin_group_gid(50000), None);
        assert_eq!(checked_oslogin_group_gid(u64::MAX), None);
        assert_eq!(crate::identity::checked_sa_posix_uid(0), Some(200000));
        assert_eq!(crate::identity::checked_sa_posix_uid(799999), Some(999999));
        assert_eq!(crate::identity::checked_sa_posix_uid(800000), None);
        assert_eq!(crate::identity::checked_sa_posix_uid(u64::MAX), None);
    }

    #[test]
    fn oslogin_and_root_squash_enforce_disjoint_uids() {
        // Non-root user gets immutable 100_000+ POSIX UID/GID + org groups + fsGroup.
        let alice = resolve_posix_identity(1001, 101_001, 101_001, &[150_005], false, false, true, Some(2500));
        assert_eq!(alice.uid, 101_001);
        assert_eq!(alice.gid, 101_001);
        assert!(!alice.root_squashed);
        assert!(alice.groups.contains(&150_005));
        assert!(alice.groups.contains(&2500));

        // Root WITHOUT sysroot.roots.posix_root is squashed to 65534 (nobody)!
        let squashed = resolve_posix_identity(0, 100_000, 100_000, &[], false, false, true, None);
        assert_eq!(squashed.uid, OSLOGIN_NOBODY_UID);
        assert_eq!(squashed.gid, OSLOGIN_NOBODY_GID);
        assert!(squashed.root_squashed);

        // Root WITH sysroot.roots.posix_root retains uid 0!
        let real_root = resolve_posix_identity(0, 100_000, 100_000, &[], false, true, true, None);
        assert_eq!(real_root.uid, 0);
        assert_eq!(real_root.gid, 0);
        assert!(!real_root.root_squashed);
    }

    #[test]
    fn rfc3339_formatting_matches_known_epoch() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn principal_canonicalization_and_resource_hierarchy_validate_strictly() {
        assert!(valid_username_seg("alice.smith_1-2"));
        assert!(valid_username_seg(&"a".repeat(64)));
        assert!(!valid_username_seg(""));
        assert!(!valid_username_seg(&"a".repeat(65)));
        assert!(!valid_username_seg("alice@acme"));
        assert!(!valid_username_seg("alice:bob"));
        assert!(!valid_username_seg("alice bob"));

        // Special principals (with whitespace trimming).
        assert_eq!(
            canonicalize_principal("acme", " allOrgMembers "),
            Some("allOrgMembers".into())
        );
        assert_eq!(
            canonicalize_principal("acme", "allUsers"),
            Some("allUsers".into())
        );

        // User principals.
        assert_eq!(
            canonicalize_principal("acme", "user:alice.1"),
            Some("user:alice.1".into())
        );
        assert_eq!(canonicalize_principal("acme", "user:"), None);
        assert_eq!(canonicalize_principal("acme", "user:bad user"), None);
        assert_eq!(canonicalize_principal("acme", "user:a:b"), None);

        // Group principals: shorthand expands to org; cross-org rejected.
        assert_eq!(
            canonicalize_principal("acme", "group:devs"),
            Some("group:acme:devs".into())
        );
        assert_eq!(
            canonicalize_principal("acme", "group:acme:devs"),
            Some("group:acme:devs".into())
        );
        assert_eq!(canonicalize_principal("acme", "group:other:devs"), None);
        assert_eq!(canonicalize_principal("acme", "group:acme:BAD"), None);
        assert_eq!(canonicalize_principal("acme", "group:"), None);

        // Service account principals: shorthand expands to org; cross-org rejected.
        assert_eq!(
            canonicalize_principal("acme", "serviceAccount:ci-bot"),
            Some("serviceAccount:acme:ci-bot".into())
        );
        assert_eq!(
            canonicalize_principal("acme", "serviceAccount:acme:ci-bot"),
            Some("serviceAccount:acme:ci-bot".into())
        );
        assert_eq!(
            canonicalize_principal("acme", "serviceAccount:other:ci-bot"),
            None
        );
        assert_eq!(
            canonicalize_principal("acme", "serviceAccount:acme:BAD_SLUG"),
            None
        );
        assert_eq!(canonicalize_principal("acme", "unknown:foo"), None);
        assert_eq!(canonicalize_principal("acme", ""), None);

        // Resource ID validation & ancestor chains.
        assert!(valid_resource_id_for_org("acme", "org:acme"));
        assert!(!valid_resource_id_for_org("other", "org:acme"));
        assert!(valid_resource_id_for_org("acme", "ns:acme:prod"));
        assert!(!valid_resource_id_for_org("acme", "ns:other:prod"));
        assert!(!valid_resource_id_for_org("acme", "ns:acme:prod:extra"));
        assert!(!valid_resource_id_for_org("acme", "ns:acme:BAD"));
        assert!(valid_resource_id_for_org("acme", "sr:acme:prod:web"));
        assert!(!valid_resource_id_for_org("acme", "sr:other:prod:web"));
        assert!(!valid_resource_id_for_org("acme", "sr:acme:prod"));
        assert!(!valid_resource_id_for_org("acme", "sr:acme:prod:web:extra"));
        assert!(!valid_resource_id_for_org("acme", "vol:acme:v1"));

        assert_eq!(resource_ancestors("org:acme"), Some(vec!["org:acme".into()]));
        assert_eq!(
            resource_ancestors("ns:acme:prod"),
            Some(vec!["org:acme".into(), "ns:acme:prod".into()])
        );
        assert_eq!(
            resource_ancestors("sr:acme:prod:web"),
            Some(vec![
                "org:acme".into(),
                "ns:acme:prod".into(),
                "sr:acme:prod:web".into(),
            ])
        );
        assert_eq!(resource_ancestors("org:BAD"), None);
        assert_eq!(resource_ancestors("ns:acme"), None);
        assert_eq!(resource_ancestors("sr:acme:prod"), None);
        assert_eq!(resource_ancestors("sr:acme:prod:web:extra"), None);
        assert_eq!(resource_ancestors("unknown:acme"), None);
    }

    #[test]
    fn deny_permission_patterns_predefined_roles_and_tags_integrity() {
        // Exact, wildcard, and prefix wildcard patterns.
        assert!(valid_deny_permission_pattern("*"));
        assert!(valid_deny_permission_pattern("sysroot.roots.mount_rw"));
        assert!(valid_deny_permission_pattern("sysroot.roots.*"));
        assert!(valid_deny_permission_pattern("sysroot.*"));
        assert!(valid_deny_permission_pattern("iam.*"));
        assert!(valid_deny_permission_pattern("cluster.*"));

        for bad in [
            "",
            ".*",
            "*.*",
            "sysroot.roots*",
            "sysroot.*.mount_rw",
            "unknown.*",
            "unknown.perm",
            "sysroot.roots.mount_rw.*",
        ] {
            assert!(
                !valid_deny_permission_pattern(bad),
                "expected invalid deny pattern: {bad:?}"
            );
        }

        assert!(deny_permission_matches("*", "volume.admin"));
        assert!(deny_permission_matches(
            "sysroot.roots.mount_rw",
            "sysroot.roots.mount_rw"
        ));
        assert!(!deny_permission_matches(
            "sysroot.roots.mount_rw",
            "sysroot.roots.mount_ro"
        ));
        assert!(deny_permission_matches(
            "sysroot.roots.*",
            "sysroot.roots.mount_rw"
        ));
        assert!(deny_permission_matches("iam.*", "iam.policies.set"));
        assert!(!deny_permission_matches("sysroot.roots.*", "volume.write"));
        assert!(!deny_permission_matches("sysroot.roots.*", "sysroot.roots"));

        // Predefined roles catalog integrity.
        let roles = predefined_roles();
        assert!(!roles.is_empty());
        let mut seen_ids = BTreeSet::new();
        for r in &roles {
            assert!(r.predefined, "role {} must be predefined", r.id);
            assert!(r.id.starts_with("roles/"), "bad role id {}", r.id);
            assert!(seen_ids.insert(r.id.clone()), "duplicate role id {}", r.id);
            assert!(!r.title.is_empty());
            assert!(!r.description.is_empty());
            assert!(!r.permissions.is_empty());
            let mut seen_perms = BTreeSet::new();
            for p in &r.permissions {
                assert!(
                    valid_permission(p),
                    "role {} references unknown permission {p}",
                    r.id
                );
                assert!(
                    seen_perms.insert(p.as_str()),
                    "role {} has duplicate permission {p}",
                    r.id
                );
            }
        }
        let owner_perms = predefined_role_permissions(ROLE_OWNER).unwrap();
        assert_eq!(owner_perms.len(), ALL_PERMISSIONS.len());
        let admin_perms = predefined_role_permissions(ROLE_ORG_ADMIN).unwrap();
        assert_eq!(admin_perms.len(), ALL_PERMISSIONS.len() - 1);
        assert!(!admin_perms.iter().any(|p| p == "org.owners.manage"));
        assert!(predefined_role_permissions("roles/does-not-exist").is_none());

        for org_role in [OrgRole::Owner, OrgRole::Admin, OrgRole::Member, OrgRole::Viewer] {
            let iam_role = org_role_to_iam_role(org_role);
            assert!(predefined_role_permissions(iam_role).is_some());
        }

        assert!(valid_role_id_for_org("acme", ROLE_OWNER));
        assert!(valid_role_id_for_org("acme", "orgs/acme/roles/deployer"));
        assert!(!valid_role_id_for_org("acme", "orgs/other/roles/deployer"));
        assert!(!valid_role_id_for_org("acme", "orgs/acme/roles/BAD"));
        assert!(!valid_role_id_for_org("acme", "roles/unknown"));

        // Governed tag short names.
        assert!(valid_tag_short_name("env"));
        assert!(valid_tag_short_name("a.b_c-1"));
        assert!(valid_tag_short_name(&"t".repeat(MAX_TAG_SHORT_NAME_LEN)));
        assert!(!valid_tag_short_name(""));
        assert!(!valid_tag_short_name(&"t".repeat(MAX_TAG_SHORT_NAME_LEN + 1)));
        assert!(!valid_tag_short_name("-leading"));
        assert!(!valid_tag_short_name(".leading"));
        assert!(!valid_tag_short_name("_leading"));
        assert!(!valid_tag_short_name("Upper"));
    }

    #[test]
    fn cel_precedence_tags_string_methods_comparisons_and_limits() {
        let mut tags = BTreeMap::new();
        tags.insert("env".into(), "prod-us".into());
        let ctx = ConditionContext::from_resource(
            "sr:acme:prod:app-web",
            None,
            Some("cowfs"),
            tags,
            "sysroot.roots.mount_rw",
            1_700_000_000,
        );

        // Precedence: `!` binds tighter than `&&`, which binds tighter than `||`.
        assert!(eval_condition("!false && false || true", &ctx));
        assert!(eval_condition("true || false && false", &ctx));
        assert!(eval_condition("false && true || true", &ctx));
        assert!(!eval_condition("(true || true) && false", &ctx));
        assert!(!eval_condition("!(true || false)", &ctx));
        assert!(!eval_condition("!true || false", &ctx));
        assert!(eval_condition("!!true", &ctx));

        // Short-circuit evaluation avoids evaluating type-mismatched rhs.
        assert!(!eval_condition("false && (1 == 'bad')", &ctx));
        assert!(!eval_condition("true || (1 == 'bad')", &ctx));

        // Tags: hasTag, getTag (`resource.tag(...)`), absent tag defaults to "" while matchTag fails.
        assert!(eval_condition("resource.hasTag('env')", &ctx));
        assert!(!eval_condition("resource.hasTag('missing')", &ctx));
        assert!(eval_condition("resource.tag('env') == 'prod-us'", &ctx));
        assert!(eval_condition("resource.tag('missing') == ''", &ctx));
        assert!(!eval_condition("resource.matchTag('missing', '')", &ctx));
        assert!(eval_condition("resource.tag('env').startsWith('prod-')", &ctx));

        // String methods & all attributes/aliases + escape sequences + UTF-8.
        assert!(eval_condition(
            "resource.id == 'sr:acme:prod:app-web' && resource.type == 'sysroot' && resource.org == 'acme' && resource.name == 'app-web' && request.permission == 'sysroot.roots.mount_rw'",
            &ctx
        ));
        assert!(eval_condition("resource.name.startsWith('app-')", &ctx));
        assert!(eval_condition("resource.name.endsWith('-web')", &ctx));
        assert!(eval_condition("resource.name.contains('p-w')", &ctx));
        assert!(!eval_condition("resource.name.endsWith('app')", &ctx));
        assert!(eval_condition(r#""a\"b\\c" == 'a"b\\c'"#, &ctx));
        assert!(eval_condition(r#"'it\'s' == "it's""#, &ctx));
        assert!(eval_condition("'café' == \"café\"", &ctx));

        // Comparisons on int/str/bool + fail-closed type mismatches & non-bool root.
        assert!(eval_condition("request.epoch > 1699999999 && request.epoch <= 1700000000", &ctx));
        assert!(eval_condition("request.epoch != 0 && true == true && true != false", &ctx));
        assert!(!eval_condition("true < false", &ctx));
        assert!(!eval_condition("resource.name == 42", &ctx));
        assert!(!eval_condition("request.epoch.startsWith('17')", &ctx));
        assert!(!eval_condition("'non-bool'", &ctx));
        assert!(!eval_condition("42", &ctx));

        // Parse rejections: length limit, token limit, nesting depth, escapes, control chars, trailing tokens.
        let ok_len = format!("'{}' == ''", "a".repeat(MAX_CONDITION_LEN - 8));
        assert_eq!(ok_len.len(), MAX_CONDITION_LEN);
        assert!(parse_condition(&ok_len).is_ok());

        let too_long = format!("'{}' == ''", "a".repeat(MAX_CONDITION_LEN - 7));
        assert!(too_long.len() > MAX_CONDITION_LEN);
        assert!(parse_condition(&too_long).is_err());

        // > MAX_CONDITION_TOKENS (each "true||" is 2 tokens; 65 repeats = 130+ tokens, well under 512B).
        let too_many_tokens = format!("{}true", "true||".repeat(65));
        assert!(too_many_tokens.len() <= MAX_CONDITION_LEN);
        assert!(parse_condition(&too_many_tokens).is_err());

        // Deep unary `!` exceeds MAX_CONDITION_DEPTH.
        let too_deep_unary = format!("{}true", "!".repeat(MAX_CONDITION_DEPTH + 2));
        assert!(parse_condition(&too_deep_unary).is_err());

        assert!(parse_condition("'unterminated").is_err());
        assert!(parse_condition("'bad\\nescape' == ''").is_err());
        assert!(parse_condition("'ctrl\x07char' == ''").is_err());
        assert!(parse_condition("true false").is_err());
        assert!(parse_condition("resource.name.matches('.*')").is_err());
        assert!(parse_condition("resource.name.startsWith(123)").is_err());
    }

    #[test]
    fn org_ns_sysroot_inheritance_and_service_account_principals() {
        let sa_principal = "serviceAccount:acme:ci-bot".to_owned();
        let principals = BTreeSet::from([sa_principal.clone(), "allOrgMembers".to_owned()]);

        let bindings = vec![
            IamBindingRecord {
                id: "b-org".into(),
                org_id: "org:acme".into(),
                resource_id: "org:acme".into(),
                role: ROLE_REGISTRY_READER.into(),
                principal: sa_principal.clone(),
                condition: None,
                synthetic: false,
                created_by: 0,
                created_at: 1,
            },
            IamBindingRecord {
                id: "b-ns".into(),
                org_id: "org:acme".into(),
                resource_id: "ns:acme:prod".into(),
                role: ROLE_SYSROOT_WRITER.into(),
                principal: sa_principal.clone(),
                condition: None,
                synthetic: false,
                created_by: 0,
                created_at: 1,
            },
            IamBindingRecord {
                id: "b-sr".into(),
                org_id: "org:acme".into(),
                resource_id: "sr:acme:prod:app".into(),
                role: ROLE_SYSROOT_ADMIN.into(),
                principal: sa_principal.clone(),
                condition: None,
                synthetic: false,
                created_by: 0,
                created_at: 1,
            },
            // Unrelated org binding must never leak.
            IamBindingRecord {
                id: "b-other-org".into(),
                org_id: "org:other".into(),
                resource_id: "org:other".into(),
                role: ROLE_OWNER.into(),
                principal: sa_principal.clone(),
                condition: None,
                synthetic: false,
                created_by: 0,
                created_at: 1,
            },
        ];

        let eval = |resource_id: &str, permission: &str, deny: &[IamDenyPolicyRecord]| {
            evaluate_iam(&IamEvalInput {
                resource_id,
                resource_kind: None,
                backing: Some("cloudfs"),
                permission,
                policy_epoch: 7,
                now_sec: 1_700_000_000,
                principals: &principals,
                bindings: &bindings,
                deny_policies: deny,
                custom_roles: &[],
                tag_bindings: &[],
            })
        };

        // Org binding inherits down to NS and Sysroot.
        assert!(eval("org:acme", "registry.pull", &[]).allowed);
        assert!(eval("ns:acme:prod", "registry.pull", &[]).allowed);
        assert!(eval("sr:acme:prod:app", "registry.pull", &[]).allowed);
        assert!(eval("sr:acme:dev:box", "registry.pull", &[]).allowed);

        // NS binding applies to ns:acme:prod and sr:acme:prod:*, NOT org:acme or ns:acme:dev.
        assert!(eval("ns:acme:prod", "sysroot.roots.mount_rw", &[]).allowed);
        assert!(eval("sr:acme:prod:app", "sysroot.roots.mount_rw", &[]).allowed);
        assert!(eval("sr:acme:prod:worker", "sysroot.roots.mount_rw", &[]).allowed);
        assert_eq!(
            eval("org:acme", "sysroot.roots.mount_rw", &[]).effect,
            IamEffect::DefaultDeny
        );
        assert_eq!(
            eval("sr:acme:dev:box", "sysroot.roots.mount_rw", &[]).effect,
            IamEffect::DefaultDeny
        );

        // Sysroot binding applies only to sr:acme:prod:app, NOT parent NS or sibling sysroot.
        assert!(eval("sr:acme:prod:app", "sysroot.roots.posix_root", &[]).allowed);
        assert_eq!(
            eval("ns:acme:prod", "sysroot.roots.posix_root", &[]).effect,
            IamEffect::DefaultDeny
        );
        assert_eq!(
            eval("sr:acme:prod:worker", "sysroot.roots.posix_root", &[]).effect,
            IamEffect::DefaultDeny
        );

        // Cross-org Owner binding does not grant org.owners.manage in acme.
        assert_eq!(
            eval("org:acme", "org.owners.manage", &[]).effect,
            IamEffect::DefaultDeny
        );

        // Namespace-level wildcard Deny policy blocks serviceAccount on child sysroots only.
        let ns_deny = vec![IamDenyPolicyRecord {
            id: "dp-ns".into(),
            org_id: "org:acme".into(),
            resource_id: "ns:acme:prod".into(),
            display_name: "Block prod sysroot ops for CI".into(),
            rules: vec![IamDenyRule {
                denied_principals: vec![sa_principal.clone()],
                exception_principals: vec![],
                denied_permissions: vec!["sysroot.roots.*".into()],
                condition: None,
            }],
            created_by: 0,
            created_at: 2,
        }];
        let blocked = eval("sr:acme:prod:app", "sysroot.roots.posix_root", &ns_deny);
        assert_eq!(blocked.effect, IamEffect::Deny);
        assert_eq!(blocked.matched_deny[0].matched_principal, sa_principal);
        assert_eq!(
            blocked.matched_deny[0].matched_permission,
            "sysroot.roots.*"
        );
        // An unevaluable persisted Deny remains effective and explains the error.
        let mut invalid = ns_deny.clone();
        let expression = "true || (1 == 'bad')";
        assert!(checked_condition(expression).is_err());
        invalid[0].rules[0].condition = Some(IamCondition {
            title: "invalid".into(),
            description: String::new(),
            expression: expression.into(),
        });
        let result = eval("sr:acme:prod:app", "sysroot.roots.posix_root", &invalid);
        assert_eq!(result.effect, IamEffect::Deny);
        assert!(
            result.matched_deny[0]
                .condition_error
                .as_ref()
                .is_some_and(|e| !e.is_empty())
        );
        // Non-matching permission on same resource still allowed.
        assert!(eval("sr:acme:prod:app", "registry.pull", &ns_deny).allowed);

        // Phase 2 (#133): `root_squash=false` must NOT grant POSIX `0:0` without explicit
        // `has_posix_root`; `uid == 0` is squashed to `nobody` (65534) unless IAM grants it.
        let no_squash_ro =
            resolve_posix_identity(0, 100_000, 100_000, &[150_001], true, false, false, Some(2500));
        assert_eq!(no_squash_ro.uid, OSLOGIN_NOBODY_UID);
        assert_eq!(no_squash_ro.gid, OSLOGIN_NOBODY_GID);
        assert!(no_squash_ro.root_squashed);
        assert!(!no_squash_ro.groups.contains(&2500));
        assert!(!no_squash_ro.groups.contains(&OSLOGIN_DEFAULT_WRITER_GID));

        // Explicit `has_posix_root=true` grants POSIX `0:0` while still stripping writer GIDs on RO.
        let explicit_root_ro =
            resolve_posix_identity(0, 100_000, 100_000, &[150_001], true, true, true, Some(2500));
        assert_eq!(explicit_root_ro.uid, 0);
        assert_eq!(explicit_root_ro.gid, 0);
        assert!(!explicit_root_ro.root_squashed);
        assert!(!explicit_root_ro.groups.contains(&2500));
        assert!(!explicit_root_ro.groups.contains(&OSLOGIN_DEFAULT_WRITER_GID));
        assert!(explicit_root_ro.groups.contains(&150_001));

        let user_ro = resolve_posix_identity(1001, 101_001, 101_001, &[150_002], true, false, true, Some(2500));
        assert!(!user_ro.groups.contains(&2500));
        assert!(!user_ro.groups.contains(&OSLOGIN_DEFAULT_WRITER_GID));
        assert!(user_ro.groups.contains(&150_002));
    }

    #[test]
    fn varlink_permissions_least_privilege_role_grants_and_explicit_deny() {
        let all_varlink = [
            PERM_VARLINK_INTROSPECT,
            PERM_VARLINK_MANAGER_READ,
            PERM_VARLINK_MANAGER_MANAGE,
            PERM_VARLINK_BOOT_READ,
            PERM_VARLINK_BOOT_MANAGE,
            PERM_VARLINK_BOOT_FACTORY_RESET,
            PERM_VARLINK_SYSUPDATE_READ,
            PERM_VARLINK_SYSUPDATE_MANAGE,
            PERM_VARLINK_EXT_READ,
            PERM_VARLINK_EXT_MANAGE,
            PERM_VARLINK_HOME_READ,
            PERM_VARLINK_HOME_MANAGE,
            PERM_VARLINK_CREDS_READ,
            PERM_VARLINK_CREDS_MANAGE,
            PERM_VARLINK_REPART_READ,
            PERM_VARLINK_REPART_MANAGE,
        ];
        let read_only_varlink = [
            PERM_VARLINK_INTROSPECT,
            PERM_VARLINK_MANAGER_READ,
            PERM_VARLINK_BOOT_READ,
            PERM_VARLINK_SYSUPDATE_READ,
            PERM_VARLINK_EXT_READ,
            PERM_VARLINK_HOME_READ,
            PERM_VARLINK_CREDS_READ,
            PERM_VARLINK_REPART_READ,
        ];
        let operator_manage_varlink = [
            PERM_VARLINK_MANAGER_MANAGE,
            PERM_VARLINK_BOOT_MANAGE,
            PERM_VARLINK_SYSUPDATE_MANAGE,
            PERM_VARLINK_EXT_MANAGE,
        ];
        let operator_forbidden_varlink = [
            PERM_VARLINK_BOOT_FACTORY_RESET,
            PERM_VARLINK_CREDS_MANAGE,
            PERM_VARLINK_HOME_MANAGE,
            PERM_VARLINK_REPART_MANAGE,
        ];

        assert!(ALL_PERMISSIONS.len() <= MAX_ROLE_PERMISSIONS);
        for perm in all_varlink {
            assert!(valid_permission(perm), "missing Varlink perm {perm}");
        }
        assert!(valid_deny_permission_pattern("varlink.*"));
        assert!(valid_deny_permission_pattern("varlink.boot.*"));
        assert!(valid_deny_permission_pattern("varlink.credentials.*"));

        let eval_role = |role: &str, permission: &str, deny: &[IamDenyPolicyRecord]| {
            let principal = "serviceAccount:acme:acp-client".to_owned();
            let principals = BTreeSet::from([principal.clone()]);
            let bindings = vec![IamBindingRecord {
                id: format!("bind-{role}"),
                org_id: "org:acme".into(),
                resource_id: "org:acme".into(),
                role: role.to_owned(),
                principal,
                condition: None,
                synthetic: false,
                created_by: 0,
                created_at: 1,
            }];
            evaluate_iam(&IamEvalInput {
                resource_id: "org:acme",
                resource_kind: Some("org"),
                backing: None,
                permission,
                policy_epoch: 1,
                now_sec: 1_700_000_000,
                principals: &principals,
                bindings: &bindings,
                deny_policies: deny,
                custom_roles: &[],
                tag_bindings: &[],
            })
        };

        // Owner & Org Admin receive all 16 Varlink permissions.
        for role in [ROLE_OWNER, ROLE_ORG_ADMIN] {
            for perm in all_varlink {
                let res = eval_role(role, perm, &[]);
                assert!(res.allowed, "{role} should be allowed {perm}");
                assert_eq!(res.effect, IamEffect::Allow);
            }
        }

        // Viewer/Reader (and Member/Writer) receive ONLY introspect + *.read.
        for role in [ROLE_SYSROOT_READER, ROLE_SYSROOT_WRITER] {
            for perm in all_varlink {
                let res = eval_role(role, perm, &[]);
                if read_only_varlink.contains(&perm) {
                    assert!(res.allowed, "{role} should be allowed {perm}");
                } else {
                    assert!(!res.allowed, "{role} MUST NOT be allowed {perm}");
                    assert_eq!(res.effect, IamEffect::DefaultDeny);
                }
            }
        }

        // Cluster Operator receives introspect + *.read + operational manage (NOT factory_reset/creds/home/repart manage).
        for perm in read_only_varlink.into_iter().chain(operator_manage_varlink) {
            let res = eval_role(ROLE_CLUSTER_OPERATOR, perm, &[]);
            assert!(res.allowed, "operator should be allowed {perm}");
        }
        for perm in operator_forbidden_varlink {
            let res = eval_role(ROLE_CLUSTER_OPERATOR, perm, &[]);
            assert!(!res.allowed, "operator MUST NOT be allowed {perm}");
            assert_eq!(res.effect, IamEffect::DefaultDeny);
        }

        // Explicit Deny overrides Allow even for ROLE_OWNER and ROLE_CLUSTER_OPERATOR.
        let deny = vec![IamDenyPolicyRecord {
            id: "deny-varlink-boot".into(),
            org_id: "org:acme".into(),
            resource_id: "org:acme".into(),
            display_name: "Block destructive Varlink boot actions".into(),
            rules: vec![IamDenyRule {
                denied_principals: vec!["serviceAccount:acme:acp-client".into()],
                exception_principals: vec![],
                denied_permissions: vec![
                    PERM_VARLINK_BOOT_FACTORY_RESET.into(),
                    "varlink.sysupdate.*".into(),
                ],
                condition: None,
            }],
            created_by: 0,
            created_at: 2,
        }];
        let owner_reset = eval_role(ROLE_OWNER, PERM_VARLINK_BOOT_FACTORY_RESET, &deny);
        assert!(!owner_reset.allowed);
        assert_eq!(owner_reset.effect, IamEffect::Deny);

        let op_sysupdate = eval_role(ROLE_CLUSTER_OPERATOR, PERM_VARLINK_SYSUPDATE_MANAGE, &deny);
        assert!(!op_sysupdate.allowed);
        assert_eq!(op_sysupdate.effect, IamEffect::Deny);

        // Non-denied Varlink permissions remain allowed.
        let op_mgr = eval_role(ROLE_CLUSTER_OPERATOR, PERM_VARLINK_MANAGER_MANAGE, &deny);
        assert!(op_mgr.allowed);
        assert_eq!(op_mgr.effect, IamEffect::Allow);
    }

    #[test]
    fn h6_fs_group_bounds_and_resolve_posix_identity_reject_reserved_ranges() {
        for bad in [
            0,
            1,
            999,
            OSLOGIN_NOBODY_GID,
            OSLOGIN_NOBODY_GID + 1,
            OSLOGIN_UID_BASE,
            OSLOGIN_UID_BASE + 7,
            OSLOGIN_GROUP_GID_BASE,
            OSLOGIN_GROUP_GID_BASE + 12,
            OSLOGIN_SA_UID_BASE,
            OSLOGIN_SA_UID_BASE + 99,
            u32::MAX,
        ] {
            assert!(!valid_fs_group(bad), "fs_group {bad} must be rejected");
            let resolved = resolve_posix_identity(
                5,
                100_005,
                100_005,
                &[],
                false,
                false,
                true,
                Some(bad),
            );
            assert!(
                !resolved.groups.contains(&bad),
                "resolve_posix_identity must NOT inject reserved fs_group {bad} into groups={:?}",
                resolved.groups
            );
            assert!(resolved.groups.contains(&OSLOGIN_DEFAULT_WRITER_GID));
        }

        for good in [OSLOGIN_FSGROUP_MIN, 2_000, 4_500, OSLOGIN_FSGROUP_MAX] {
            assert!(valid_fs_group(good), "fs_group {good} must be allowed");
            let resolved = resolve_posix_identity(
                5,
                100_005,
                100_005,
                &[],
                false,
                false,
                true,
                Some(good),
            );
            assert!(
                resolved.groups.contains(&good),
                "resolve_posix_identity must include valid fs_group {good}"
            );
        }
    }

    #[test]
    fn m6_valid_oslogin_posix_username_rejects_reserved_and_sa_prefixes() {
        for bad in [
            "",
            "root",
            "admin",
            "administrator",
            "nobody",
            "nogroup",
            "guest",
            "wheel",
            "sudo",
            "daemon",
            "bin",
            "sys",
            "sa-ops",
            "sa-a",
            "systemd-network",
            "systemd-resolve",
            "Alice",
            "1alice",
            "-alice",
            ".alice",
            "alice/bob",
            "alice bob",
            &"a".repeat(33),
        ] {
            assert!(
                !valid_oslogin_posix_username(bad),
                "reserved/invalid posix_username '{bad}' must be rejected"
            );
        }
        for good in ["a", "alice", "alice.smith_1-2", &"a".repeat(32)] {
            assert!(
                valid_oslogin_posix_username(good),
                "valid posix_username '{good}' must be accepted"
            );
        }
    }
}
