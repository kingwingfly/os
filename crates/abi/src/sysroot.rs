//! Multi-Sysroot Cloud & Organization/Namespace tenancy ABI (`#116` Track B Phase B1).
//!
//! Shared between Cloudflare Worker (`crates/worker`), client kernel (`crates/client-kernel`),
//! Settings GUI (`crates/services`), and `sysrootctl` (`crates/utilities`).
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_ORG_SLUG: &str = "default";
pub const DEFAULT_ORG_ID: &str = "org:default";
pub const DEFAULT_NS_SLUG: &str = "default";
pub const DEFAULT_NS_ID: &str = "ns:default:default";
pub const DEFAULT_SYSROOT_SLUG: &str = "default";
pub const DEFAULT_SYSROOT_ID: &str = "sr:default:default:default";

pub const MAX_SLUG_LEN: usize = 32;
pub const MAX_DISPLAY_NAME_LEN: usize = 128;
pub const MAX_LABELS: usize = 32;
pub const MAX_LABEL_KEY_LEN: usize = 63;
pub const MAX_LABEL_VAL_LEN: usize = 128;
pub const MAX_IMAGE_REF_LEN: usize = 256;

/// Character device path for kernel-mediated Cloud Control Plane & Sysroot operations (`sysrootctl`, `iamctl`).
pub const CLOUD_CTL_DEVICE: &str = "/dev/cloud-ctl";
/// `ioctl` request on `/dev/cloud-ctl` to invoke an authenticated `/api/cloud/*` control plane endpoint.
pub const CLOUD_CTL_IOCTL: u32 = 0x5352_0001;
/// `ioctl` request on `/dev/cloud-ctl` to attach a cloud sysroot at `/mnt/sysroots/...`.
pub const CLOUD_ATTACH_IOCTL: u32 = 0x5352_0002;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudApiIoctlReq {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub body: Option<serde_json::Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudApiIoctlResp {
    pub status: u16,
    pub body: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudAttachSysrootReq {
    pub sysroot_id: String,
    pub org_slug: String,
    pub namespace_slug: String,
    pub slug: String,
    pub backing: SysrootBacking,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub volume_id: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub mountpoint: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAttachSysrootResp {
    pub sysroot_id: String,
    pub mountpoint: String,
    pub backing: SysrootBacking,
    pub read_only: bool,
}

/// Validate a DNS-label-compatible resource slug (`[a-z0-9][a-z0-9-]{0,62}`, never ending with `-`).
pub fn valid_slug(raw: &str) -> bool {
    let b = raw.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_SLUG_LEN
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Validate a freeform resource label key (`[a-zA-Z0-9._/-]{1,63}`, starting with ASCII alphanumeric).
pub fn valid_label_key(raw: &str) -> bool {
    let b = raw.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_LABEL_KEY_LEN
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'.' | b'_' | b'-' | b'/'))
}

/// Validate a freeform resource label value (`[a-zA-Z0-9._:@/-]{0,128}`).
pub fn valid_label_value(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() <= MAX_LABEL_VAL_LEN
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(*c, b'.' | b'_' | b'-' | b':' | b'@' | b'/')
        })
}

pub fn validate_labels(labels: &BTreeMap<String, String>) -> Result<(), &'static str> {
    if labels.len() > MAX_LABELS {
        return Err("too many labels (max 32)");
    }
    for (k, v) in labels {
        if !valid_label_key(k) {
            return Err("invalid label key");
        }
        if !valid_label_value(v) {
            return Err("invalid label value");
        }
    }
    Ok(())
}

pub fn org_id_for(org_slug: &str) -> String {
    format!("org:{org_slug}")
}

pub fn namespace_id_for(org_slug: &str, ns_slug: &str) -> String {
    format!("ns:{org_slug}:{ns_slug}")
}

pub fn sysroot_id_for(org_slug: &str, ns_slug: &str, sr_slug: &str) -> String {
    format!("sr:{org_slug}:{ns_slug}:{sr_slug}")
}

/// Canonical `StorageVolume` / `ClusterState` / `Registry` tenant shard name for an Organization.
pub fn org_tenant_name(org_slug: &str) -> String {
    format!("org-{org_slug}")
}

/// Canonical `StorageVolume` volume ID for a `cowfs`-backed cloud sysroot.
pub fn cowfs_volume_id_for(org_slug: &str, ns_slug: &str, sr_slug: &str) -> String {
    format!("sr-{org_slug}-{ns_slug}-{sr_slug}")
}

/// Canonical `OsAuthority` Durable Object shard name for a `cloudfs`-backed cloud sysroot.
/// The seeded default sysroot maps to the legacy `"filesystem"` DO for 100% backward compatibility.
pub fn cloudfs_do_name(sysroot_id: &str) -> String {
    if sysroot_id == DEFAULT_SYSROOT_ID {
        "filesystem".to_owned()
    } else {
        format!("sysroot:{sysroot_id}")
    }
}

/// Baseline Organization role (Phase B1; extended with full GCP-style custom roles, Governed Tags,
/// Conditions, and Explicit Deny in Phase B2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrgRole {
    Owner,
    Admin,
    Member,
    Viewer,
}

impl OrgRole {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" | "editor" => Some(Self::Member),
            "viewer" | "reader" => Some(Self::Viewer),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
            Self::Viewer => "viewer",
        }
    }

    pub const fn can_manage_org(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    pub const fn can_manage_owners(self) -> bool {
        matches!(self, Self::Owner)
    }

    pub const fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Member)
    }

    pub const fn can_read(self) -> bool {
        true
    }
}

/// Backing engine class for a cloud sysroot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SysrootBacking {
    /// `StorageVolume` DO + R2 packs: fenced single-writer RWO lease, unlimited RO pins, O(1) snapshots & fork.
    Cowfs,
    /// Per-sysroot `OsAuthority` DO: concurrent multi-writer RWX POSIX filesystem tree.
    Cloudfs,
    /// OCI / `.cowpack` image booted from `RegistryDO` into an ephemeral or persistent `cowfs` root.
    Oci,
}

impl SysrootBacking {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cowfs" => Some(Self::Cowfs),
            "cloudfs" => Some(Self::Cloudfs),
            "oci" | "image" => Some(Self::Oci),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cowfs => "cowfs",
            Self::Cloudfs => "cloudfs",
            Self::Oci => "oci",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgRecord {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamespaceRecord {
    pub id: String,
    pub org_id: String,
    pub org_slug: String,
    pub slug: String,
    pub display_name: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysrootRecord {
    pub id: String,
    pub org_id: String,
    pub org_slug: String,
    pub namespace_id: String,
    pub namespace_slug: String,
    pub slug: String,
    pub display_name: String,
    pub backing: SysrootBacking,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub do_name: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgMemberRecord {
    pub org_id: String,
    pub uid: u32,
    pub username: String,
    pub role: OrgRole,
    pub joined_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgGroupRecord {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub display_name: String,
    #[serde(default)]
    pub member_uids: Vec<u32>,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudContextResponse {
    pub signed_in: bool,
    pub uid: u32,
    pub username: String,
    pub break_glass_disabled: bool,
    pub can_manage_break_glass: bool,
    pub default_org_id: String,
    pub default_namespace_id: String,
    pub default_sysroot_id: String,
    pub orgs: Vec<OrgRecord>,
    pub memberships: Vec<OrgMemberRecord>,
    pub namespaces: Vec<NamespaceRecord>,
    pub sysroots: Vec<SysrootRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOrgReq {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateNamespaceReq {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSysrootReq {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    pub backing: SysrootBacking,
    #[serde(default)]
    pub image_ref: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkSysrootReq {
    pub target_slug: String,
    #[serde(default)]
    pub target_namespace: Option<String>,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertMemberReq {
    pub username: String,
    pub role: OrgRole,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGroupReq {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMemberReq {
    pub username: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakGlassReq {
    pub disabled: bool,
}

/// Persisted optional client-side preference for cloud boot / attach selection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudBootPref {
    pub org_slug: String,
    pub namespace_slug: String,
    pub sysroot_slug: String,
    pub sysroot_id: String,
    pub backing: SysrootBacking,
    /// `"attach"` (`/mnt/cloud/<slug>`) or `"boot"` (mount/boot as `/`).
    pub mode: String,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub pin_default: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_and_label_validation_is_strict() {
        assert!(valid_slug("default"));
        assert!(valid_slug("acme-prod-1"));
        assert!(valid_slug("a"));
        assert!(!valid_slug(""));
        assert!(!valid_slug("-bad"));
        assert!(!valid_slug("bad-"));
        assert!(!valid_slug("Upper"));
        assert!(!valid_slug("a_b"));
        assert!(!valid_slug("a/b"));
        assert!(!valid_slug(&"a".repeat(33)));

        assert!(valid_label_key("env"));
        assert!(valid_label_key("team.os/role"));
        assert!(!valid_label_key(""));
        assert!(!valid_label_key("-bad"));
        assert!(valid_label_value("prod-us-east:1"));
        assert!(!valid_label_value("has spaces"));
    }

    #[test]
    fn canonical_ids_and_legacy_default_do_mapping_match_spec() {
        assert_eq!(org_id_for("acme"), "org:acme");
        assert_eq!(namespace_id_for("acme", "prod"), "ns:acme:prod");
        assert_eq!(sysroot_id_for("acme", "prod", "web"), "sr:acme:prod:web");
        assert_eq!(org_tenant_name("acme"), "org-acme");
        assert_eq!(cowfs_volume_id_for("acme", "prod", "web"), "sr-acme-prod-web");
        assert_eq!(cloudfs_do_name(DEFAULT_SYSROOT_ID), "filesystem");
        assert_eq!(
            cloudfs_do_name("sr:acme:prod:shared"),
            "sysroot:sr:acme:prod:shared"
        );
    }

    #[test]
    fn request_payloads_deny_unknown_fields() {
        let ok: CreateSysrootReq = serde_json::from_str(
            r#"{"slug":"work","backing":"cowfs","labels":{"env":"dev"}}"#,
        )
        .unwrap();
        assert_eq!(ok.slug, "work");
        assert_eq!(ok.backing, SysrootBacking::Cowfs);
        assert!(
            serde_json::from_str::<CreateSysrootReq>(
                r#"{"slug":"work","backing":"cowfs","extra":true}"#
            )
            .is_err()
        );
    }
}
