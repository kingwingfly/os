//! Minimal OS/device wire contract for `/dev/cloud-ctl` and Cloud Sysroot attachment
//! (`#116` Track B).
//!
//! Cloud control-plane REST DTOs, DO sharding helpers, and IAM policy evaluation live in
//! `crates/cloud-iam`, NOT here.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_ORG_SLUG: &str = "default";
pub const DEFAULT_ORG_ID: &str = "org:default";
pub const DEFAULT_NS_SLUG: &str = "default";
pub const DEFAULT_NS_ID: &str = "ns:default:default";
pub const DEFAULT_SYSROOT_SLUG: &str = "default";
pub const DEFAULT_SYSROOT_ID: &str = "sr:default:default:default";
/// Required HTTP header carrying the monotonic positive `cloudfs` claim generation (`>= 1`)
/// on every `POST /api/fs` and `POST /api/fs/data` request (Phase 2 `#133`, `#994` §2).
pub const SYSROOT_GENERATION_HEADER: &str = "X-OS-Sysroot-Generation";

pub const MAX_SLUG_LEN: usize = 32;

/// Resource label marking a sysroot as initialized with a bootable OS layout (`"true"`).
/// Stage 1 always verifies actual files on disk (`/usr/bin/init` or declared `/usr` DDI);
/// this label controls Stage 0 Cloud Boot Preset discovery and Settings UI presentation.
pub const LABEL_OS_BOOTABLE: &str = "os.bootable";
/// Resource label recording the immutable `/usr` DDI image selector (e.g., `"current"`).
pub const LABEL_OS_USR: &str = "os.usr";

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
    #[serde(default)]
    pub claim_generation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudAttachSysrootResp {
    pub sysroot_id: String,
    pub mountpoint: String,
    pub backing: SysrootBacking,
    pub read_only: bool,
}

/// Validate a DNS-label-compatible resource slug (`[a-z0-9][a-z0-9-]{0,31}`, never ending with `-`).
pub fn valid_slug(raw: &str) -> bool {
    let b = raw.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_SLUG_LEN
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && (b[b.len() - 1].is_ascii_lowercase() || b[b.len() - 1].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Wire tag for baseline Organization membership role.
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

impl SysrootRecord {
    /// Whether this sysroot carries the `os.bootable=true` OS-preset label.
    pub fn is_bootable(&self) -> bool {
        self.labels
            .get(LABEL_OS_BOOTABLE)
            .is_some_and(|v| v == "true" || v == "1")
    }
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
    fn slug_validation_is_strict() {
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
    }
}
