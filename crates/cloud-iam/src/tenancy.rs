//! Cloud Tenancy control-plane REST DTOs, canonical resource/DO naming, label validation,
//! and OrgRole policy helpers (`#116` Track B).
use abi::sysroot::{DEFAULT_SYSROOT_ID, OrgRole, SysrootBacking};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const MAX_DISPLAY_NAME_LEN: usize = 128;
pub const MAX_LABELS: usize = 32;
pub const MAX_LABEL_KEY_LEN: usize = 63;
pub const MAX_LABEL_VAL_LEN: usize = 128;
pub const MAX_IMAGE_REF_LEN: usize = 256;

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
    format!("sr_{org_slug}_{ns_slug}_{sr_slug}")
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

/// Baseline policy helpers for Phase B1 `OrgRole` values.
pub trait OrgRolePolicy {
    fn can_manage_org(self) -> bool;
    fn can_manage_owners(self) -> bool;
    fn can_write(self) -> bool;
    fn can_read(self) -> bool;
}

impl OrgRolePolicy for OrgRole {
    fn can_manage_org(self) -> bool {
        matches!(self, Self::Owner | Self::Admin)
    }

    fn can_manage_owners(self) -> bool {
        matches!(self, Self::Owner)
    }

    fn can_write(self) -> bool {
        matches!(self, Self::Owner | Self::Admin | Self::Member)
    }

    fn can_read(self) -> bool {
        true
    }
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
    /// Mark and prepare this sysroot as a bootable OS root (sets `os.bootable=true` & `os.usr=current`).
    #[serde(default)]
    pub bootable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSysrootLabelsReq {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_validation_is_strict() {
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
        assert_eq!(
            cowfs_volume_id_for("acme", "prod", "web"),
            "sr_acme_prod_web"
        );
        assert_ne!(
            cowfs_volume_id_for("a-b", "c", "d"),
            cowfs_volume_id_for("a", "b-c", "d")
        );
        let max = "z".repeat(abi::sysroot::MAX_SLUG_LEN);
        assert!(abi::auth_v2::valid_id(&cowfs_volume_id_for(
            &max, &max, &max
        )));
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
