//! Phase 3 (`#134`) Worker DDI Catalog & Offline Cold-Root Delegation control plane.
//!
//! Enforces mandatory v4 dual post-quantum signatures (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) over
//! exact canonical transcripts matching `os-image` (`#1101` §1, §2, §5; `#1105` byte-for-byte),
//! strictly scoped to `official_public` (`root` + pinned `OS_IMAGE_TRUST_SHA384` cold-root
//! delegation, `public_unencrypted`), `private` (`org:personal-<uid>`, Wave E ZK `encrypted`),
//! and `org` (non-personal org with active non-stale `publisher_keys`, Wave E ZK `encrypted`).
//! Third-party public images are strictly rejected with HTTP `403`.
use crate::{
    api::{self, Reply},
    auth,
    db::{Db, int, text},
    tenancy::{
        ApiCaller, CreateSysrootReq, get_org_view_by_id,
        get_org_view_by_slug, is_org_deleting, list_user_org_views, member_role,
        publisher_keys::{lookup_publisher_key, read_bounded_body_bytes},
        resolve_api_caller_checked,
    },
};
use abi::sysroot::{OrgRole, SysrootBacking, valid_slug};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use os_cloud_iam::tenancy::{org_tenant_name, personal_org_id, personal_org_slug};
use os_core::permissions::{Store, is_guest_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use worker::*;

/// Signing context (`ctx`) for canonical v4 Catalog DDI manifests (`#1101` §1).
pub(crate) const SIGNING_DOMAIN_CATALOG_DDI_V4: &str = "os.catalog.ddi.v4";
/// Signing context (`ctx`) for offline cold-root delegation v4 payloads (`#1101` §2).
pub(crate) const SIGNING_DOMAIN_DELEGATION_V4: &str = "os.delegation.v4";
/// Signing context (`ctx`) for `POST /api/cloud/catalog/stage-official-volume` (`#134` R5-H8).
pub(crate) const SIGNING_DOMAIN_OFFICIAL_STAGE_V4: &str = "os.catalog.official.stage.v4";
pub(crate) const SCHEMA_VERSION_V4: u32 = 4;
pub(crate) const ALG_ML_DSA_87: &str = "ml-dsa-87";
pub(crate) const ALG_SLH_DSA_SHA2_256S: &str = "slh-dsa-sha2-256s";
pub(crate) const DETACHED_FORMAT: &str = "os.signature";
pub(crate) const TRUST_FORMAT: &str = "os.trust";

/// Reserved internal `publisher_org_id` for `official_public` DDIs (cannot collide with any
/// `org:<slug>` including `org:personal-0`, `org:official`, or `org:root`).
pub(crate) const OFFICIAL_PUBLISHER_ORG_ID: &str = "official:root";
/// Reserved canonical ID prefix segment for `official_public` DDIs (`_` is forbidden by
/// `valid_slug`, making tenant ID squatting mathematically impossible).
pub(crate) const OFFICIAL_ID_SEGMENT: &str = "official_public";

pub(crate) const ENCRYPTION_PUBLIC_UNENCRYPTED: &str = "public_unencrypted";
pub(crate) const ENCRYPTION_ENCRYPTED: &str = "encrypted";

/// Phase 5 (`#136`): Catalog feed envelope schema version & bounded `OFFLINE_METADATA_TTL_SECS`.
pub(crate) const CATALOG_FEED_SCHEMA_VERSION: u32 = 1;
pub(crate) const DEFAULT_OFFLINE_METADATA_TTL_SECS: u64 = 86_400;
pub(crate) const MIN_OFFLINE_METADATA_TTL_SECS: u64 = 60;
pub(crate) const MAX_OFFLINE_METADATA_TTL_SECS: u64 = 2_592_000;

/// Bounded streaming request body limits (enforced BEFORE JSON deserialization; `413` on overflow).
/// Note: an `SLH-DSA-SHA2-256s` signature is 29,792 raw bytes (~39,723 base64url chars).
pub(crate) const MAX_CATALOG_PUBLISH_REQ_BYTES: usize = 256 * 1024;
pub(crate) const MAX_MANIFEST_JSON_BYTES: usize = 64 * 1024;
pub(crate) const MAX_DELEGATION_REQ_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_ROTATION_REQ_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_TRUST_JSON_BYTES: usize = 256 * 1024;
pub(crate) const MAX_DELEGATION_JSON_BYTES: usize = 128 * 1024;
pub(crate) const MAX_CLAIM_REQ_BYTES: usize = 16 * 1024;
pub(crate) const MAX_CREATE_SYSROOT_REQ_BYTES: usize = 32 * 1024;
const MAX_ROTATIONS_PER_REQ: usize = 32;
const MAX_STORED_ROTATIONS: usize = 64;

const MAX_LIST_CATALOG_ROWS: usize = 500;
const MAX_DELEGATION_ID_LEN: usize = 128;
const MAX_DDI_SLUG_LEN: usize = 64;
const MAX_DDI_VERSION_LEN: usize = 128;
const MAX_PUBLISHER_KEY_ID_LEN: usize = 128;
const MAX_DESCRIPTION_LEN: usize = 512;
const MAX_OCI_REF_LEN: usize = 256;
const MAX_ARCH_LEN: usize = 64;
const MAX_TENANT_LEN: usize = 64;
const MAX_VOLUME_ID_LEN: usize = 128;
const MAX_REVOKED_DELEGATIONS: usize = 4096;
const SHA384_HEX_LEN: usize = 96;

/// Idempotent SQLite tables for v4 dual-signed catalog DDIs, cold-root delegations, and monotonic
/// pinned trust state (preserves `SCHEMA_VERSION = "11"`).
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS catalog_ddis(\
        id TEXT PRIMARY KEY, \
        slug TEXT NOT NULL, \
        version TEXT NOT NULL, \
        kind TEXT NOT NULL, \
        scope TEXT NOT NULL, \
        publisher_org_id TEXT NOT NULL, \
        publisher_key_id TEXT NOT NULL, \
        key_epoch INTEGER NOT NULL, \
        tenant TEXT, \
        volume_id TEXT, \
        oci_ref TEXT, \
        root_digest_sha384 TEXT NOT NULL, \
        manifest_json TEXT NOT NULL, \
        manifest_sha384 TEXT NOT NULL, \
        mldsa_sig_b64 TEXT NOT NULL, \
        slh_sig_b64 TEXT NOT NULL, \
        delegation_id TEXT, \
        delegation_json TEXT, \
        encryption_mode TEXT NOT NULL, \
        created_by INTEGER NOT NULL, \
        created_at INTEGER NOT NULL, \
        revoked_at INTEGER, \
        release_seq INTEGER, \
        UNIQUE(publisher_org_id, slug, version)\
    )",
    "CREATE INDEX IF NOT EXISTS catalog_ddis_scope_kind ON catalog_ddis(scope, kind)",
    "CREATE INDEX IF NOT EXISTS catalog_ddis_org_scope ON catalog_ddis(publisher_org_id, scope)",
    "CREATE INDEX IF NOT EXISTS catalog_ddis_volume ON catalog_ddis(tenant, volume_id)",
    "CREATE INDEX IF NOT EXISTS catalog_ddis_oci_ref ON catalog_ddis(oci_ref)",
    "CREATE TABLE IF NOT EXISTS cold_root_delegations(\
        id TEXT PRIMARY KEY, \
        delegation_id TEXT NOT NULL UNIQUE, \
        scope TEXT NOT NULL, \
        publisher TEXT NOT NULL, \
        publisher_key_id TEXT NOT NULL, \
        key_epoch INTEGER NOT NULL, \
        ml_dsa_87_pk_b64 TEXT NOT NULL, \
        dsa_kid_hex TEXT NOT NULL, \
        slh_dsa_sha2_256s_pk_b64 TEXT NOT NULL, \
        slh_kid_hex TEXT NOT NULL, \
        not_before INTEGER NOT NULL, \
        expires_at INTEGER NOT NULL, \
        revocation_seq INTEGER NOT NULL, \
        delegation_json TEXT NOT NULL, \
        trust_sha384 TEXT NOT NULL, \
        created_by INTEGER NOT NULL, \
        created_at INTEGER NOT NULL, \
        revoked_at INTEGER\
    )",
    "CREATE INDEX IF NOT EXISTS cold_root_delegations_pubkey ON cold_root_delegations(publisher_key_id, key_epoch)",
    "CREATE TABLE IF NOT EXISTS cold_root_trust_state(\
        id INTEGER PRIMARY KEY CHECK(id = 1), \
        anchor_trust_sha384 TEXT NOT NULL DEFAULT '', \
        trust_epoch INTEGER NOT NULL DEFAULT 1, \
        trust_sha384 TEXT NOT NULL, \
        trust_json TEXT NOT NULL, \
        min_delegation_revocation_seq INTEGER NOT NULL DEFAULT 0, \
        revoked_delegations_json TEXT NOT NULL DEFAULT '[]', \
        rotations_json TEXT NOT NULL DEFAULT '[]', \
        trusted_anchors_json TEXT NOT NULL DEFAULT '[]', \
        updated_at INTEGER NOT NULL\
    )",
    "CREATE TABLE IF NOT EXISTS cold_root_trust_floor(\
        id INTEGER PRIMARY KEY CHECK(id = 1), \
        max_seen_epoch INTEGER NOT NULL DEFAULT 0, \
        max_min_delegation_revocation_seq INTEGER NOT NULL DEFAULT 0, \
        revoked_delegations_json TEXT NOT NULL DEFAULT '[]', \
        revoked_keys_json TEXT NOT NULL DEFAULT '[]', \
        updated_at INTEGER NOT NULL\
    )",
    "CREATE TABLE IF NOT EXISTS catalog_official_staging(\
        tenant TEXT NOT NULL, \
        volume_id TEXT NOT NULL, \
        publisher_uid INTEGER NOT NULL, \
        delegation_id TEXT NOT NULL, \
        expected_root_sha384 TEXT, \
        revision INTEGER NOT NULL DEFAULT 1, \
        sig_version INTEGER NOT NULL DEFAULT 0, \
        created_at_ms INTEGER NOT NULL, \
        expires_at_ms INTEGER NOT NULL, \
        consumed_at_ms INTEGER, \
        consumed_ddi_id TEXT, \
        PRIMARY KEY(tenant, volume_id)\
    )",
    "CREATE INDEX IF NOT EXISTS catalog_official_staging_expires ON catalog_official_staging(expires_at_ms)",
];

pub fn schema(sql: &SqlStorage) -> Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    crate::db::ensure_column(
        sql,
        "cold_root_trust_state",
        "anchor_trust_sha384",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    crate::db::ensure_column(
        sql,
        "cold_root_trust_state",
        "trust_epoch",
        "INTEGER NOT NULL DEFAULT 1",
    )?;
    crate::db::ensure_column(
        sql,
        "cold_root_trust_state",
        "rotations_json",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    crate::db::ensure_column(
        sql,
        "cold_root_trust_state",
        "trusted_anchors_json",
        "TEXT NOT NULL DEFAULT '[]'",
    )?;
    crate::db::ensure_column(
        sql,
        "catalog_official_staging",
        "revision",
        "INTEGER NOT NULL DEFAULT 1",
    )?;
    crate::db::ensure_column(
        sql,
        "catalog_official_staging",
        "consumed_at_ms",
        "INTEGER",
    )?;
    crate::db::ensure_column(
        sql,
        "catalog_official_staging",
        "consumed_ddi_id",
        "TEXT",
    )?;
    // Phase 3 R7 (`R6-H7`): Explicit signature version (default 0 for pre-R6 unsigned rows);
    // only dual-signed `os.catalog.official.stage.v4` writes set `sig_version = 4`.
    crate::db::ensure_column(
        sql,
        "catalog_official_staging",
        "sig_version",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    // Phase 5 (`#136`): Optional monotonic release_seq bound into signed manifest_json.
    crate::db::ensure_column(sql, "catalog_ddis", "release_seq", "INTEGER")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Wire Types (byte-for-byte compatible with `os-image` `#1101` / `#1105`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CatalogScope {
    OfficialPublic,
    Private,
    Org,
}

impl CatalogScope {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::OfficialPublic => "official_public",
            Self::Private => "private",
            Self::Org => "org",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "official_public" => Some(Self::OfficialPublic),
            "private" => Some(Self::Private),
            "org" => Some(Self::Org),
            _ => None,
        }
    }

    pub(crate) const fn expected_encryption_mode(self) -> &'static str {
        match self {
            Self::OfficialPublic => ENCRYPTION_PUBLIC_UNENCRYPTED,
            Self::Private | Self::Org => ENCRYPTION_ENCRYPTED,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DdiKind {
    Rootfs,
    Boot,
    Sysext,
    Confext,
    Home,
}

impl DdiKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Rootfs => "rootfs",
            Self::Boot => "boot",
            Self::Sysext => "sysext",
            Self::Confext => "confext",
            Self::Home => "home",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "rootfs" => Some(Self::Rootfs),
            "boot" => Some(Self::Boot),
            "sysext" => Some(Self::Sysext),
            "confext" => Some(Self::Confext),
            "home" => Some(Self::Home),
            _ => None,
        }
    }
}

/// Canonical v4 catalog DDI manifest (`#1101` §1, locked with `os-image` in `#1105`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogDdiManifestV4 {
    pub schema_version: u32,
    pub publisher: String,
    pub scope: String,
    pub kind: DdiKind,
    pub slug: String,
    pub version: String,
    pub publisher_key_id: String,
    pub key_epoch: u32,
    pub root_digest_sha384: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_seq: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DetachedSigV4 {
    pub format: String,
    pub version: u32,
    pub alg: String,
    pub key: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DualSignatureV4 {
    pub version: u32,
    pub domain: String,
    pub mldsa: DetachedSigV4,
    pub slh: DetachedSigV4,
}

/// Offline cold-root delegation payload (`#1101` §2, exact 13 fields locked in `#1105`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ColdRootDelegationV4 {
    pub version: u32,
    pub delegation_id: String,
    pub scope: String,
    pub publisher: String,
    pub publisher_key_id: String,
    pub key_epoch: u32,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    pub slh_kid_hex: String,
    pub not_before: u64,
    pub expires_at: u64,
    pub revocation_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedColdRootDelegationV4 {
    pub delegation: ColdRootDelegationV4,
    pub signature: DualSignatureV4,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustKeyEntryWire {
    alg: String,
    public_key: String,
}

/// Pinned `os.trust` v4 bundle (compatible with `os-image` v4 `#1105` §5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustBundleWire {
    format: String,
    version: u32,
    epoch: u64,
    min_release_seq: u64,
    root_mldsa_keys: BTreeMap<String, TrustKeyEntryWire>,
    root_slh_keys: BTreeMap<String, TrustKeyEntryWire>,
    release_keys: BTreeMap<String, TrustKeyEntryWire>,
    #[serde(default)]
    release_slh_keys: BTreeMap<String, TrustKeyEntryWire>,
    revoked: BTreeSet<String>,
    #[serde(default)]
    min_delegation_revocation_seq: u64,
    #[serde(default)]
    revoked_delegations: BTreeSet<String>,
    #[serde(default)]
    delegations: Vec<SignedColdRootDelegationV4>,
}

/// One signed `os.trust.rotation.v3` step accepted on `POST /api/cloud/trust/rotations` or
/// inline inside `POST /api/cloud/trust/delegations`. Accepts either:
/// - `os_image::TrustRotationRecord` fields `(payload_b64, signature)`, OR
/// - raw JSON strings `(rotation_json, signature_json)`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustRotationStepReq {
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub signature: Option<os_image::RotationSignatures>,
    #[serde(default)]
    pub rotation_json: Option<String>,
    #[serde(default)]
    pub signature_json: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApplyTrustRotationsReq {
    #[serde(default)]
    pub trust_json: Option<String>,
    pub rotations: Vec<TrustRotationStepReq>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RegisterDelegationReq {
    #[serde(default)]
    pub trust_json: Option<String>,
    #[serde(default)]
    pub rotations: Vec<TrustRotationStepReq>,
    #[serde(default)]
    pub delegation_json: Option<String>,
    #[serde(default)]
    pub delegation: Option<SignedColdRootDelegationV4>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublishCatalogDdiReq {
    pub publisher: String,
    pub scope: String,
    pub kind: String,
    pub slug: String,
    pub version: String,
    pub publisher_key_id: String,
    pub key_epoch: u32,
    pub root_digest_sha384: String,
    pub manifest_json: String,
    pub mldsa_sig_b64: String,
    pub slh_sig_b64: String,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub volume_id: Option<String>,
    #[serde(default)]
    pub oci_ref: Option<String>,
    #[serde(default)]
    pub delegation_id: Option<String>,
    #[serde(default)]
    pub encryption_mode: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClaimCatalogDdiReq {
    pub org: String,
    pub namespace: String,
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub bootable: bool,
}

/// Verified catalog binding returned to `tenancy.rs` when creating or forking an `oci` sysroot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedCatalogClaim {
    pub catalog_id: String,
    pub scope: CatalogScope,
    pub publisher_org_id: String,
    pub root_digest_sha384: String,
    pub effective_image_ref: String,
    pub source_tenant: Option<String>,
    pub source_volume_id: Option<String>,
    pub source_oci_ref: Option<String>,
    /// True when the caller is unlocked human root claiming an `official_public` artifact
    /// (gating writable `PublicUnencrypted` volume-fork materialization under Wave E H6).
    pub allow_public_unencrypted: bool,
    /// True when the catalog entry itself is a verified `official_public` (`public_unencrypted`)
    /// artifact published by `root` (gating read-only digest-only OCI registry claims for any
    /// authorized consumer under Phase 3 R4 B1 + H2).
    pub is_public_unencrypted_artifact: bool,
}

// ---------------------------------------------------------------------------
// SQLite Row Types
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Deserialize)]
struct CatalogRow {
    id: String,
    slug: String,
    version: String,
    kind: String,
    scope: String,
    publisher_org_id: String,
    publisher_key_id: String,
    key_epoch: u32,
    tenant: Option<String>,
    volume_id: Option<String>,
    oci_ref: Option<String>,
    root_digest_sha384: String,
    manifest_json: String,
    manifest_sha384: String,
    mldsa_sig_b64: String,
    slh_sig_b64: String,
    delegation_id: Option<String>,
    delegation_json: Option<String>,
    encryption_mode: String,
    created_by: u32,
    created_at: u64,
    revoked_at: Option<u64>,
    #[serde(default)]
    release_seq: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
struct DelegationRow {
    id: String,
    delegation_id: String,
    scope: String,
    publisher: String,
    publisher_key_id: String,
    key_epoch: u32,
    ml_dsa_87_pk_b64: String,
    dsa_kid_hex: String,
    slh_dsa_sha2_256s_pk_b64: String,
    slh_kid_hex: String,
    not_before: u64,
    expires_at: u64,
    revocation_seq: u64,
    delegation_json: String,
    trust_sha384: String,
    created_by: u32,
    created_at: u64,
    revoked_at: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
struct TrustStateRow {
    #[serde(default)]
    anchor_trust_sha384: String,
    #[serde(default = "default_trust_epoch")]
    trust_epoch: u64,
    trust_sha384: String,
    trust_json: String,
    min_delegation_revocation_seq: u64,
    revoked_delegations_json: String,
    #[serde(default = "default_rotations_json")]
    rotations_json: String,
    #[serde(default = "default_rotations_json")]
    trusted_anchors_json: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct TrustFloorRow {
    #[serde(default)]
    max_seen_epoch: u64,
    #[serde(default)]
    max_min_delegation_revocation_seq: u64,
    #[serde(default = "default_rotations_json")]
    revoked_delegations_json: String,
    #[serde(default = "default_rotations_json")]
    revoked_keys_json: String,
}

fn default_trust_epoch() -> u64 {
    1
}

fn default_rotations_json() -> String {
    "[]".into()
}

// ---------------------------------------------------------------------------
// Cryptographic, Encoding & Validation Helpers
// ---------------------------------------------------------------------------

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn sha384_raw(bytes: &[u8]) -> [u8; 48] {
    let digest = Sha384::digest(bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    out
}

pub(crate) fn sha384_hex(bytes: &[u8]) -> String {
    encode_hex_lower(&sha384_raw(bytes))
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn is_lower_hex_96(s: &str) -> bool {
    s.len() == SHA384_HEX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Strictly decode canonical unpadded base64url (`URL_SAFE_NO_PAD`) onto the heap with exact
/// length enforcement (keeping wasm32 stack frames small for 29,792 B `SLH-DSA-SHA2-256s` sigs).
fn decode_b64url_exact_vec(
    b64: &str,
    expected_len: usize,
    label: &str,
) -> std::result::Result<Vec<u8>, String> {
    if b64.is_empty() {
        return Err(format!("missing {label}"));
    }
    if base64::encoded_len(expected_len, false) != Some(b64.len()) {
        return Err(format!(
            "invalid {label} length: expected {expected_len} bytes"
        ));
    }
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| format!("invalid canonical unpadded base64url for {label}"))?;
    if raw.len() != expected_len {
        return Err(format!(
            "invalid {label} length: expected {expected_len} bytes, got {}",
            raw.len()
        ));
    }
    Ok(raw)
}

/// Read the pinned 96-hex `OS_IMAGE_TRUST_SHA384` anchor from Worker env (fails closed `None`).
pub(crate) fn pinned_trust_sha384_from_env(env: &Env) -> Option<String> {
    let raw = env.var("OS_IMAGE_TRUST_SHA384").ok()?.to_string();
    let trimmed = raw.trim();
    if is_lower_hex_96(trimmed) {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Parse `OFFLINE_METADATA_TTL_SECS` env var (Phase 5 `#136`).
/// Defaults to `86400` when unset; strictly bounded to `60..=2_592_000`.
/// Fails closed (`None` -> HTTP `503`) on empty, malformed, zero, or out-of-range values.
pub(crate) fn parse_offline_metadata_ttl_secs(raw: Option<&str>) -> Option<u64> {
    let Some(value) = raw else {
        return Some(DEFAULT_OFFLINE_METADATA_TTL_SECS);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = trimmed.parse::<u64>().ok()?;
    (MIN_OFFLINE_METADATA_TTL_SECS..=MAX_OFFLINE_METADATA_TTL_SECS)
        .contains(&secs)
        .then_some(secs)
}

pub(crate) fn offline_metadata_ttl_secs_from_env(env: &Env) -> Option<u64> {
    let raw = env
        .var("OFFLINE_METADATA_TTL_SECS")
        .ok()
        .map(|v| v.to_string());
    parse_offline_metadata_ttl_secs(raw.as_deref())
}

/// Additive catalog feed freshness & trust-floor envelope appended to `GET /api/cloud/catalog`
/// and `GET /api/cloud/orgs/:org/catalog` (Phase 5 `#136`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CatalogFeedEnvelope {
    pub schema_version: u32,
    pub generated_at: u64,
    pub expires_at: u64,
    pub metadata_ttl_secs: u64,
    pub min_release_seq: u64,
    pub trust_epoch: u64,
    pub trust_sha384: Option<String>,
}

fn build_catalog_feed_envelope(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    metadata_ttl_secs: Option<u64>,
    now: u64,
) -> std::result::Result<CatalogFeedEnvelope, Reply> {
    let Some(ttl) = metadata_ttl_secs else {
        return Err(Reply::error(
            "Catalog feed disabled: invalid OFFLINE_METADATA_TTL_SECS configuration",
            503,
        ));
    };
    let (min_release_seq, trust_epoch, trust_sha384) = if load_trust_state(db).is_some() {
        let active = load_verified_active_trust(db, pinned_trust_sha384, false)?;
        (
            active.trust.min_release_seq,
            active.trust.epoch,
            Some(active.state.trust_sha384),
        )
    } else {
        let floor_epoch = load_trust_floor(db).map_or(0, |f| f.max_seen_epoch);
        (0, floor_epoch, None)
    };
    Ok(CatalogFeedEnvelope {
        schema_version: CATALOG_FEED_SCHEMA_VERSION,
        generated_at: now,
        expires_at: now.saturating_add(ttl),
        metadata_ttl_secs: ttl,
        min_release_seq,
        trust_epoch,
        trust_sha384,
    })
}

fn valid_ddi_slug(s: &str) -> bool {
    let b = s.as_bytes();
    let is_alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    !b.is_empty()
        && b.len() <= MAX_DDI_SLUG_LEN
        && is_alnum(b[0])
        && is_alnum(b[b.len() - 1])
        && b.iter().all(|&c| is_alnum(c) || c == b'-')
}

fn valid_ddi_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_DDI_VERSION_LEN
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
        })
}

fn valid_publisher_key_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_PUBLISHER_KEY_ID_LEN
        && s != "."
        && s != ".."
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')
        })
}

fn valid_delegation_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_DELEGATION_ID_LEN
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(crate) fn valid_catalog_id(s: &str) -> bool {
    let mut parts = s.split(':');
    let Some("ddi") = parts.next() else {
        return false;
    };
    let Some(org_seg) = parts.next() else {
        return false;
    };
    let Some(slug) = parts.next() else {
        return false;
    };
    let Some(version) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    (org_seg == OFFICIAL_ID_SEGMENT || valid_slug(org_seg))
        && valid_ddi_slug(slug)
        && valid_ddi_version(version)
}

fn canonical_catalog_id(org_seg: &str, slug: &str, version: &str) -> String {
    format!("ddi:{org_seg}:{slug}:{version}")
}

fn valid_oci_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_OCI_REF_LEN
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'\\')
}

/// Parse a digest-pinned OCI image reference (`[oci:]<repo>@sha256:<64 lowercase hex>`),
/// returning `(canonical_ref_without_prefix, repo, sha256_hex_64)`. Rejects tag-only references,
/// uppercase digests, `..`, invalid repository names, and bare `ddi:` identifiers.
pub(crate) fn split_digest_pinned_oci_ref(raw: &str) -> Option<(String, String, String)> {
    let trimmed = raw.trim();
    let no_prefix = trimmed.strip_prefix("oci:").unwrap_or(trimmed).trim();
    if no_prefix.is_empty() || no_prefix.starts_with("ddi:") || !valid_oci_ref(no_prefix) {
        return None;
    }
    let (repo_part, digest_hex) = no_prefix.rsplit_once("@sha256:")?;
    if repo_part.is_empty() || repo_part.contains('@') || repo_part.contains(':') {
        return None;
    }
    if digest_hex.len() != 64
        || !digest_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    if !os_oci::valid_repo_name(repo_part) {
        return None;
    }
    Some((
        no_prefix.to_owned(),
        repo_part.to_owned(),
        digest_hex.to_owned(),
    ))
}

/// Parse a digest-pinned OCI image reference (`[oci:]<repo>@sha256:<64 lowercase hex>`),
/// returning `(canonical_ref_without_prefix, sha256_hex_64)`.
pub(crate) fn parse_digest_pinned_oci_ref(raw: &str) -> Option<(String, String)> {
    let (canonical, _repo, digest) = split_digest_pinned_oci_ref(raw)?;
    Some((canonical, digest))
}

fn valid_tenant_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TENANT_LEN
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_volume_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VOLUME_ID_LEN
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_description(s: &str) -> bool {
    s.len() <= MAX_DESCRIPTION_LEN && !s.chars().any(char::is_control)
}

fn valid_architecture(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ARCH_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Canonical `CatalogDdiManifestV4` signing transcript (`#1101` §1 / `#1105` §2).
pub(crate) fn catalog_ddi_v4_transcript(
    manifest: &CatalogDdiManifestV4,
    manifest_json: &[u8],
) -> Vec<u8> {
    let manifest_digest = sha384_raw(manifest_json);
    pqc_common::encode_fields(&[
        SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        b"4",
        manifest.publisher.as_bytes(),
        manifest.scope.as_bytes(),
        manifest.kind.as_str().as_bytes(),
        manifest.slug.as_bytes(),
        manifest.version.as_bytes(),
        manifest.publisher_key_id.as_bytes(),
        &manifest.key_epoch.to_be_bytes(),
        manifest.root_digest_sha384.as_bytes(),
        &manifest_digest,
    ])
}

/// Canonical `ColdRootDelegationV4` signing transcript (`#1101` §2 / `#1105` §3).
pub(crate) fn delegation_v4_transcript(
    d: &ColdRootDelegationV4,
    ml_dsa_87_pk: &[u8],
    slh_dsa_pk: &[u8],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        SIGNING_DOMAIN_DELEGATION_V4.as_bytes(),
        b"4",
        d.delegation_id.as_bytes(),
        d.scope.as_bytes(),
        d.publisher.as_bytes(),
        d.publisher_key_id.as_bytes(),
        &d.key_epoch.to_be_bytes(),
        d.dsa_kid_hex.as_bytes(),
        d.slh_kid_hex.as_bytes(),
        &d.not_before.to_be_bytes(),
        &d.expires_at.to_be_bytes(),
        &d.revocation_seq.to_be_bytes(),
        ml_dsa_87_pk,
        slh_dsa_pk,
    ])
}

/// Canonical `POST /api/cloud/catalog/stage-official-volume` v4 signing transcript (`#134` R5-H8 / `#1213`).
pub(crate) fn official_stage_v4_transcript(
    tenant: &str,
    volume_id: &str,
    expected_root_sha384: &str,
    delegation_id: &str,
    revision: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        SIGNING_DOMAIN_OFFICIAL_STAGE_V4.as_bytes(),
        b"4",
        tenant.as_bytes(),
        volume_id.as_bytes(),
        expected_root_sha384.as_bytes(),
        delegation_id.as_bytes(),
        &revision.to_be_bytes(),
        &expires_at_ms.to_be_bytes(),
    ])
}

fn has_sqlite_table(db: &Db, table: &str) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
        vec![text(table)],
    )
    .is_empty()
}

fn audit_event(
    db: &mut Db,
    org_id: &str,
    caller: &ApiCaller,
    action: &str,
    resource_id: &str,
    decision: &str,
    detail: &str,
) {
    if !has_sqlite_table(db, "iam_audit_events") {
        return;
    }
    let actor = caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username));
    crate::identity::record_audit(
        db,
        org_id,
        caller.uid,
        &actor,
        action,
        resource_id,
        decision,
        detail,
    );
}

const MAX_TRUSTED_ANCHORS: usize = 256;
const MAX_REVOKED_KEYS_FLOOR: usize = 4096;

fn load_trust_state(db: &Db) -> Option<TrustStateRow> {
    if !has_sqlite_table(db, "cold_root_trust_state") {
        return None;
    }
    db.rows::<TrustStateRow>(
        "SELECT anchor_trust_sha384, trust_epoch, trust_sha384, trust_json, \
                min_delegation_revocation_seq, revoked_delegations_json, rotations_json, \
                trusted_anchors_json \
         FROM cold_root_trust_state WHERE id = 1 LIMIT 1",
        vec![],
    )
    .pop()
}

fn load_trust_floor(db: &Db) -> Option<TrustFloorRow> {
    if !has_sqlite_table(db, "cold_root_trust_floor") {
        return None;
    }
    db.rows::<TrustFloorRow>(
        "SELECT max_seen_epoch, max_min_delegation_revocation_seq, \
                revoked_delegations_json, revoked_keys_json \
         FROM cold_root_trust_floor WHERE id = 1 LIMIT 1",
        vec![],
    )
    .pop()
}

fn parse_trusted_anchors_json(raw: &str) -> std::result::Result<Vec<String>, Reply> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let list: Vec<String> = serde_json::from_str(raw)
        .map_err(|_| Reply::error("Stored cold-root trusted_anchors state is corrupt", 500))?;
    let mut out = Vec::new();
    for item in list {
        if is_lower_hex_96(&item) && !out.iter().any(|x: &String| ct_eq_bytes(x.as_bytes(), item.as_bytes())) {
            out.push(item);
        }
    }
    Ok(out)
}

fn parse_revoked_keys_set(raw: &str) -> std::result::Result<BTreeSet<String>, Reply> {
    if raw.trim().is_empty() {
        return Ok(BTreeSet::new());
    }
    let list: Vec<String> = serde_json::from_str(raw)
        .map_err(|_| Reply::error("Stored cold-root revoked_keys floor is corrupt", 500))?;
    Ok(list.into_iter().collect())
}

fn push_unique_anchor(anchors: &mut Vec<String>, digest: &str) -> std::result::Result<(), Reply> {
    if !is_lower_hex_96(digest) {
        return Ok(());
    }
    if anchors
        .iter()
        .any(|existing| ct_eq_bytes(existing.as_bytes(), digest.as_bytes()))
    {
        return Ok(());
    }
    if anchors.len() >= MAX_TRUSTED_ANCHORS {
        return Err(Reply::error(
            "Stored cold-root trusted anchor ancestry limit reached",
            409,
        ));
    }
    anchors.push(digest.to_owned());
    Ok(())
}

fn effective_anchor_sha384(state: &TrustStateRow) -> &str {
    if state.anchor_trust_sha384.is_empty() {
        &state.trust_sha384
    } else {
        &state.anchor_trust_sha384
    }
}

fn state_matches_pin(state: &TrustStateRow, pin: &str) -> bool {
    if !is_lower_hex_96(pin) {
        return false;
    }
    let anchor = effective_anchor_sha384(state);
    (is_lower_hex_96(anchor) && ct_eq_bytes(anchor.as_bytes(), pin.as_bytes()))
        || (is_lower_hex_96(&state.trust_sha384)
            && ct_eq_bytes(state.trust_sha384.as_bytes(), pin.as_bytes()))
}

fn delegation_row_matches_trust_state(
    row_trust_sha384: &str,
    state: &TrustStateRow,
    pin: Option<&str>,
) -> bool {
    if !is_lower_hex_96(row_trust_sha384) {
        return false;
    }
    let anchor = effective_anchor_sha384(state);
    if (is_lower_hex_96(anchor) && ct_eq_bytes(row_trust_sha384.as_bytes(), anchor.as_bytes()))
        || (is_lower_hex_96(&state.trust_sha384)
            && ct_eq_bytes(row_trust_sha384.as_bytes(), state.trust_sha384.as_bytes()))
        || pin.is_some_and(|p| {
            is_lower_hex_96(p) && ct_eq_bytes(row_trust_sha384.as_bytes(), p.as_bytes())
        })
    {
        return true;
    }
    // Phase 3 R4 H7: Accept delegations originally bound to a verified ancestor anchor/tip along
    // the promoted cold-root rotation chain (signature & revocation are still verified against
    // the current active rotated `TrustBundleWire`).
    parse_trusted_anchors_json(&state.trusted_anchors_json)
        .ok()
        .is_some_and(|ancestors| {
            ancestors
                .iter()
                .any(|a| ct_eq_bytes(row_trust_sha384.as_bytes(), a.as_bytes()))
        })
}

fn parse_revoked_delegations_set(raw: &str) -> std::result::Result<BTreeSet<String>, Reply> {
    let list: Vec<String> = serde_json::from_str(raw)
        .map_err(|_| Reply::error("Stored cold-root revocation state is corrupt", 500))?;
    Ok(list.into_iter().collect())
}

fn parse_rotations_json(
    raw: &str,
) -> std::result::Result<Vec<os_image::TrustRotationRecord>, Reply> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let list: Vec<os_image::TrustRotationRecord> = serde_json::from_str(raw)
        .map_err(|_| Reply::error("Stored cold-root rotation history is corrupt", 500))?;
    Ok(list)
}

/// Allow unlocked human `root` (`uid == 0`) via interactive session cookie OR an unpinned
/// process token holding `registry_push` (e.g. `importctl` / `vault-host.js`) to publish or
/// revoke `official_public` catalog DDIs (still gated by dual sigs + active cold-root delegation).
fn can_publish_official_public(db: &Db, caller: &ApiCaller) -> bool {
    caller.uid == 0
        && caller.sa_principal.is_none()
        && !caller.machine_credential()
        && !caller.forced_ro()
        && !caller.has_narrow_resource_pin()
        && caller.pinned_org().is_none()
        && caller.scope.as_ref().is_none_or(|s| s.registry_push)
        && !crate::tenancy::break_glass_disabled(db)
        && db.user_by_id(0).is_some_and(|(_, u)| !u.locked)
}

/// Strictly require human unlocked `root` (`uid == 0`, unscoped, non-SA, non-machine, non-RO)
/// with active self step-up `pqcSudo` reauthentication.
fn require_root_with_sudo(db: &Db, caller: &ApiCaller) -> std::result::Result<(), Reply> {
    if !caller.can_manage_break_glass(db) {
        return Err(Reply::error(
            "Only the root account may manage cold-root delegations",
            403,
        ));
    }
    if !caller.has_active_sudo(db) {
        return Err(Reply::error(
            "Active step-up reauthentication (pqcSudo) is required for cold-root delegation changes",
            403,
        ));
    }
    Ok(())
}

fn parse_trust_bundle_wire(raw_trust_json: &str) -> std::result::Result<TrustBundleWire, Reply> {
    if raw_trust_json.is_empty() {
        return Err(Reply::error("trust_json must not be empty", 400));
    }
    if raw_trust_json.len() > MAX_TRUST_JSON_BYTES {
        return Err(Reply::error("trust_json exceeds size limit", 413));
    }
    let trust: TrustBundleWire = os_image::parse(raw_trust_json.as_bytes())
        .map_err(|_| Reply::error("Invalid or duplicate-key trust_json bundle", 400))?;
    if trust.format != TRUST_FORMAT || trust.version != SCHEMA_VERSION_V4 {
        return Err(Reply::error(
            "Unsupported trust bundle format or version (requires os.trust v4)",
            403,
        ));
    }
    if trust.epoch == 0 {
        return Err(Reply::error("Trust bundle epoch must be >= 1", 400));
    }
    if trust.root_mldsa_keys.is_empty() || trust.root_slh_keys.is_empty() {
        return Err(Reply::error(
            "Trust bundle must contain both root_mldsa_keys and root_slh_keys",
            400,
        ));
    }
    Ok(trust)
}

/// Verify raw `trust_json` bytes against `pinned_trust_sha384` BEFORE parsing JSON.
fn verify_trust_bundle_against_pin(
    raw_trust_json: &str,
    pinned_trust_sha384: &str,
) -> std::result::Result<TrustBundleWire, Reply> {
    if !is_lower_hex_96(pinned_trust_sha384) {
        return Err(Reply::error(
            "OS_IMAGE_TRUST_SHA384 pin is missing or malformed",
            503,
        ));
    }
    if raw_trust_json.is_empty() {
        return Err(Reply::error("trust_json must not be empty", 400));
    }
    if raw_trust_json.len() > MAX_TRUST_JSON_BYTES {
        return Err(Reply::error("trust_json exceeds size limit", 413));
    }
    let actual = sha384_hex(raw_trust_json.as_bytes());
    if !ct_eq_bytes(actual.as_bytes(), pinned_trust_sha384.as_bytes()) {
        return Err(Reply::error(
            "trust_json SHA-384 digest does not match pinned OS_IMAGE_TRUST_SHA384",
            403,
        ));
    }
    parse_trust_bundle_wire(raw_trust_json)
}

struct VerifiedActiveTrust {
    state: TrustStateRow,
    trust: TrustBundleWire,
    effective_min_seq: u64,
    effective_revoked: BTreeSet<String>,
}

/// Load and validate the active (possibly rotated) `cold_root_trust_state` anchored to
/// `pinned_trust_sha384` (when required or provided).
fn load_verified_active_trust(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
) -> std::result::Result<VerifiedActiveTrust, Reply> {
    let valid_pin = match pinned_trust_sha384 {
        Some(p) if is_lower_hex_96(p) => Some(p),
        Some(_) => {
            return Err(Reply::error(
                "OS_IMAGE_TRUST_SHA384 pin is malformed; official_public trust operations are disabled",
                503,
            ));
        }
        None if require_env_pin => {
            return Err(Reply::error(
                "OS_IMAGE_TRUST_SHA384 is not configured; official_public trust operations are disabled",
                503,
            ));
        }
        None => None,
    };
    let Some(state) = load_trust_state(db) else {
        return Err(Reply::error(
            "No pinned cold-root trust state registered; register a ColdRootDelegationV4 first",
            403,
        ));
    };
    if let Some(pin) = valid_pin
        && !state_matches_pin(&state, pin)
    {
        return Err(Reply::error(
            "Stored cold-root trust state does not match pinned OS_IMAGE_TRUST_SHA384",
            403,
        ));
    }
    if !is_lower_hex_96(&state.trust_sha384) || state.trust_json.is_empty() {
        return Err(Reply::error(
            "Stored cold-root trust state is incomplete or malformed",
            403,
        ));
    }
    let actual_sha = sha384_hex(state.trust_json.as_bytes());
    if !ct_eq_bytes(actual_sha.as_bytes(), state.trust_sha384.as_bytes()) {
        return Err(Reply::error(
            "Stored cold-root trust_json SHA-384 digest mismatch",
            403,
        ));
    }
    let mut trust = parse_trust_bundle_wire(&state.trust_json)?;
    if trust.epoch < state.trust_epoch {
        return Err(Reply::error(
            "Stored cold-root trust bundle epoch regressed below persisted trust_epoch",
            403,
        ));
    }
    let mut effective_revoked = parse_revoked_delegations_set(&state.revoked_delegations_json)?;
    effective_revoked.extend(trust.revoked_delegations.iter().cloned());
    let mut effective_min_seq = state
        .min_delegation_revocation_seq
        .max(trust.min_delegation_revocation_seq);
    // Phase 3 R4 H8: Enforce monotonic floor table against epoch or revocation rollback.
    if let Some(floor) = load_trust_floor(db) {
        if trust.epoch < floor.max_seen_epoch {
            return Err(Reply::error(
                "Stored cold-root trust bundle epoch regressed below monotonic floor",
                403,
            ));
        }
        let floor_revoked_keys = parse_revoked_keys_set(&floor.revoked_keys_json)?;
        if !floor_revoked_keys.is_subset(&trust.revoked) {
            return Err(Reply::error(
                "Stored cold-root trust bundle dropped previously revoked keys",
                403,
            ));
        }
        trust.revoked.extend(floor_revoked_keys);
        effective_revoked.extend(parse_revoked_delegations_set(
            &floor.revoked_delegations_json,
        )?);
        effective_min_seq = effective_min_seq.max(floor.max_min_delegation_revocation_seq);
    }
    Ok(VerifiedActiveTrust {
        state,
        trust,
        effective_min_seq,
        effective_revoked,
    })
}

/// Phase 3 R5 (R4-H2): Export the live verified active `os.trust` bundle (with monotonic floor
/// key revocations merged into `revoked`) for `STORAGE` DO cryptographic verification of
/// `os.oci.artifact.v4` dual-signature referrers on public registry-only OCI claims.
pub(crate) fn active_release_trust_json_for_verify(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
) -> std::result::Result<String, Reply> {
    let active = load_verified_active_trust(db, pinned_trust_sha384, require_env_pin)?;
    if active.trust.release_keys.is_empty() || active.trust.release_slh_keys.is_empty() {
        return Err(Reply {
            status: 409,
            body: json!({
                "error": "catalog_signature_referrer_required",
                "message": "Active cold-root trust bundle has no configured dual release signing keys for os.oci.artifact.v4 verification",
            }),
            cookie: None,
            commit: false,
        });
    }
    serde_json::to_string(&active.trust)
        .map_err(|_| Reply::error("Failed to serialize active release trust bundle", 500))
}

/// Phase 3 R5 (R4-H2): Post-await TOCTOU guard verifying that the `(mldsa_kid, slh_kid)` release
/// signing pair verified by `STORAGE` DO is still active and non-revoked in live trust state.
pub(crate) fn release_signer_pair_active_in_trust(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    mldsa_kid: &str,
    slh_kid: &str,
) -> bool {
    let Ok(active) = load_verified_active_trust(db, pinned_trust_sha384, require_env_pin) else {
        return false;
    };
    active.trust.release_keys.contains_key(mldsa_kid)
        && active.trust.release_slh_keys.contains_key(slh_kid)
        && !active.trust.revoked.contains(mldsa_kid)
        && !active.trust.revoked.contains(slh_kid)
}

fn decode_rotation_step(
    step: &TrustRotationStepReq,
) -> std::result::Result<(Vec<u8>, Vec<u8>, os_image::TrustRotationRecord), Reply> {
    match (
        step.payload_b64.as_ref(),
        step.signature.as_ref(),
        step.rotation_json.as_ref(),
        step.signature_json.as_ref(),
    ) {
        (Some(payload_b64), Some(signature), None, None) => {
            let rec = os_image::TrustRotationRecord {
                payload_b64: payload_b64.clone(),
                signature: signature.clone(),
            };
            let (raw_payload, _, _) = rec
                .validate_and_decode()
                .map_err(|e| Reply::error(&format!("Invalid trust rotation record: {e}"), 400))?;
            let raw_sig = serde_json::to_vec(&rec.signature)
                .map_err(|_| Reply::error("Failed to serialize rotation signature", 500))?;
            Ok((raw_payload, raw_sig, rec))
        }
        (None, None, Some(rot_json), Some(sig_json)) => {
            if rot_json.is_empty() || sig_json.is_empty() {
                return Err(Reply::error(
                    "rotation_json and signature_json must not be empty",
                    400,
                ));
            }
            if rot_json.len() > MAX_TRUST_JSON_BYTES || sig_json.len() > MAX_TRUST_JSON_BYTES {
                return Err(Reply::error(
                    "rotation_json or signature_json exceeds size limit",
                    413,
                ));
            }
            let signature: os_image::RotationSignatures = os_image::parse(sig_json.as_bytes())
                .map_err(|e| {
                    Reply::error(&format!("Invalid trust rotation signature JSON: {e}"), 400)
                })?;
            let rec = os_image::TrustRotationRecord {
                payload_b64: URL_SAFE_NO_PAD.encode(rot_json.as_bytes()),
                signature,
            };
            Ok((
                rot_json.as_bytes().to_vec(),
                sig_json.as_bytes().to_vec(),
                rec,
            ))
        }
        _ => Err(Reply::error(
            "Each rotation entry must specify either (payload_b64, signature) or (rotation_json, signature_json)",
            400,
        )),
    }
}

struct ResolvedTrustTransition {
    anchor_trust_sha384: String,
    trust_sha384: String,
    trust_json: String,
    trust_epoch: u64,
    trust: TrustBundleWire,
    effective_min_seq: u64,
    effective_revoked: BTreeSet<String>,
    effective_revoked_keys: BTreeSet<String>,
    rotations: Vec<os_image::TrustRotationRecord>,
    trusted_anchors: Vec<String>,
    anchor_promoted: bool,
}

/// Verify an initial pinned trust bundle (or active stored trust state) followed by zero or more
/// dual-signed `os.trust.rotation.v3` steps via [`os_image::Trust::verify_rotation`], enforcing
/// strict continuity through any persisted trust tip (Phase 3 R3 H3), fail-closed pin mismatch
/// and monotonic floor preservation (Phase 3 R4 H8), verified ancestor anchor tracking (Phase 3
/// R4 H7), monotonic `prev_epoch + 1` advancement, no equivocation, superset `revoked` keys,
/// monotonic `min_delegation_revocation_seq`, and superset `revoked_delegations`.
fn resolve_and_apply_trust_rotations(
    existing_state: Option<&TrustStateRow>,
    existing_floor: Option<&TrustFloorRow>,
    raw_trust_json_opt: Option<String>,
    rotations: &[TrustRotationStepReq],
    pin: &str,
    require_advance: bool,
) -> std::result::Result<ResolvedTrustTransition, Reply> {
    if rotations.len() > MAX_ROTATIONS_PER_REQ {
        return Err(Reply::error(
            "Too many trust rotation steps in a single request",
            400,
        ));
    }
    if require_advance && rotations.is_empty() {
        return Err(Reply::error(
            "rotations must contain at least one signed os.trust.rotation.v3 entry",
            400,
        ));
    }
    struct ExistingTip<'a> {
        row: &'a TrustStateRow,
        trust: TrustBundleWire,
        prev_epoch: u64,
        pin_matches_tip: bool,
        anchor: String,
        anchor_promoted: bool,
    }
    // Phase 3 R4 H8: NEVER collapse a populated `cold_root_trust_state` row with a mismatched
    // `OS_IMAGE_TRUST_SHA384` deployment pin into `None` (which previously allowed pin rollback
    // to re-initialize older epochs and drop revoked keys). Fail closed with HTTP 403!
    let existing_tip = match existing_state {
        Some(st) if !st.trust_json.is_empty() => {
            if !state_matches_pin(st, pin) {
                return Err(Reply::error(
                    "Stored cold-root trust state does not match pinned OS_IMAGE_TRUST_SHA384; pin rollback or divergent reinitialization rejected",
                    403,
                ));
            }
            let actual = sha384_hex(st.trust_json.as_bytes());
            if !ct_eq_bytes(actual.as_bytes(), st.trust_sha384.as_bytes()) {
                return Err(Reply::error(
                    "Stored cold-root trust_json SHA-384 digest mismatch",
                    500,
                ));
            }
            let trust = parse_trust_bundle_wire(&st.trust_json)?;
            let prev_epoch = st.trust_epoch.max(trust.epoch);
            let pin_matches_tip = ct_eq_bytes(st.trust_sha384.as_bytes(), pin.as_bytes());
            let prev_anchor = effective_anchor_sha384(st).to_owned();
            // R2-H3 + R4-H7: When the deployment env pin was promoted to the active stored tip,
            // advance `anchor_trust_sha384` to the promoted pin while preserving `prev_anchor` in
            // `trusted_anchors_json` and rebinding still-valid delegations.
            let anchor_promoted =
                pin_matches_tip && !ct_eq_bytes(prev_anchor.as_bytes(), pin.as_bytes());
            let anchor = if pin_matches_tip {
                pin.to_owned()
            } else {
                prev_anchor
            };
            Some(ExistingTip {
                row: st,
                trust,
                prev_epoch,
                pin_matches_tip,
                anchor,
                anchor_promoted,
            })
        }
        Some(st) => {
            if is_lower_hex_96(&st.trust_sha384) && !state_matches_pin(st, pin) {
                return Err(Reply::error(
                    "Stored cold-root trust state does not match pinned OS_IMAGE_TRUST_SHA384",
                    403,
                ));
            }
            None
        }
        None => None,
    };

    let mut trusted_anchors = match existing_state {
        Some(st) => parse_trusted_anchors_json(&st.trusted_anchors_json)?,
        None => Vec::new(),
    };
    if let Some(tip) = existing_tip.as_ref() {
        push_unique_anchor(&mut trusted_anchors, effective_anchor_sha384(tip.row))?;
        push_unique_anchor(&mut trusted_anchors, &tip.row.trust_sha384)?;
    }
    push_unique_anchor(&mut trusted_anchors, pin)?;

    let (anchor_trust_sha384, mut cur_bytes, mut cur_trust, mut passed_stored_tip) =
        match raw_trust_json_opt {
            Some(raw) => {
                let base = verify_trust_bundle_against_pin(&raw, pin)?;
                let base_sha = sha384_hex(raw.as_bytes());
                let at_tip = match existing_tip.as_ref() {
                    None => true,
                    Some(tip) => {
                        let matches_tip =
                            ct_eq_bytes(base_sha.as_bytes(), tip.row.trust_sha384.as_bytes());
                        if base.epoch == tip.prev_epoch && !matches_tip {
                            return Err(Reply::error(
                                "Cold-root trust bundle equivocation rejected at existing epoch",
                                403,
                            ));
                        }
                        if base.epoch > tip.prev_epoch {
                            return Err(Reply::error(
                                "Cold-root trust bundle diverges from persisted trust tip",
                                403,
                            ));
                        }
                        matches_tip
                    }
                };
                (pin.to_owned(), raw.into_bytes(), base, at_tip)
            }
            None => {
                let Some(tip) = existing_tip.as_ref() else {
                    return Err(Reply::error(
                        "trust_json is required when no pinned cold-root trust bundle is stored",
                        400,
                    ));
                };
                (
                    tip.anchor.clone(),
                    tip.row.trust_json.as_bytes().to_vec(),
                    tip.trust.clone(),
                    true,
                )
            }
        };

    let mut stored_rotations = match existing_tip.as_ref() {
        Some(tip) if !tip.pin_matches_tip => parse_rotations_json(&tip.row.rotations_json)?,
        _ => Vec::new(),
    };
    let mut appended_rotations = Vec::new();

    for step in rotations {
        let (raw_rot, raw_sig, record) = decode_rotation_step(step)?;
        let prev_step_epoch = cur_trust.epoch;
        let (next_raw, _next_os_trust) =
            os_image::Trust::verify_rotation(&cur_bytes, &raw_rot, &raw_sig).map_err(|e| {
                Reply::error(
                    &format!("Cold-root trust rotation verification failed: {e}"),
                    403,
                )
            })?;
        if next_raw.len() > MAX_TRUST_JSON_BYTES {
            return Err(Reply::error(
                "Rotated trust bundle exceeds size limit",
                413,
            ));
        }
        let next_str = String::from_utf8(next_raw)
            .map_err(|_| Reply::error("Rotated trust bundle must be valid UTF-8", 400))?;
        let next_trust = parse_trust_bundle_wire(&next_str)?;
        if prev_step_epoch.checked_add(1) != Some(next_trust.epoch) {
            return Err(Reply::error(
                "Cold-root trust rotation epoch must advance monotonically by +1",
                403,
            ));
        }
        if !cur_trust.revoked.is_subset(&next_trust.revoked) {
            return Err(Reply::error(
                "Cold-root trust rotation dropped previously revoked keys",
                403,
            ));
        }
        if next_trust.min_delegation_revocation_seq < cur_trust.min_delegation_revocation_seq {
            return Err(Reply::error(
                "Cold-root trust rotation regressed min_delegation_revocation_seq",
                403,
            ));
        }
        if !cur_trust
            .revoked_delegations
            .is_subset(&next_trust.revoked_delegations)
        {
            return Err(Reply::error(
                "Cold-root trust rotation dropped previously revoked delegations",
                403,
            ));
        }
        let next_sha = sha384_hex(next_str.as_bytes());
        push_unique_anchor(&mut trusted_anchors, &next_sha)?;
        if passed_stored_tip {
            appended_rotations.push(record);
        } else if let Some(tip) = existing_tip.as_ref() {
            if next_trust.epoch == tip.prev_epoch {
                if ct_eq_bytes(next_sha.as_bytes(), tip.row.trust_sha384.as_bytes()) {
                    passed_stored_tip = true;
                } else {
                    return Err(Reply::error(
                        "Cold-root trust rotation branch diverged from persisted trust tip",
                        403,
                    ));
                }
            } else if next_trust.epoch > tip.prev_epoch {
                return Err(Reply::error(
                    "Cold-root trust rotation skipped persisted trust tip",
                    403,
                ));
            }
        }
        cur_trust = next_trust;
        cur_bytes = next_str.into_bytes();
    }

    let final_json = String::from_utf8(cur_bytes)
        .map_err(|_| Reply::error("Trust bundle must be valid UTF-8", 400))?;
    let final_sha384 = sha384_hex(final_json.as_bytes());
    let final_epoch = cur_trust.epoch;

    if let Some(tip) = existing_tip.as_ref() {
        if final_epoch < tip.prev_epoch {
            return Err(Reply::error(
                "Cold-root trust epoch rollback rejected; omit trust_json or supply signed rotations",
                403,
            ));
        }
        if !passed_stored_tip {
            return Err(Reply::error(
                "Cold-root trust rotation must maintain strict continuity through the persisted trust tip",
                403,
            ));
        }
        if !tip.trust.revoked.is_subset(&cur_trust.revoked) {
            return Err(Reply::error(
                "Cold-root trust rotation dropped previously revoked keys",
                403,
            ));
        }
        if cur_trust.min_delegation_revocation_seq < tip.trust.min_delegation_revocation_seq {
            return Err(Reply::error(
                "Cold-root trust rotation regressed min_delegation_revocation_seq",
                403,
            ));
        }
        if !tip
            .trust
            .revoked_delegations
            .is_subset(&cur_trust.revoked_delegations)
        {
            return Err(Reply::error(
                "Cold-root trust rotation dropped previously revoked delegations",
                403,
            ));
        }
        if final_epoch == tip.prev_epoch {
            if !ct_eq_bytes(final_sha384.as_bytes(), tip.row.trust_sha384.as_bytes()) {
                return Err(Reply::error(
                    "Cold-root trust bundle equivocation rejected at existing epoch",
                    403,
                ));
            }
            if require_advance {
                return Err(Reply::error(
                    "Cold-root trust rotation epoch has already been applied",
                    409,
                ));
            }
        }
    }

    if stored_rotations.len().saturating_add(appended_rotations.len()) > MAX_STORED_ROTATIONS {
        return Err(Reply::error(
            "Stored cold-root rotation history limit reached; promote OS_IMAGE_TRUST_SHA384 pin",
            409,
        ));
    }
    stored_rotations.extend(appended_rotations);
    push_unique_anchor(&mut trusted_anchors, &anchor_trust_sha384)?;
    push_unique_anchor(&mut trusted_anchors, &final_sha384)?;

    let mut effective_revoked = match existing_state {
        Some(st) => parse_revoked_delegations_set(&st.revoked_delegations_json)?,
        None => BTreeSet::new(),
    };
    let mut effective_revoked_keys = match existing_tip.as_ref() {
        Some(tip) => tip.trust.revoked.clone(),
        None => BTreeSet::new(),
    };
    let mut floor_epoch = existing_state.map_or(0, |st| st.trust_epoch);
    let mut floor_min_seq = existing_state.map_or(0, |st| st.min_delegation_revocation_seq);
    if let Some(floor) = existing_floor {
        floor_epoch = floor_epoch.max(floor.max_seen_epoch);
        floor_min_seq = floor_min_seq.max(floor.max_min_delegation_revocation_seq);
        effective_revoked.extend(parse_revoked_delegations_set(
            &floor.revoked_delegations_json,
        )?);
        effective_revoked_keys.extend(parse_revoked_keys_set(&floor.revoked_keys_json)?);
    }
    // Phase 3 R4 H8: Never allow epoch or revoked-key regression below the monotonic floor.
    if final_epoch < floor_epoch {
        return Err(Reply::error(
            "Cold-root trust epoch rollback below monotonic floor rejected",
            403,
        ));
    }
    if !effective_revoked_keys.is_subset(&cur_trust.revoked) {
        return Err(Reply::error(
            "Cold-root trust bundle dropped previously revoked keys below monotonic floor",
            403,
        ));
    }
    effective_revoked.extend(cur_trust.revoked_delegations.iter().cloned());
    effective_revoked_keys.extend(cur_trust.revoked.iter().cloned());
    if effective_revoked.len() > MAX_REVOKED_DELEGATIONS {
        return Err(Reply::error(
            "revoked_delegations exceeds maximum supported size",
            400,
        ));
    }
    if effective_revoked_keys.len() > MAX_REVOKED_KEYS_FLOOR {
        return Err(Reply::error(
            "revoked_keys exceeds maximum supported size",
            400,
        ));
    }
    let effective_min_seq = floor_min_seq.max(cur_trust.min_delegation_revocation_seq);
    let anchor_promoted = existing_tip.as_ref().is_some_and(|t| t.anchor_promoted);

    Ok(ResolvedTrustTransition {
        anchor_trust_sha384,
        trust_sha384: final_sha384,
        trust_json: final_json,
        trust_epoch: final_epoch,
        trust: cur_trust,
        effective_min_seq,
        effective_revoked,
        effective_revoked_keys,
        rotations: stored_rotations,
        trusted_anchors,
        anchor_promoted,
    })
}

fn upsert_trust_floor(
    db: &mut Db,
    epoch: u64,
    min_seq: u64,
    revoked_delegations: &BTreeSet<String>,
    revoked_keys: &BTreeSet<String>,
    now: u64,
) -> std::result::Result<(), Reply> {
    if !has_sqlite_table(db, "cold_root_trust_floor") {
        return Ok(());
    }
    let mut merged_del = revoked_delegations.clone();
    let mut merged_keys = revoked_keys.clone();
    let mut merged_epoch = epoch;
    let mut merged_seq = min_seq;
    if let Some(prev) = load_trust_floor(db) {
        merged_epoch = merged_epoch.max(prev.max_seen_epoch);
        merged_seq = merged_seq.max(prev.max_min_delegation_revocation_seq);
        merged_del.extend(parse_revoked_delegations_set(&prev.revoked_delegations_json)?);
        merged_keys.extend(parse_revoked_keys_set(&prev.revoked_keys_json)?);
    }
    let del_vec: Vec<String> = merged_del.into_iter().collect();
    let key_vec: Vec<String> = merged_keys.into_iter().collect();
    let Ok(del_json) = serde_json::to_string(&del_vec) else {
        return Err(Reply::error("Failed to serialize revoked_delegations floor", 500));
    };
    let Ok(key_json) = serde_json::to_string(&key_vec) else {
        return Err(Reply::error("Failed to serialize revoked_keys floor", 500));
    };
    db.run(
        "INSERT INTO cold_root_trust_floor(\
            id, max_seen_epoch, max_min_delegation_revocation_seq, \
            revoked_delegations_json, revoked_keys_json, updated_at\
         ) VALUES(1, ?, ?, ?, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET \
            max_seen_epoch = MAX(cold_root_trust_floor.max_seen_epoch, excluded.max_seen_epoch), \
            max_min_delegation_revocation_seq = MAX(cold_root_trust_floor.max_min_delegation_revocation_seq, excluded.max_min_delegation_revocation_seq), \
            revoked_delegations_json = excluded.revoked_delegations_json, \
            revoked_keys_json = excluded.revoked_keys_json, \
            updated_at = excluded.updated_at",
        vec![
            int(merged_epoch),
            int(merged_seq),
            text(&del_json),
            text(&key_json),
            int(now),
        ],
    );
    Ok(())
}

fn persist_trust_state(
    db: &mut Db,
    resolved: &ResolvedTrustTransition,
    now: u64,
) -> std::result::Result<(), Reply> {
    let revoked_vec: Vec<String> = resolved.effective_revoked.iter().cloned().collect();
    let Ok(revoked_json) = serde_json::to_string(&revoked_vec) else {
        return Err(Reply::error("Failed to serialize revoked_delegations", 500));
    };
    let Ok(rotations_json) = serde_json::to_string(&resolved.rotations) else {
        return Err(Reply::error("Failed to serialize trust rotations", 500));
    };
    let Ok(anchors_json) = serde_json::to_string(&resolved.trusted_anchors) else {
        return Err(Reply::error("Failed to serialize trusted_anchors", 500));
    };
    db.run(
        "INSERT INTO cold_root_trust_state(\
            id, anchor_trust_sha384, trust_epoch, trust_sha384, trust_json, \
            min_delegation_revocation_seq, revoked_delegations_json, rotations_json, \
            trusted_anchors_json, updated_at\
         ) VALUES(1, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(id) DO UPDATE SET \
            anchor_trust_sha384 = excluded.anchor_trust_sha384, \
            trust_epoch = MAX(cold_root_trust_state.trust_epoch, excluded.trust_epoch), \
            trust_sha384 = excluded.trust_sha384, \
            trust_json = excluded.trust_json, \
            min_delegation_revocation_seq = MAX(cold_root_trust_state.min_delegation_revocation_seq, excluded.min_delegation_revocation_seq), \
            revoked_delegations_json = excluded.revoked_delegations_json, \
            rotations_json = excluded.rotations_json, \
            trusted_anchors_json = excluded.trusted_anchors_json, \
            updated_at = excluded.updated_at",
        vec![
            text(&resolved.anchor_trust_sha384),
            int(resolved.trust_epoch),
            text(&resolved.trust_sha384),
            text(&resolved.trust_json),
            int(resolved.effective_min_seq),
            text(&revoked_json),
            text(&rotations_json),
            text(&anchors_json),
            int(now),
        ],
    );
    upsert_trust_floor(
        db,
        resolved.trust_epoch,
        resolved.effective_min_seq,
        &resolved.effective_revoked,
        &resolved.effective_revoked_keys,
        now,
    )?;
    // Phase 3 R4 H7: When anchor_trust_sha384 advances (e.g. A -> B), transactionally rebind
    // still-valid non-revoked delegations bound to a verified ancestor anchor whose cold-root
    // signers remain active and verify cleanly against `resolved.trust`.
    if resolved.anchor_promoted && has_sqlite_table(db, "cold_root_delegations") {
        let rows = db.rows::<DelegationRow>(
            "SELECT id, delegation_id, scope, publisher, publisher_key_id, key_epoch, \
                    ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, \
                    not_before, expires_at, revocation_seq, delegation_json, trust_sha384, \
                    created_by, created_at, revoked_at \
             FROM cold_root_delegations WHERE revoked_at IS NULL AND trust_sha384 != ?",
            vec![text(&resolved.anchor_trust_sha384)],
        );
        for row in rows {
            if !resolved
                .trusted_anchors
                .iter()
                .any(|a| ct_eq_bytes(row.trust_sha384.as_bytes(), a.as_bytes()))
            {
                continue;
            }
            if row.not_before >= row.expires_at || row.expires_at <= now {
                continue;
            }
            let Ok(signed) = os_image::parse::<SignedColdRootDelegationV4>(row.delegation_json.as_bytes())
            else {
                continue;
            };
            let check_at = now.max(row.not_before);
            if verify_signed_delegation_v4(
                &signed,
                &resolved.trust,
                resolved.effective_min_seq,
                &resolved.effective_revoked,
                check_at,
            )
            .is_ok()
            {
                db.run(
                    "UPDATE cold_root_delegations SET trust_sha384 = ? WHERE delegation_id = ? AND revoked_at IS NULL",
                    vec![text(&resolved.anchor_trust_sha384), text(&row.delegation_id)],
                );
            }
        }
    }
    Ok(())
}

/// Verify a `SignedColdRootDelegationV4` against a verified `TrustBundleWire`, monotonic
/// revocation floor/set, and wall-clock `now`. Returns `(delegate_ml_dsa_87_pk, delegate_slh_pk)`.
fn verify_signed_delegation_v4(
    signed: &SignedColdRootDelegationV4,
    trust: &TrustBundleWire,
    effective_min_seq: u64,
    effective_revoked: &BTreeSet<String>,
    now: u64,
) -> std::result::Result<(Vec<u8>, Vec<u8>), Reply> {
    let d = &signed.delegation;
    if d.version != SCHEMA_VERSION_V4 {
        return Err(Reply::error(
            "Unsupported cold-root delegation version (expected 4)",
            403,
        ));
    }
    if !valid_delegation_id(&d.delegation_id) {
        return Err(Reply::error("Invalid delegation_id", 400));
    }
    if d.scope != CatalogScope::OfficialPublic.as_str() {
        return Err(Reply::error(
            "Cold-root delegation scope MUST be 'official_public'",
            403,
        ));
    }
    if d.publisher != "root" {
        return Err(Reply::error(
            "Cold-root delegation publisher MUST be 'root'",
            403,
        ));
    }
    if !valid_publisher_key_id(&d.publisher_key_id) {
        return Err(Reply::error("Invalid delegation publisher_key_id", 400));
    }
    if d.key_epoch == 0 {
        return Err(Reply::error("Delegation key_epoch must be >= 1", 400));
    }
    if !is_lower_hex_96(&d.dsa_kid_hex) || !is_lower_hex_96(&d.slh_kid_hex) {
        return Err(Reply::error(
            "Delegation KIDs must be 96 lowercase hex characters",
            400,
        ));
    }
    if d.not_before >= d.expires_at {
        return Err(Reply::error(
            "Delegation not_before must be strictly less than expires_at",
            400,
        ));
    }
    if now < d.not_before {
        return Err(Reply::error("Cold-root delegation is not yet valid", 403));
    }
    if now >= d.expires_at {
        return Err(Reply::error("Cold-root delegation has expired", 403));
    }
    if d.revocation_seq < effective_min_seq || d.revocation_seq < trust.min_delegation_revocation_seq
    {
        return Err(Reply::error(
            "Cold-root delegation revocation_seq is below minimum revocation floor",
            403,
        ));
    }
    if effective_revoked.contains(&d.delegation_id)
        || trust.revoked_delegations.contains(&d.delegation_id)
    {
        return Err(Reply::error("Cold-root delegation has been revoked", 403));
    }
    if trust.revoked.contains(&d.dsa_kid_hex) || trust.revoked.contains(&d.slh_kid_hex) {
        return Err(Reply::error(
            "Cold-root delegate public key KID is revoked in trust bundle",
            403,
        ));
    }

    let delegate_dsa_pk = decode_b64url_exact_vec(
        &d.ml_dsa_87_pk_b64,
        pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN,
        "ml_dsa_87_pk_b64",
    )
    .map_err(|e| Reply::error(&e, 400))?;
    let delegate_slh_pk = decode_b64url_exact_vec(
        &d.slh_dsa_sha2_256s_pk_b64,
        pqc_verify::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
        "slh_dsa_sha2_256s_pk_b64",
    )
    .map_err(|e| Reply::error(&e, 400))?;
    if pqc_verify::key_id_hex(ALG_ML_DSA_87, &delegate_dsa_pk) != d.dsa_kid_hex {
        return Err(Reply::error(
            "Delegation dsa_kid_hex does not match ml_dsa_87_pk_b64",
            403,
        ));
    }
    if pqc_verify::key_id_hex(ALG_SLH_DSA_SHA2_256S, &delegate_slh_pk) != d.slh_kid_hex {
        return Err(Reply::error(
            "Delegation slh_kid_hex does not match slh_dsa_sha2_256s_pk_b64",
            403,
        ));
    }

    let sig = &signed.signature;
    if sig.version != SCHEMA_VERSION_V4 || sig.domain != SIGNING_DOMAIN_DELEGATION_V4 {
        return Err(Reply::error(
            "Invalid dual signature version or domain for cold-root delegation",
            403,
        ));
    }
    if sig.mldsa.format != DETACHED_FORMAT
        || sig.mldsa.version != SCHEMA_VERSION_V4
        || sig.mldsa.alg != ALG_ML_DSA_87
        || !is_lower_hex_96(&sig.mldsa.key)
    {
        return Err(Reply::error(
            "Invalid ML-DSA-87 detached signature header on cold-root delegation",
            403,
        ));
    }
    if sig.slh.format != DETACHED_FORMAT
        || sig.slh.version != SCHEMA_VERSION_V4
        || sig.slh.alg != ALG_SLH_DSA_SHA2_256S
        || !is_lower_hex_96(&sig.slh.key)
    {
        return Err(Reply::error(
            "Invalid SLH-DSA-SHA2-256s detached signature header on cold-root delegation",
            403,
        ));
    }
    if trust.revoked.contains(&sig.mldsa.key) || trust.revoked.contains(&sig.slh.key) {
        return Err(Reply::error(
            "Cold-root signing key is revoked in trust bundle",
            403,
        ));
    }
    let Some(root_dsa_entry) = trust.root_mldsa_keys.get(&sig.mldsa.key) else {
        return Err(Reply::error(
            "Cold-root ML-DSA-87 signing key is not anchored in pinned trust bundle",
            403,
        ));
    };
    let Some(root_slh_entry) = trust.root_slh_keys.get(&sig.slh.key) else {
        return Err(Reply::error(
            "Cold-root SLH-DSA-SHA2-256s signing key is not anchored in pinned trust bundle",
            403,
        ));
    };
    if root_dsa_entry.alg != ALG_ML_DSA_87 || root_slh_entry.alg != ALG_SLH_DSA_SHA2_256S {
        return Err(Reply::error(
            "Mismatched algorithm in trust bundle root key entry",
            403,
        ));
    }
    let root_dsa_pk = decode_b64url_exact_vec(
        &root_dsa_entry.public_key,
        pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN,
        "root_mldsa_keys.public_key",
    )
    .map_err(|e| Reply::error(&e, 403))?;
    let root_slh_pk = decode_b64url_exact_vec(
        &root_slh_entry.public_key,
        pqc_verify::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
        "root_slh_keys.public_key",
    )
    .map_err(|e| Reply::error(&e, 403))?;
    if pqc_verify::key_id_hex(ALG_ML_DSA_87, &root_dsa_pk) != sig.mldsa.key
        || pqc_verify::key_id_hex(ALG_SLH_DSA_SHA2_256S, &root_slh_pk) != sig.slh.key
    {
        return Err(Reply::error(
            "Trust bundle root key KID parity check failed",
            403,
        ));
    }

    let mldsa_sig = decode_b64url_exact_vec(
        &sig.mldsa.signature,
        pqc_verify::ML_DSA_87_SIGNATURE_LEN,
        "signature.mldsa.signature",
    )
    .map_err(|e| Reply::error(&e, 403))?;
    let slh_sig = decode_b64url_exact_vec(
        &sig.slh.signature,
        pqc_verify::SLH_DSA_SHA2_256S_SIGNATURE_LEN,
        "signature.slh.signature",
    )
    .map_err(|e| Reply::error(&e, 403))?;

    let transcript = delegation_v4_transcript(d, &delegate_dsa_pk, &delegate_slh_pk);
    if !pqc_verify::verify_ml_dsa_87(
        SIGNING_DOMAIN_DELEGATION_V4,
        &transcript,
        &root_dsa_pk,
        &mldsa_sig,
    ) {
        return Err(Reply::error(
            "Invalid cold-root ML-DSA-87 delegation signature",
            403,
        ));
    }
    if !pqc_verify::verify_slh_dsa_sha2_256s(
        SIGNING_DOMAIN_DELEGATION_V4,
        &transcript,
        &root_slh_pk,
        &slh_sig,
    ) {
        return Err(Reply::error(
            "Invalid cold-root SLH-DSA-SHA2-256s delegation signature",
            403,
        ));
    }

    Ok((delegate_dsa_pk, delegate_slh_pk))
}

/// Resolve and re-verify an active, non-expired, non-revoked stored `ColdRootDelegationV4`
/// against `pinned_trust_sha384` and the latest verified (possibly rotated) `cold_root_trust_state`.
#[cfg(test)]
fn resolve_verified_official_delegation(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    delegation_id: Option<&str>,
    publisher_key_id: &str,
    key_epoch: u32,
    now: u64,
) -> std::result::Result<(DelegationRow, Vec<u8>, Vec<u8>), Reply> {
    let (row, dsa_pk, slh_pk, _) = resolve_verified_official_delegation_with_min_seq(
        db,
        pinned_trust_sha384,
        delegation_id,
        publisher_key_id,
        key_epoch,
        now,
    )?;
    Ok((row, dsa_pk, slh_pk))
}

fn resolve_verified_official_delegation_with_min_seq(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    delegation_id: Option<&str>,
    publisher_key_id: &str,
    key_epoch: u32,
    now: u64,
) -> std::result::Result<(DelegationRow, Vec<u8>, Vec<u8>, u64), Reply> {
    resolve_verified_official_delegation_inner_with_min_seq(
        db,
        pinned_trust_sha384,
        true,
        delegation_id,
        publisher_key_id,
        key_epoch,
        now,
    )
}

fn resolve_verified_official_delegation_inner(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    delegation_id: Option<&str>,
    publisher_key_id: &str,
    key_epoch: u32,
    now: u64,
) -> std::result::Result<(DelegationRow, Vec<u8>, Vec<u8>), Reply> {
    let (row, dsa_pk, slh_pk, _) = resolve_verified_official_delegation_inner_with_min_seq(
        db,
        pinned_trust_sha384,
        require_env_pin,
        delegation_id,
        publisher_key_id,
        key_epoch,
        now,
    )?;
    Ok((row, dsa_pk, slh_pk))
}

fn resolve_verified_official_delegation_inner_with_min_seq(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    delegation_id: Option<&str>,
    publisher_key_id: &str,
    key_epoch: u32,
    now: u64,
) -> std::result::Result<(DelegationRow, Vec<u8>, Vec<u8>, u64), Reply> {
    let active = load_verified_active_trust(db, pinned_trust_sha384, require_env_pin)?;

    let row = if let Some(did) = delegation_id {
        if !valid_delegation_id(did) {
            return Err(Reply::error("Invalid delegation_id", 400));
        }
        let Some(row) = db
            .rows::<DelegationRow>(
                "SELECT id, delegation_id, scope, publisher, publisher_key_id, key_epoch, \
                        ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, \
                        not_before, expires_at, revocation_seq, delegation_json, trust_sha384, \
                        created_by, created_at, revoked_at \
                 FROM cold_root_delegations WHERE delegation_id = ? LIMIT 1",
                vec![text(did)],
            )
            .pop()
        else {
            return Err(Reply::error("Cold-root delegation not found", 403));
        };
        row
    } else {
        let mut rows: Vec<DelegationRow> = db
            .rows::<DelegationRow>(
                "SELECT id, delegation_id, scope, publisher, publisher_key_id, key_epoch, \
                        ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, \
                        not_before, expires_at, revocation_seq, delegation_json, trust_sha384, \
                        created_by, created_at, revoked_at \
                 FROM cold_root_delegations \
                 WHERE publisher_key_id = ? AND key_epoch = ? \
                   AND revoked_at IS NULL AND not_before <= ? AND expires_at > ? \
                 ORDER BY revocation_seq DESC, created_at DESC LIMIT 64",
                vec![
                    text(publisher_key_id),
                    int(key_epoch),
                    int(now),
                    int(now),
                ],
            )
            .into_iter()
            .filter(|r| {
                delegation_row_matches_trust_state(&r.trust_sha384, &active.state, pinned_trust_sha384)
            })
            .collect();
        if rows.len() > 1 {
            return Err(Reply::error(
                "Multiple active cold-root delegations match publisher_key_id/key_epoch; specify delegation_id",
                400,
            ));
        }
        let Some(row) = rows.pop() else {
            return Err(Reply::error(
                "No active cold-root delegation found for publisher_key_id and key_epoch",
                403,
            ));
        };
        row
    };

    if row.revoked_at.is_some() {
        return Err(Reply::error("Cold-root delegation has been revoked", 403));
    }
    if !delegation_row_matches_trust_state(&row.trust_sha384, &active.state, pinned_trust_sha384) {
        return Err(Reply::error(
            "Cold-root delegation is bound to a different OS_IMAGE_TRUST_SHA384 pin",
            403,
        ));
    }
    if row.scope != CatalogScope::OfficialPublic.as_str() || row.publisher != "root" {
        return Err(Reply::error(
            "Cold-root delegation is not scoped to official_public root publishing",
            403,
        ));
    }
    if row.publisher_key_id != publisher_key_id || row.key_epoch != key_epoch {
        return Err(Reply::error(
            "Cold-root delegation does not match publisher_key_id or key_epoch",
            403,
        ));
    }
    let signed: SignedColdRootDelegationV4 = os_image::parse(row.delegation_json.as_bytes())
        .map_err(|_| Reply::error("Stored cold-root delegation JSON is corrupt", 500))?;
    if signed.delegation.delegation_id != row.delegation_id
        || signed.delegation.publisher_key_id != row.publisher_key_id
        || signed.delegation.key_epoch != row.key_epoch
        || signed.delegation.ml_dsa_87_pk_b64 != row.ml_dsa_87_pk_b64
        || signed.delegation.dsa_kid_hex != row.dsa_kid_hex
        || signed.delegation.slh_dsa_sha2_256s_pk_b64 != row.slh_dsa_sha2_256s_pk_b64
        || signed.delegation.slh_kid_hex != row.slh_kid_hex
        || signed.delegation.not_before != row.not_before
        || signed.delegation.expires_at != row.expires_at
        || signed.delegation.revocation_seq != row.revocation_seq
    {
        return Err(Reply::error(
            "Stored cold-root delegation metadata mismatch",
            403,
        ));
    }
    let (dsa_pk, slh_pk) = verify_signed_delegation_v4(
        &signed,
        &active.trust,
        active.effective_min_seq,
        &active.effective_revoked,
        now,
    )?;
    Ok((row, dsa_pk, slh_pk, active.trust.min_release_seq))
}

/// Resolve and live-verify a stored `ColdRootDelegationV4` by explicit `delegation_id`,
/// optionally asserting caller-supplied `publisher_key_id` and `key_epoch` match.
fn resolve_verified_official_delegation_by_id(
    db: &Db,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    delegation_id: &str,
    expected_publisher_key_id: Option<&str>,
    expected_key_epoch: Option<u32>,
    now: u64,
) -> std::result::Result<(DelegationRow, Vec<u8>, Vec<u8>), Reply> {
    if !valid_delegation_id(delegation_id) {
        return Err(Reply::error("Invalid delegation_id", 400));
    }
    #[derive(Deserialize)]
    struct DelKeyMeta {
        publisher_key_id: String,
        key_epoch: u32,
    }
    let Some(meta) = db
        .rows::<DelKeyMeta>(
            "SELECT publisher_key_id, key_epoch FROM cold_root_delegations WHERE delegation_id = ? LIMIT 1",
            vec![text(delegation_id)],
        )
        .pop()
    else {
        return Err(Reply::error("Cold-root delegation not found", 403));
    };
    if let Some(exp_pk) = expected_publisher_key_id
        && meta.publisher_key_id != exp_pk
    {
        return Err(Reply::error(
            "Cold-root delegation does not match publisher_key_id",
            403,
        ));
    }
    if let Some(exp_ep) = expected_key_epoch
        && meta.key_epoch != exp_ep
    {
        return Err(Reply::error(
            "Cold-root delegation does not match key_epoch",
            403,
        ));
    }
    resolve_verified_official_delegation_inner(
        db,
        pinned_trust_sha384,
        require_env_pin,
        Some(delegation_id),
        &meta.publisher_key_id,
        meta.key_epoch,
        now,
    )
}

fn hydrate_delegation(row: &DelegationRow, active: bool) -> Value {
    json!({
        "id": row.id,
        "delegation_id": row.delegation_id,
        "scope": row.scope,
        "publisher": row.publisher,
        "publisher_key_id": row.publisher_key_id,
        "key_epoch": row.key_epoch,
        "ml_dsa_87_pk_b64": row.ml_dsa_87_pk_b64,
        "dsa_kid_hex": row.dsa_kid_hex,
        "slh_dsa_sha2_256s_pk_b64": row.slh_dsa_sha2_256s_pk_b64,
        "slh_kid_hex": row.slh_kid_hex,
        "not_before": row.not_before,
        "expires_at": row.expires_at,
        "revocation_seq": row.revocation_seq,
        "delegation_json": row.delegation_json,
        "trust_sha384": row.trust_sha384,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "revoked_at": row.revoked_at,
        "active": active,
    })
}

fn hydrate_catalog_item(row: &CatalogRow) -> Value {
    let publisher = if row.scope == CatalogScope::OfficialPublic.as_str() {
        "root"
    } else {
        row.publisher_org_id.as_str()
    };
    json!({
        "id": row.id,
        "slug": row.slug,
        "version": row.version,
        "kind": row.kind,
        "scope": row.scope,
        "publisher": publisher,
        "publisher_org_id": row.publisher_org_id,
        "publisher_key_id": row.publisher_key_id,
        "key_epoch": row.key_epoch,
        "tenant": row.tenant,
        "volume_id": row.volume_id,
        "oci_ref": row.oci_ref,
        "root_digest_sha384": row.root_digest_sha384,
        "manifest_json": row.manifest_json,
        "manifest_sha384": row.manifest_sha384,
        "mldsa_sig_b64": row.mldsa_sig_b64,
        "slh_sig_b64": row.slh_sig_b64,
        "delegation_id": row.delegation_id,
        "delegation_json": row.delegation_json,
        "encryption_mode": row.encryption_mode,
        "created_by": row.created_by,
        "created_at": row.created_at,
        "revoked_at": row.revoked_at,
        "revoked": row.revoked_at.is_some(),
        "release_seq": row.release_seq,
    })
}

// ---------------------------------------------------------------------------
// Direct DB Handlers: Cold-Root Delegations
// ---------------------------------------------------------------------------

pub(crate) fn list_delegations_db(
    db: &Db,
    caller: &ApiCaller,
    pinned_trust_sha384: Option<&str>,
    include_revoked: bool,
    now: u64,
) -> Reply {
    if is_guest_id(caller.uid) {
        return Reply::error("Sign in to Cloud to view trust delegations", 403);
    }
    // Phase 3 R3 H17: Fail closed with HTTP 503 whenever active cold-root trust cannot be
    // verified (never swallow `load_verified_active_trust` errors into an HTTP 200 payload).
    let act = match load_verified_active_trust(db, pinned_trust_sha384, true) {
        Ok(v) => v,
        Err(mut r) => {
            r.status = 503;
            return r;
        }
    };
    let Some(pin) = pinned_trust_sha384.filter(|p| is_lower_hex_96(p)) else {
        return Reply::error(
            "OS_IMAGE_TRUST_SHA384 is not configured; official_public trust operations are disabled",
            503,
        );
    };
    let rotations = match parse_rotations_json(&act.state.rotations_json) {
        Ok(v) => v,
        Err(mut r) => {
            r.status = 503;
            return r;
        }
    };
    let rows = if has_sqlite_table(db, "cold_root_delegations") {
        db.rows::<DelegationRow>(
            "SELECT id, delegation_id, scope, publisher, publisher_key_id, key_epoch, \
                    ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, \
                    not_before, expires_at, revocation_seq, delegation_json, trust_sha384, \
                    created_by, created_at, revoked_at \
             FROM cold_root_delegations ORDER BY revocation_seq DESC, created_at DESC LIMIT 256",
            vec![],
        )
    } else {
        Vec::new()
    };
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let active = delegation_row_matches_trust_state(&row.trust_sha384, &act.state, Some(pin))
            && row.revoked_at.is_none()
            && !act.effective_revoked.contains(&row.delegation_id)
            && row.revocation_seq >= act.effective_min_seq
            && row.not_before < row.expires_at
            && now >= row.not_before
            && now < row.expires_at
            && os_image::parse::<SignedColdRootDelegationV4>(row.delegation_json.as_bytes())
                .ok()
                .is_some_and(|signed| {
                    signed.delegation.delegation_id == row.delegation_id
                        && signed.delegation.publisher_key_id == row.publisher_key_id
                        && signed.delegation.key_epoch == row.key_epoch
                        && !act.trust.revoked.contains(&signed.delegation.dsa_kid_hex)
                        && !act.trust.revoked.contains(&signed.delegation.slh_kid_hex)
                        && !act.trust.revoked.contains(&signed.signature.mldsa.key)
                        && !act.trust.revoked.contains(&signed.signature.slh.key)
                        && act
                            .trust
                            .root_mldsa_keys
                            .contains_key(&signed.signature.mldsa.key)
                        && act
                            .trust
                            .root_slh_keys
                            .contains_key(&signed.signature.slh.key)
                });
        if include_revoked || active {
            items.push(hydrate_delegation(row, active));
        }
    }
    let revoked_list: Vec<String> = act.effective_revoked.into_iter().collect();
    let revoked_keys: Vec<String> = act.trust.revoked.into_iter().collect();
    let trust_epoch = act.trust.epoch.max(act.state.trust_epoch);
    Reply::ok(json!({
        "anchor_trust_sha384": effective_anchor_sha384(&act.state),
        "pinned_trust_sha384": pin,
        "trust_sha384": act.state.trust_sha384,
        "trust_epoch": trust_epoch,
        "revoked_keys": revoked_keys,
        "min_delegation_revocation_seq": act.effective_min_seq,
        "revoked_delegations": revoked_list,
        "rotations": rotations,
        "delegations": items,
    }))
}

pub(crate) fn apply_trust_rotations_db(
    db: &mut Db,
    caller: &ApiCaller,
    body: ApplyTrustRotationsReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Reply {
    if let Err(r) = require_root_with_sudo(db, caller) {
        return r;
    }
    let Some(pin) = pinned_trust_sha384.filter(|p| is_lower_hex_96(p)) else {
        return Reply::error(
            "OS_IMAGE_TRUST_SHA384 is not configured; cannot apply cold-root trust rotation",
            503,
        );
    };
    let existing_state = load_trust_state(db);
    let existing_floor = load_trust_floor(db);
    let applied_count = body.rotations.len();
    let resolved = match resolve_and_apply_trust_rotations(
        existing_state.as_ref(),
        existing_floor.as_ref(),
        body.trust_json,
        &body.rotations,
        pin,
        true,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = persist_trust_state(db, &resolved, now) {
        return r;
    }
    audit_event(
        db,
        OFFICIAL_PUBLISHER_ORG_ID,
        caller,
        "trust.rotation.apply",
        &resolved.trust_sha384,
        "allow",
        &format!(
            "epoch={} min_seq={} revoked_count={} steps={}",
            resolved.trust_epoch,
            resolved.effective_min_seq,
            resolved.effective_revoked.len(),
            applied_count
        ),
    );
    let revoked_list: Vec<String> = resolved.effective_revoked.into_iter().collect();
    Reply::ok(json!({
        "anchor_trust_sha384": resolved.anchor_trust_sha384,
        "trust_sha384": resolved.trust_sha384,
        "trust_epoch": resolved.trust_epoch,
        "min_delegation_revocation_seq": resolved.effective_min_seq,
        "revoked_delegations": revoked_list,
        "applied_rotations": applied_count,
    }))
}

pub(crate) fn register_delegation_db(
    db: &mut Db,
    caller: &ApiCaller,
    body: RegisterDelegationReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Reply {
    if let Err(r) = require_root_with_sudo(db, caller) {
        return r;
    }
    let Some(pin) = pinned_trust_sha384.filter(|p| is_lower_hex_96(p)) else {
        return Reply::error(
            "OS_IMAGE_TRUST_SHA384 is not configured; cannot register cold-root delegation",
            503,
        );
    };
    let existing_state = load_trust_state(db);
    let existing_floor = load_trust_floor(db);
    // Verify pinned `trust_json` (or active stored trust state) + optional signed
    // `os.trust.rotation.v3` chain BEFORE parsing/verifying the delegation.
    let resolved = match resolve_and_apply_trust_rotations(
        existing_state.as_ref(),
        existing_floor.as_ref(),
        body.trust_json,
        &body.rotations,
        pin,
        false,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };

    let (delegation_json, signed) = match (body.delegation_json, body.delegation) {
        (Some(raw), None) => {
            if raw.is_empty() {
                return Reply::error("delegation_json must not be empty", 400);
            }
            if raw.len() > MAX_DELEGATION_JSON_BYTES {
                return Reply::error("delegation_json exceeds size limit", 413);
            }
            let parsed: SignedColdRootDelegationV4 = match os_image::parse(raw.as_bytes()) {
                Ok(v) => v,
                Err(_) => return Reply::error("Invalid or duplicate-key delegation_json", 400),
            };
            (raw, parsed)
        }
        (None, Some(parsed)) => {
            let Ok(raw) = serde_json::to_string(&parsed) else {
                return Reply::error("Failed to serialize delegation", 500);
            };
            if raw.len() > MAX_DELEGATION_JSON_BYTES {
                return Reply::error("delegation exceeds size limit", 413);
            }
            (raw, parsed)
        }
        _ => {
            return Reply::error(
                "Specify exactly one of delegation_json or delegation",
                400,
            );
        }
    };

    if let Err(r) = verify_signed_delegation_v4(
        &signed,
        &resolved.trust,
        resolved.effective_min_seq,
        &resolved.effective_revoked,
        now,
    ) {
        return r;
    }

    let d = &signed.delegation;
    let existing = db
        .rows::<DelegationRow>(
            "SELECT id, delegation_id, scope, publisher, publisher_key_id, key_epoch, \
                    ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, \
                    not_before, expires_at, revocation_seq, delegation_json, trust_sha384, \
                    created_by, created_at, revoked_at \
             FROM cold_root_delegations WHERE delegation_id = ? LIMIT 1",
            vec![text(&d.delegation_id)],
        )
        .pop();
    if let Some(prev) = existing {
        if prev.revoked_at.is_some() {
            return Reply::error("Cold-root delegation has been permanently revoked", 403);
        }
        // Phase 3 R4 H7: Allow cleanly re-binding an already-registered identical non-revoked
        // delegation to the promoted `anchor_trust_sha384` (instead of stranding with 409) when
        // its dual signatures verify against the active rotated trust bundle.
        if prev.delegation_json == delegation_json
            && !ct_eq_bytes(
                prev.trust_sha384.as_bytes(),
                resolved.anchor_trust_sha384.as_bytes(),
            )
        {
            if let Err(r) = persist_trust_state(db, &resolved, now) {
                return r;
            }
            db.run(
                "UPDATE cold_root_delegations SET trust_sha384 = ? WHERE delegation_id = ? AND revoked_at IS NULL",
                vec![text(&resolved.anchor_trust_sha384), text(&d.delegation_id)],
            );
            audit_event(
                db,
                OFFICIAL_PUBLISHER_ORG_ID,
                caller,
                "trust.delegation.rebind",
                &d.delegation_id,
                "allow",
                &format!(
                    "key={} epoch={} seq={} trust_epoch={}",
                    d.publisher_key_id, d.key_epoch, d.revocation_seq, resolved.trust_epoch
                ),
            );
            let mut rebound = prev;
            rebound.trust_sha384 = resolved.anchor_trust_sha384.clone();
            return Reply::ok(json!({
                "delegation": hydrate_delegation(&rebound, true),
                "anchor_trust_sha384": resolved.anchor_trust_sha384,
                "trust_sha384": resolved.trust_sha384,
                "trust_epoch": resolved.trust_epoch,
                "rebound": true,
            }));
        }
        return Reply::error("Cold-root delegation already registered", 409);
    }

    if let Err(r) = persist_trust_state(db, &resolved, now) {
        return r;
    }

    db.run(
        "INSERT INTO cold_root_delegations(\
            id, delegation_id, scope, publisher, publisher_key_id, key_epoch, \
            ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, \
            not_before, expires_at, revocation_seq, delegation_json, trust_sha384, \
            created_by, created_at, revoked_at\
         ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
        vec![
            text(&d.delegation_id),
            text(&d.delegation_id),
            text(&d.scope),
            text(&d.publisher),
            text(&d.publisher_key_id),
            int(d.key_epoch),
            text(&d.ml_dsa_87_pk_b64),
            text(&d.dsa_kid_hex),
            text(&d.slh_dsa_sha2_256s_pk_b64),
            text(&d.slh_kid_hex),
            int(d.not_before),
            int(d.expires_at),
            int(d.revocation_seq),
            text(&delegation_json),
            text(&resolved.anchor_trust_sha384),
            int(caller.uid),
            int(now),
        ],
    );

    audit_event(
        db,
        OFFICIAL_PUBLISHER_ORG_ID,
        caller,
        "trust.delegation.register",
        &d.delegation_id,
        "allow",
        &format!(
            "key={} epoch={} seq={} trust_epoch={}",
            d.publisher_key_id, d.key_epoch, d.revocation_seq, resolved.trust_epoch
        ),
    );

    let row = DelegationRow {
        id: d.delegation_id.clone(),
        delegation_id: d.delegation_id.clone(),
        scope: d.scope.clone(),
        publisher: d.publisher.clone(),
        publisher_key_id: d.publisher_key_id.clone(),
        key_epoch: d.key_epoch,
        ml_dsa_87_pk_b64: d.ml_dsa_87_pk_b64.clone(),
        dsa_kid_hex: d.dsa_kid_hex.clone(),
        slh_dsa_sha2_256s_pk_b64: d.slh_dsa_sha2_256s_pk_b64.clone(),
        slh_kid_hex: d.slh_kid_hex.clone(),
        not_before: d.not_before,
        expires_at: d.expires_at,
        revocation_seq: d.revocation_seq,
        delegation_json,
        trust_sha384: resolved.anchor_trust_sha384.clone(),
        created_by: caller.uid,
        created_at: now,
        revoked_at: None,
    };
    let mut reply = Reply::ok(json!({
        "delegation": hydrate_delegation(&row, true),
        "min_delegation_revocation_seq": resolved.effective_min_seq,
        "anchor_trust_sha384": resolved.anchor_trust_sha384,
        "trust_epoch": resolved.trust_epoch,
        "trust_sha384": resolved.trust_sha384,
    }));
    reply.status = 201;
    reply
}

pub(crate) fn revoke_delegation_db(
    db: &mut Db,
    caller: &ApiCaller,
    delegation_id: &str,
    bump_min_seq: bool,
    now: u64,
) -> Reply {
    if let Err(r) = require_root_with_sudo(db, caller) {
        return r;
    }
    if !valid_delegation_id(delegation_id) {
        return Reply::error("Invalid delegation_id", 400);
    }
    let Some(row) = db
        .rows::<DelegationRow>(
            "SELECT id, delegation_id, scope, publisher, publisher_key_id, key_epoch, \
                    ml_dsa_87_pk_b64, dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, \
                    not_before, expires_at, revocation_seq, delegation_json, trust_sha384, \
                    created_by, created_at, revoked_at \
             FROM cold_root_delegations WHERE id = ? OR delegation_id = ? LIMIT 1",
            vec![text(delegation_id), text(delegation_id)],
        )
        .pop()
    else {
        return Reply::error("Cold-root delegation not found", 404);
    };
    if row.revoked_at.is_some() {
        return Reply::error("Cold-root delegation is already revoked", 409);
    }

    let existing_state = load_trust_state(db);
    let mut revoked_set = match existing_state.as_ref() {
        Some(st) => match parse_revoked_delegations_set(&st.revoked_delegations_json) {
            Ok(set) => set,
            Err(r) => return r,
        },
        None => BTreeSet::new(),
    };
    revoked_set.insert(row.delegation_id.clone());
    if revoked_set.len() > MAX_REVOKED_DELEGATIONS {
        return Reply::error("revoked_delegations exceeds maximum supported size", 409);
    }
    let prev_min_seq = existing_state
        .as_ref()
        .map_or(0, |st| st.min_delegation_revocation_seq);
    let new_min_seq = if bump_min_seq {
        prev_min_seq.max(row.revocation_seq.saturating_add(1))
    } else {
        prev_min_seq
    };
    let revoked_vec: Vec<String> = revoked_set.iter().cloned().collect();
    let Ok(revoked_json) = serde_json::to_string(&revoked_vec) else {
        return Reply::error("Failed to serialize revoked_delegations", 500);
    };
    let existing_epoch = existing_state.as_ref().map_or(0, |st| st.trust_epoch);
    let existing_revoked_keys = existing_state
        .as_ref()
        .filter(|st| !st.trust_json.is_empty())
        .and_then(|st| parse_trust_bundle_wire(&st.trust_json).ok())
        .map(|t| t.revoked)
        .unwrap_or_default();

    db.run(
        "UPDATE cold_root_delegations SET revoked_at = ? WHERE delegation_id = ? AND revoked_at IS NULL",
        vec![int(now), text(&row.delegation_id)],
    );
    if existing_state.is_some() {
        db.run(
            "UPDATE cold_root_trust_state \
             SET min_delegation_revocation_seq = MAX(min_delegation_revocation_seq, ?), \
                 revoked_delegations_json = ?, \
                 updated_at = ? \
             WHERE id = 1",
            vec![int(new_min_seq), text(&revoked_json), int(now)],
        );
    } else {
        db.run(
            "INSERT INTO cold_root_trust_state(\
                id, anchor_trust_sha384, trust_epoch, trust_sha384, trust_json, \
                min_delegation_revocation_seq, revoked_delegations_json, updated_at\
             ) VALUES(1, ?, 1, ?, '', ?, ?, ?)",
            vec![
                text(&row.trust_sha384),
                text(&row.trust_sha384),
                int(new_min_seq),
                text(&revoked_json),
                int(now),
            ],
        );
    }
    if let Err(r) = upsert_trust_floor(
        db,
        existing_epoch,
        new_min_seq,
        &revoked_set,
        &existing_revoked_keys,
        now,
    ) {
        return r;
    }

    audit_event(
        db,
        OFFICIAL_PUBLISHER_ORG_ID,
        caller,
        "trust.delegation.revoke",
        &row.delegation_id,
        "allow",
        &format!("min_seq={new_min_seq} bump={bump_min_seq}"),
    );

    Reply::ok(json!({
        "revoked": row.delegation_id,
        "revoked_at": now,
        "min_delegation_revocation_seq": new_min_seq,
    }))
}

// ---------------------------------------------------------------------------
// Tenant Visibility & IAM Helpers
// ---------------------------------------------------------------------------

fn scope_allows_catalog_read(caller: &ApiCaller) -> bool {
    caller
        .scope
        .as_ref()
        .is_none_or(|s| s.registry_pull || s.volumes)
}

fn can_read_personal_catalog(db: &Db, caller: &ApiCaller, org_id: &str) -> bool {
    if caller.sa_principal.is_some() || caller.machine_credential() || is_guest_id(caller.uid) {
        return false;
    }
    if org_id != personal_org_id(caller.uid) || !scope_allows_catalog_read(caller) {
        return false;
    }
    let Some(view) = get_org_view_by_id(db, org_id) else {
        return false;
    };
    view.is_personal
        && view.owner_uid == Some(caller.uid)
        && caller.allows_org(db, org_id)
        && crate::iam::require_iam(
            db,
            &view.org.id,
            &view.org.slug,
            &view.org.id,
            caller,
            "registry.pull",
            false,
        )
        .is_ok()
}

fn can_read_org_catalog(db: &Db, caller: &ApiCaller, org_id: &str) -> bool {
    if is_guest_id(caller.uid) || !scope_allows_catalog_read(caller) {
        return false;
    }
    let Some(view) = get_org_view_by_id(db, org_id) else {
        return false;
    };
    if view.is_personal || is_org_deleting(db, &view.org.id) {
        return false;
    }
    // `caller.allows_org` enforces both `pinned_org` and `check_org_sso_policy` (`org_login_allowed`).
    if !caller.allows_org(db, &view.org.id) {
        return false;
    }
    if caller.sa_principal.is_none() && member_role(db, &view.org.id, caller.uid).is_none() {
        return false;
    }
    if !crate::iam::actor_has_org_access(db, &view.org.id, &view.org.slug, caller) {
        return false;
    }
    crate::iam::require_iam(
        db,
        &view.org.id,
        &view.org.slug,
        &view.org.id,
        caller,
        "registry.pull",
        false,
    )
    .is_ok()
}

fn can_read_catalog_row(db: &Db, caller: &ApiCaller, row: &CatalogRow) -> bool {
    if is_guest_id(caller.uid) {
        return false;
    }
    match CatalogScope::parse(&row.scope) {
        Some(CatalogScope::OfficialPublic) => row.publisher_org_id == OFFICIAL_PUBLISHER_ORG_ID,
        Some(CatalogScope::Private) => can_read_personal_catalog(db, caller, &row.publisher_org_id),
        Some(CatalogScope::Org) => can_read_org_catalog(db, caller, &row.publisher_org_id),
        None => false,
    }
}

fn require_org_publish_iam(
    db: &Db,
    caller: &ApiCaller,
    org_id: &str,
    org_slug: &str,
) -> std::result::Result<(), Reply> {
    require_org_publish_iam_inner(db, caller, org_id, org_slug, false)
}

fn require_org_publish_iam_inner(
    db: &Db,
    caller: &ApiCaller,
    org_id: &str,
    org_slug: &str,
    allow_explicit_volume_ids: bool,
) -> std::result::Result<(), Reply> {
    if caller.machine_credential() || is_guest_id(caller.uid) {
        return Err(Reply::error("Permission denied", 403));
    }
    let blocked_pin = if allow_explicit_volume_ids {
        caller.pinned_ns().is_some()
            || caller.pinned_sr().is_some()
            || caller.is_volume_pin_restricted()
    } else {
        caller.has_narrow_resource_pin()
    };
    if caller.forced_ro() || blocked_pin {
        return Err(Reply::error(
            "Credential scope does not allow organization catalog publishing",
            403,
        ));
    }
    if caller.pinned_org().is_some_and(|p| p != org_id) {
        return Err(Reply::error("Permission denied", 403));
    }
    if let Some(scope) = caller.scope.as_ref()
        && !scope.registry_push
    {
        return Err(Reply::error(
            "Credential lacks registry.push scope for catalog publishing",
            403,
        ));
    }
    crate::identity::check_org_sso_policy(
        db,
        org_id,
        org_slug,
        caller,
        caller.session_key.as_deref(),
    )?;
    if caller.sa_principal.is_none() && member_role(db, org_id, caller.uid).is_none() {
        return Err(Reply::error("Not an active member of this organization", 403));
    }
    if !crate::iam::actor_has_org_access(db, org_id, org_slug, caller) {
        return Err(Reply::error("Not an active member of this organization", 403));
    }
    let is_owner = caller.sa_principal.is_none()
        && member_role(db, org_id, caller.uid) == Some(OrgRole::Owner)
        && crate::iam::require_iam(db, org_id, org_slug, org_id, caller, "org.owners.manage", false)
            .is_ok();
    let has_push =
        crate::iam::require_iam(db, org_id, org_slug, org_id, caller, "registry.push", false)
            .is_ok();
    if !is_owner && !has_push {
        return Err(Reply::error(
            "Requires organization owner or registry.push publish IAM permission",
            403,
        ));
    }
    Ok(())
}

fn load_and_check_org_publisher_key(
    db: &Db,
    owner_id: &str,
    publisher_key_id: &str,
    key_epoch: u32,
    require_fresh_rotation: bool,
) -> std::result::Result<(Vec<u8>, Vec<u8>), Reply> {
    let Some(pk_row) = lookup_publisher_key(db, owner_id, publisher_key_id) else {
        return Err(Reply::error(
            "Publisher key not found in owning workspace/organization",
            403,
        ));
    };
    if pk_row.status != "active" || pk_row.revoked_at.is_some() {
        return Err(Reply::error("Publisher key is revoked or inactive", 403));
    }
    if require_fresh_rotation && pk_row.rotation_required {
        return Err(Reply::error(
            "Publisher key requires rotation before publishing new artifacts",
            409,
        ));
    }
    if pk_row.key_version != key_epoch {
        return Err(Reply::error(
            "key_epoch does not match active publisher key version",
            409,
        ));
    }
    let ml_dsa_pk = decode_b64url_exact_vec(
        &pk_row.ml_dsa_87_pk_b64,
        pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN,
        "publisher_keys.ml_dsa_87_pk_b64",
    )
    .map_err(|_| Reply::error("Stored ML-DSA-87 publisher key is corrupt", 500))?;
    let slh_dsa_pk = decode_b64url_exact_vec(
        &pk_row.slh_dsa_sha2_256s_pk_b64,
        pqc_verify::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
        "publisher_keys.slh_dsa_sha2_256s_pk_b64",
    )
    .map_err(|_| Reply::error("Stored SLH-DSA-SHA2-256s publisher key is corrupt", 500))?;
    if pqc_verify::key_id_hex(ALG_ML_DSA_87, &ml_dsa_pk) != pk_row.dsa_kid_hex
        || pqc_verify::key_id_hex(ALG_SLH_DSA_SHA2_256S, &slh_dsa_pk) != pk_row.slh_kid_hex
    {
        return Err(Reply::error(
            "Stored publisher key KID parity check failed",
            500,
        ));
    }
    Ok((ml_dsa_pk, slh_dsa_pk))
}

fn verify_catalog_dual_signatures(
    manifest: &CatalogDdiManifestV4,
    manifest_json: &[u8],
    ml_dsa_pk: &[u8],
    slh_dsa_pk: &[u8],
    mldsa_sig_b64: &str,
    slh_sig_b64: &str,
) -> std::result::Result<(), Reply> {
    if mldsa_sig_b64.is_empty() || slh_sig_b64.is_empty() {
        return Err(Reply::error(
            "Both ML-DSA-87 and SLH-DSA-SHA2-256s signatures are required",
            403,
        ));
    }
    let mldsa_sig = decode_b64url_exact_vec(
        mldsa_sig_b64,
        pqc_verify::ML_DSA_87_SIGNATURE_LEN,
        "mldsa_sig_b64",
    )
    .map_err(|e| Reply::error(&e, 403))?;
    let slh_sig = decode_b64url_exact_vec(
        slh_sig_b64,
        pqc_verify::SLH_DSA_SHA2_256S_SIGNATURE_LEN,
        "slh_sig_b64",
    )
    .map_err(|e| Reply::error(&e, 403))?;
    let transcript = catalog_ddi_v4_transcript(manifest, manifest_json);
    if !pqc_verify::verify_ml_dsa_87(
        SIGNING_DOMAIN_CATALOG_DDI_V4,
        &transcript,
        ml_dsa_pk,
        &mldsa_sig,
    ) {
        return Err(Reply::error(
            "Invalid ML-DSA-87 signature over CatalogDdiManifestV4 transcript",
            403,
        ));
    }
    if !pqc_verify::verify_slh_dsa_sha2_256s(
        SIGNING_DOMAIN_CATALOG_DDI_V4,
        &transcript,
        slh_dsa_pk,
        &slh_sig,
    ) {
        return Err(Reply::error(
            "Invalid SLH-DSA-SHA2-256s signature over CatalogDdiManifestV4 transcript",
            403,
        ));
    }
    Ok(())
}

fn load_catalog_row_by_id(db: &Db, id: &str) -> Option<CatalogRow> {
    if !has_sqlite_table(db, "catalog_ddis") {
        return None;
    }
    db.rows::<CatalogRow>(
        "SELECT id, slug, version, kind, scope, publisher_org_id, publisher_key_id, key_epoch, \
                tenant, volume_id, oci_ref, root_digest_sha384, manifest_json, manifest_sha384, \
                mldsa_sig_b64, slh_sig_b64, delegation_id, delegation_json, encryption_mode, \
                created_by, created_at, revoked_at, release_seq \
         FROM catalog_ddis WHERE id = ? LIMIT 1",
        vec![text(id)],
    )
    .pop()
}

fn merge_optional_field(
    outer: Option<&str>,
    inner: Option<&str>,
    name: &str,
) -> std::result::Result<Option<String>, Reply> {
    match (outer, inner) {
        (Some(o), Some(i)) if o != i => Err(Reply::error(
            &format!("manifest_json {name} does not match request {name}"),
            400,
        )),
        (Some(o), _) => Ok(Some(o.to_owned())),
        (None, Some(i)) => Ok(Some(i.to_owned())),
        (None, None) => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Direct DB Handlers: Catalog DDIs
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) fn list_catalog_db(
    db: &Db,
    caller: &ApiCaller,
    scope_filter: Option<&str>,
    kind_filter: Option<&str>,
    org_filter: Option<&str>,
    include_revoked: bool,
) -> Reply {
    list_catalog_db_with_feed(
        db,
        caller,
        scope_filter,
        kind_filter,
        org_filter,
        include_revoked,
        None,
        Some(DEFAULT_OFFLINE_METADATA_TTL_SECS),
        auth::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn list_catalog_db_with_feed(
    db: &Db,
    caller: &ApiCaller,
    scope_filter: Option<&str>,
    kind_filter: Option<&str>,
    org_filter: Option<&str>,
    include_revoked: bool,
    pinned_trust_sha384: Option<&str>,
    metadata_ttl_secs: Option<u64>,
    now: u64,
) -> Reply {
    if is_guest_id(caller.uid) {
        return Reply::error("Sign in to Cloud to browse the DDI catalog", 403);
    }
    let feed = match build_catalog_feed_envelope(db, pinned_trust_sha384, metadata_ttl_secs, now) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let parsed_scope = match scope_filter.filter(|s| !s.is_empty()) {
        Some(raw) => match CatalogScope::parse(raw) {
            Some(s) => Some(s),
            None => {
                return Reply::error(
                    "Invalid catalog scope filter (allowed: official_public, private, org)",
                    400,
                );
            }
        },
        None => None,
    };
    let parsed_kind = match kind_filter.filter(|s| !s.is_empty()) {
        Some(raw) => match DdiKind::parse(raw) {
            Some(k) => Some(k),
            None => {
                return Reply::error(
                    "Invalid DDI kind filter (allowed: rootfs, boot, sysext, confext, home)",
                    400,
                );
            }
        },
        None => None,
    };
    let mut allowed_org_ids: Vec<String> = Vec::new();
    let mut include_official = false;

    if let Some(org_slug) = org_filter.filter(|s| !s.is_empty()) {
        if !valid_slug(org_slug) {
            return Reply::error("Invalid org filter slug", 400);
        }
        if parsed_scope == Some(CatalogScope::OfficialPublic) {
            return Reply::ok(json!({ "items": [], "feed": feed }));
        }
        let Some(org_view) = get_org_view_by_slug(db, org_slug) else {
            // Return empty rather than 404 to prevent org existence probing via query filter.
            return Reply::ok(json!({ "items": [], "feed": feed }));
        };
        if org_view.is_personal {
            if parsed_scope != Some(CatalogScope::Org)
                && can_read_personal_catalog(db, caller, &org_view.org.id)
            {
                allowed_org_ids.push(org_view.org.id);
            }
        } else if parsed_scope != Some(CatalogScope::Private)
            && can_read_org_catalog(db, caller, &org_view.org.id)
        {
            allowed_org_ids.push(org_view.org.id);
        }
    } else {
        if parsed_scope.is_none() || parsed_scope == Some(CatalogScope::OfficialPublic) {
            include_official = true;
        }
        if parsed_scope.is_none() || parsed_scope == Some(CatalogScope::Private) {
            let p_org = personal_org_id(caller.uid);
            if can_read_personal_catalog(db, caller, &p_org) {
                allowed_org_ids.push(p_org);
            }
        }
        if parsed_scope.is_none() || parsed_scope == Some(CatalogScope::Org) {
            for view in list_user_org_views(db, caller) {
                if !view.is_personal && can_read_org_catalog(db, caller, &view.org.id) {
                    allowed_org_ids.push(view.org.id);
                }
            }
        }
    }

    if !include_official && allowed_org_ids.is_empty() {
        return Reply::ok(json!({ "items": [], "feed": feed }));
    }
    if !has_sqlite_table(db, "catalog_ddis") {
        return Reply::ok(json!({ "items": [], "feed": feed }));
    }

    let mut owner_clauses = Vec::new();
    let mut args = Vec::new();
    if include_official {
        owner_clauses.push("(scope = 'official_public' AND publisher_org_id = ?)".to_owned());
        args.push(text(OFFICIAL_PUBLISHER_ORG_ID));
    }
    if !allowed_org_ids.is_empty() {
        let placeholders = vec!["?"; allowed_org_ids.len()].join(", ");
        owner_clauses.push(format!(
            "(scope IN ('private', 'org') AND publisher_org_id IN ({placeholders}))"
        ));
        for oid in allowed_org_ids {
            args.push(text(&oid));
        }
    }
    let mut sql = format!(
        "SELECT id, slug, version, kind, scope, publisher_org_id, publisher_key_id, key_epoch, \
                tenant, volume_id, oci_ref, root_digest_sha384, manifest_json, manifest_sha384, \
                mldsa_sig_b64, slh_sig_b64, delegation_id, delegation_json, encryption_mode, \
                created_by, created_at, revoked_at, release_seq \
         FROM catalog_ddis WHERE ({})",
        owner_clauses.join(" OR ")
    );
    if let Some(scope) = parsed_scope {
        sql.push_str(" AND scope = ?");
        args.push(text(scope.as_str()));
    }
    if let Some(kind) = parsed_kind {
        sql.push_str(" AND kind = ?");
        args.push(text(kind.as_str()));
    }
    if !include_revoked {
        sql.push_str(" AND revoked_at IS NULL");
    }
    sql.push_str(" ORDER BY created_at DESC, id ASC LIMIT ?");
    args.push(int(MAX_LIST_CATALOG_ROWS as u64));

    let rows = db.rows::<CatalogRow>(&sql, args);
    // Defense-in-depth per-row authorization filter.
    let items: Vec<Value> = rows
        .iter()
        .filter(|r| can_read_catalog_row(db, caller, r))
        .map(hydrate_catalog_item)
        .collect();
    Reply::ok(json!({ "items": items, "feed": feed }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn list_org_catalog_db_with_feed(
    db: &Db,
    caller: &ApiCaller,
    org_slug: &str,
    kind_filter: Option<&str>,
    include_revoked: bool,
    pinned_trust_sha384: Option<&str>,
    metadata_ttl_secs: Option<u64>,
    now: u64,
) -> Reply {
    if is_guest_id(caller.uid) {
        return Reply::error("Sign in to Cloud to browse the DDI catalog", 403);
    }
    if metadata_ttl_secs.is_none() {
        return Reply::error(
            "Catalog feed disabled: invalid OFFLINE_METADATA_TTL_SECS configuration",
            503,
        );
    }
    let Some(org_view) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    let scope_str = if org_view.is_personal {
        if !can_read_personal_catalog(db, caller, &org_view.org.id) {
            return Reply::error("Permission denied", 403);
        }
        CatalogScope::Private.as_str()
    } else {
        if let Err(r) = crate::identity::check_org_sso_policy(
            db,
            &org_view.org.id,
            &org_view.org.slug,
            caller,
            caller.session_key.as_deref(),
        ) {
            return r;
        }
        if !can_read_org_catalog(db, caller, &org_view.org.id) {
            return Reply::error("Permission denied", 403);
        }
        CatalogScope::Org.as_str()
    };
    list_catalog_db_with_feed(
        db,
        caller,
        Some(scope_str),
        kind_filter,
        Some(org_slug),
        include_revoked,
        pinned_trust_sha384,
        metadata_ttl_secs,
        now,
    )
}

pub(crate) fn get_catalog_db(db: &Db, caller: &ApiCaller, catalog_id: &str) -> Reply {
    if is_guest_id(caller.uid) {
        return Reply::error("Sign in to Cloud to view catalog entries", 403);
    }
    if !valid_catalog_id(catalog_id) {
        return Reply::error("Invalid catalog entry ID", 400);
    }
    let Some(row) = load_catalog_row_by_id(db, catalog_id) else {
        return Reply::error("Catalog entry not found", 404);
    };
    if !can_read_catalog_row(db, caller, &row) {
        // Return 404 (never 403) so invisible private/org IDs never leak existence.
        return Reply::error("Catalog entry not found", 404);
    }
    Reply::ok(json!({ "item": hydrate_catalog_item(&row) }))
}

enum PublishCatalogStep {
    VerifyBacking(crate::storage_do::CatalogVerifyBackingRequest),
    Done(Reply),
}

pub(crate) fn publish_catalog_ddi_db(
    db: &mut Db,
    caller: &ApiCaller,
    route_org_slug: Option<&str>,
    body: PublishCatalogDdiReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Reply {
    match publish_catalog_ddi_inner(db, caller, route_org_slug, body, pinned_trust_sha384, now, false)
    {
        PublishCatalogStep::Done(r) => r,
        PublishCatalogStep::VerifyBacking(_) => unreachable!(),
    }
}

fn prepare_catalog_publish_backing_check_db(
    db: &mut Db,
    caller: &ApiCaller,
    route_org_slug: Option<&str>,
    body: PublishCatalogDdiReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> std::result::Result<crate::storage_do::CatalogVerifyBackingRequest, Reply> {
    match publish_catalog_ddi_inner(db, caller, route_org_slug, body, pinned_trust_sha384, now, true)
    {
        PublishCatalogStep::VerifyBacking(req) => Ok(req),
        PublishCatalogStep::Done(r) => Err(r),
    }
}

fn publish_catalog_ddi_inner(
    db: &mut Db,
    caller: &ApiCaller,
    route_org_slug: Option<&str>,
    body: PublishCatalogDdiReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
    dry_run: bool,
) -> PublishCatalogStep {
    let mut backing_out: Option<crate::storage_do::CatalogVerifyBackingRequest> = None;
    let reply = publish_catalog_ddi_impl(
        db,
        caller,
        route_org_slug,
        body,
        pinned_trust_sha384,
        now,
        dry_run.then_some(&mut backing_out),
    );
    if let Some(req) = backing_out {
        PublishCatalogStep::VerifyBacking(req)
    } else {
        PublishCatalogStep::Done(reply)
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_catalog_ddi_impl(
    db: &mut Db,
    caller: &ApiCaller,
    route_org_slug: Option<&str>,
    body: PublishCatalogDdiReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
    dry_run_out: Option<&mut Option<crate::storage_do::CatalogVerifyBackingRequest>>,
) -> Reply {
    if is_guest_id(caller.uid) || caller.machine_credential() {
        return Reply::error("Permission denied", 403);
    }
    if caller.forced_ro() || caller.has_narrow_resource_pin() {
        return Reply::error(
            "Credential scope does not permit publishing catalog artifacts",
            403,
        );
    }
    // Reject any scope outside `official_public | private | org` (including `"public"`,
    // `"community"`, etc.) with HTTP 403.
    let Some(scope) = CatalogScope::parse(&body.scope) else {
        return Reply::error("3rd-party public images are not permitted", 403);
    };
    if let (Some(r_org), Some(b_org)) = (route_org_slug, body.org.as_deref())
        && r_org != b_org
    {
        return Reply::error("Organization slug mismatch between URL path and body", 400);
    }
    if route_org_slug.is_some() && scope == CatalogScope::OfficialPublic {
        return Reply::error(
            "official_public DDIs must be published via POST /api/cloud/catalog by root",
            403,
        );
    }
    let Some(kind) = DdiKind::parse(&body.kind) else {
        return Reply::error(
            "Invalid DDI kind (allowed: rootfs, boot, sysext, confext, home)",
            400,
        );
    };
    if !valid_ddi_slug(&body.slug) {
        return Reply::error(
            "Invalid DDI slug (1-64 lowercase alphanumeric and hyphens)",
            400,
        );
    }
    if !valid_ddi_version(&body.version) {
        return Reply::error("Invalid DDI version", 400);
    }
    if !valid_publisher_key_id(&body.publisher_key_id) {
        return Reply::error("Invalid publisher_key_id", 400);
    }
    if body.key_epoch == 0 {
        return Reply::error("key_epoch must be >= 1", 400);
    }
    if !is_lower_hex_96(&body.root_digest_sha384) {
        return Reply::error(
            "root_digest_sha384 must be 96 lowercase hex characters",
            400,
        );
    }
    if body.manifest_json.is_empty() {
        return Reply::error("manifest_json must not be empty", 400);
    }
    if body.manifest_json.len() > MAX_MANIFEST_JSON_BYTES {
        return Reply::error("manifest_json exceeds maximum size", 413);
    }
    let manifest: CatalogDdiManifestV4 = match os_image::parse(body.manifest_json.as_bytes()) {
        Ok(m) => m,
        Err(_) => {
            return Reply::error(
                "Invalid, unknown-field, or duplicate-key CatalogDdiManifestV4 JSON",
                400,
            );
        }
    };
    if CatalogScope::parse(&manifest.scope).is_none() {
        return Reply::error("3rd-party public images are not permitted", 403);
    }
    if manifest.schema_version != SCHEMA_VERSION_V4 {
        return Reply::error(
            "Unsupported manifest schema_version (v4 dual-signature required; single-sig v3 rejected)",
            403,
        );
    }
    if manifest.publisher != body.publisher
        || manifest.scope != body.scope
        || manifest.kind != kind
        || manifest.slug != body.slug
        || manifest.version != body.version
        || manifest.publisher_key_id != body.publisher_key_id
        || manifest.key_epoch != body.key_epoch
        || manifest.root_digest_sha384 != body.root_digest_sha384
    {
        return Reply::error(
            "manifest_json fields do not match outer publish request fields",
            400,
        );
    }
    if let Some(desc) = manifest.description.as_deref()
        && !valid_description(desc)
    {
        return Reply::error("Invalid manifest description", 400);
    }
    if let Some(arch) = manifest.architecture.as_deref()
        && !valid_architecture(arch)
    {
        return Reply::error("Invalid manifest architecture", 400);
    }

    let expected_enc = scope.expected_encryption_mode();
    let requested_enc = match merge_optional_field(
        body.encryption_mode.as_deref(),
        manifest.encryption_mode.as_deref(),
        "encryption_mode",
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Some(enc) = requested_enc.as_deref()
        && enc != expected_enc
    {
        return match scope {
            CatalogScope::OfficialPublic => Reply::error(
                "official_public DDIs must use encryption_mode 'public_unencrypted'",
                400,
            ),
            CatalogScope::Private | CatalogScope::Org => Reply::error(
                "Private and org DDIs require Wave E ZK encryption ('encrypted')",
                403,
            ),
        };
    }

    // Phase 3 R3 B4: Never accept an unsigned outer `oci_ref` omitted from the signed manifest.
    if let Some(outer_ref) = body.oci_ref.as_deref()
        && manifest.oci_ref.as_deref() != Some(outer_ref)
    {
        return Reply::error(
            "manifest_json oci_ref must match request oci_ref (unsigned outer oci_ref rejected)",
            400,
        );
    }
    let oci_ref = manifest.oci_ref.clone();
    // Phase 3 R3 H11: Reject tag-only `oci_ref`; require digest-pinned `<repo>@sha256:<64hex>`.
    if let Some(r) = oci_ref.as_deref()
        && parse_digest_pinned_oci_ref(r).is_none()
    {
        return Reply::error(
            "oci_ref must be digest-pinned (<repo>@sha256:<64 lowercase hex>)",
            400,
        );
    }
    let tenant = match merge_optional_field(
        body.tenant.as_deref(),
        manifest.tenant.as_deref(),
        "tenant",
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let volume_id = match merge_optional_field(
        body.volume_id.as_deref(),
        manifest.volume_id.as_deref(),
        "volume_id",
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if tenant.is_some() != volume_id.is_some() {
        return Reply::error(
            "tenant and volume_id must both be specified or both omitted",
            400,
        );
    }
    if let (Some(t), Some(v)) = (tenant.as_deref(), volume_id.as_deref())
        && (!valid_tenant_name(t) || !valid_volume_id(v))
    {
        return Reply::error("Invalid tenant or volume_id", 400);
    }
    // Phase 3 R4 H6: Require at least one verifiable backing locator so immutable catalog
    // versions cannot be permanently reserved without a volume or digest-pinned OCI reference.
    if volume_id.is_none() && oci_ref.is_none() {
        return Reply::error(
            "Catalog entry must specify either (tenant, volume_id) or a digest-pinned oci_ref",
            400,
        );
    }

    let (
        publisher_org_id,
        id_org_seg,
        expected_tenant,
        ml_dsa_pk,
        slh_dsa_pk,
        delegation_id,
        delegation_json,
    ) = match scope {
        CatalogScope::OfficialPublic => {
            if !can_publish_official_public(db, caller) {
                return Reply::error(
                    "Only root may publish official_public catalog DDIs (3rd-party public images are not permitted)",
                    403,
                );
            }
            if body.publisher != "root" {
                return Reply::error(
                    "official_public DDI publisher must be 'root'",
                    403,
                );
            }
            let (del_row, dsa_pk, slh_pk, min_release_seq) =
                match resolve_verified_official_delegation_with_min_seq(
                    db,
                    pinned_trust_sha384,
                    body.delegation_id.as_deref(),
                    &body.publisher_key_id,
                    body.key_epoch,
                    now,
                ) {
                    Ok(v) => v,
                    Err(r) => return r,
                };
            if min_release_seq > 0 {
                let Some(seq) = manifest.release_seq else {
                    return Reply::error(
                        &format!(
                            "official_public manifest missing required release_seq (min_release_seq floor is {min_release_seq})"
                        ),
                        403,
                    );
                };
                if seq < min_release_seq {
                    return Reply::error(
                        &format!(
                            "official_public manifest release_seq {seq} is below active trust min_release_seq floor {min_release_seq}"
                        ),
                        403,
                    );
                }
            }
            (
                OFFICIAL_PUBLISHER_ORG_ID.to_owned(),
                OFFICIAL_ID_SEGMENT.to_owned(),
                org_tenant_name(&personal_org_slug(0)),
                dsa_pk,
                slh_pk,
                Some(del_row.delegation_id),
                Some(del_row.delegation_json),
            )
        }
        CatalogScope::Private => {
            if body.delegation_id.is_some() {
                return Reply::error(
                    "Cold-root delegation is restricted to official_public scope",
                    403,
                );
            }
            if caller.sa_principal.is_some() {
                return Reply::error(
                    "Service accounts cannot publish to a human personal workspace",
                    403,
                );
            }
            let p_slug = personal_org_slug(caller.uid);
            let p_org_id = personal_org_id(caller.uid);
            if let Some(req_org) = route_org_slug.or(body.org.as_deref())
                && req_org != p_slug
            {
                return Reply::error(
                    "Private DDIs may only be published to caller's own personal workspace",
                    403,
                );
            }
            if body.publisher != p_org_id {
                return Reply::error(
                    "Private DDI publisher must match caller's personal workspace ID",
                    403,
                );
            }
            let Some(org_view) = get_org_view_by_id(db, &p_org_id) else {
                return Reply::error("Personal workspace not found", 404);
            };
            if !org_view.is_personal || org_view.owner_uid != Some(caller.uid) {
                return Reply::error("Permission denied", 403);
            }
            if is_org_deleting(db, &p_org_id) {
                return Reply::error("Personal workspace is being deleted", 409);
            }
            if !caller.allows_org(db, &p_org_id) {
                return Reply::error("Permission denied", 403);
            }
            if let Some(sc) = caller.scope.as_ref()
                && !sc.registry_push
            {
                return Reply::error(
                    "Credential lacks registry.push scope for catalog publishing",
                    403,
                );
            }
            let (dsa_pk, slh_pk) = match load_and_check_org_publisher_key(
                db,
                &p_org_id,
                &body.publisher_key_id,
                body.key_epoch,
                true,
            ) {
                Ok(v) => v,
                Err(r) => return r,
            };
            (
                p_org_id,
                p_slug.clone(),
                org_tenant_name(&p_slug),
                dsa_pk,
                slh_pk,
                None,
                None,
            )
        }
        CatalogScope::Org => {
            if body.delegation_id.is_some() {
                return Reply::error(
                    "Cold-root delegation is restricted to official_public scope",
                    403,
                );
            }
            let target_slug = match route_org_slug.or(body.org.as_deref()) {
                Some(s) => s,
                None => match body.publisher.strip_prefix("org:") {
                    Some(s) => s,
                    None => {
                        return Reply::error(
                            "Org DDI publisher must use canonical 'org:<slug>' format",
                            400,
                        );
                    }
                },
            };
            if !valid_slug(target_slug) {
                return Reply::error("Invalid organization slug", 400);
            }
            let Some(org_view) = get_org_view_by_slug(db, target_slug) else {
                return Reply::error("Organization not found", 404);
            };
            if org_view.is_personal {
                return Reply::error(
                    "Use scope 'private' when publishing to a personal workspace",
                    400,
                );
            }
            if is_org_deleting(db, &org_view.org.id) {
                return Reply::error("Organization is being deleted", 409);
            }
            if body.publisher != org_view.org.id {
                return Reply::error(
                    "Org DDI publisher must match target organization ID",
                    403,
                );
            }
            if let Err(r) =
                require_org_publish_iam(db, caller, &org_view.org.id, &org_view.org.slug)
            {
                return r;
            }
            let (dsa_pk, slh_pk) = match load_and_check_org_publisher_key(
                db,
                &org_view.org.id,
                &body.publisher_key_id,
                body.key_epoch,
                true,
            ) {
                Ok(v) => v,
                Err(r) => return r,
            };
            (
                org_view.org.id,
                org_view.org.slug.clone(),
                org_tenant_name(&org_view.org.slug),
                dsa_pk,
                slh_pk,
                None,
                None,
            )
        }
    };

    // Phase 3 R5 (R4-M4): When publishing an OCI locator with a scoped credential, enforce that
    // `scope.registry_repos` explicitly permits pushing to the parsed repository (not just the
    // coarse `registry_push` boolean).
    if let Some(ref raw_oci) = oci_ref
        && let Some((_, oci_repo, _)) = split_digest_pinned_oci_ref(raw_oci)
        && let Some(sc) = caller.scope.as_ref()
        && !sc.allows_registry(&oci_repo, true)
    {
        return Reply::error(
            "Credential registry_repos scope does not permit publishing this OCI repository",
            403,
        );
    }

    // Prevent cross-tenant or private-sysroot volume hijacking.
    if let (Some(t), Some(v)) = (tenant.as_deref(), volume_id.as_deref()) {
        if let Some(sc) = caller.scope.as_ref()
            && !sc.allows_volume(v, false)
        {
            return Reply::error(
                "Credential volume scope does not permit publishing this volume",
                403,
            );
        }
        if t != expected_tenant {
            return Reply::error(
                "Catalog volume tenant must belong to the publishing organization",
                403,
            );
        }
        if scope == CatalogScope::OfficialPublic {
            let collides_non_official_sr = !db
                .rows::<Value>(
                    "SELECT 1 FROM sysroots WHERE tenant = ? AND volume_id = ? LIMIT 1",
                    vec![text(t), text(v)],
                )
                .is_empty();
            if collides_non_official_sr {
                return Reply {
                    status: 409,
                    body: json!({
                        "error": "catalog_backing_volume_aliased",
                        "message": "official_public volume_id must not alias an existing sysroot volume",
                    }),
                    cookie: None,
                    commit: false,
                };
            }
            let collides_private_cat = !db
                .rows::<Value>(
                    "SELECT 1 FROM catalog_ddis \
                     WHERE tenant = ? AND volume_id = ? AND scope != 'official_public' LIMIT 1",
                    vec![text(t), text(v)],
                )
                .is_empty();
            if collides_private_cat {
                return Reply {
                    status: 409,
                    body: json!({
                        "error": "catalog_backing_volume_aliased",
                        "message": "official_public volume_id conflicts with a private/org catalog entry",
                    }),
                    cookie: None,
                    commit: false,
                };
            }
            if has_sqlite_table(db, "catalog_official_staging") {
                #[derive(Deserialize)]
                struct StagedRootRow {
                    delegation_id: String,
                    expected_root_sha384: Option<String>,
                }
                // Phase 3 R6 (R5-H8): Enforce staged `expected_root_sha384` and `delegation_id`
                // on ANY unconsumed staging row (whether still active OR already expired!) so
                // letting a staging row expire can never drop root/delegation binding on publish.
                if let Some(staged) = db
                    .rows::<StagedRootRow>(
                        "SELECT delegation_id, expected_root_sha384 FROM catalog_official_staging \
                         WHERE tenant = ? AND volume_id = ? AND consumed_at_ms IS NULL LIMIT 1",
                        vec![text(t), text(v)],
                    )
                    .pop()
                {
                    let root_matches = staged
                        .expected_root_sha384
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .is_some_and(|exp_root| {
                            ct_eq_bytes(exp_root.as_bytes(), body.root_digest_sha384.as_bytes())
                        });
                    if !root_matches {
                        return Reply {
                            status: 409,
                            body: json!({
                                "error": "catalog_root_digest_mismatch",
                                "message": "Catalog root_digest_sha384 does not match staged official_public expected_root_sha384",
                            }),
                            cookie: None,
                            commit: false,
                        };
                    }
                    if delegation_id.as_deref() != Some(staged.delegation_id.as_str()) {
                        return Reply {
                            status: 409,
                            body: json!({
                                "error": "catalog_staging_delegation_mismatch",
                                "message": "Catalog publish delegation_id does not match staged official_public delegation_id",
                            }),
                            cookie: None,
                            commit: false,
                        };
                    }
                }
            }
        } else {
            let collides_official_cat = !db
                .rows::<Value>(
                    "SELECT 1 FROM catalog_ddis \
                     WHERE tenant = ? AND volume_id = ? AND scope = 'official_public' LIMIT 1",
                    vec![text(t), text(v)],
                )
                .is_empty();
            if collides_official_cat {
                return Reply {
                    status: 409,
                    body: json!({
                        "error": "catalog_backing_volume_aliased",
                        "message": "Private/org volume_id conflicts with an official_public catalog entry",
                    }),
                    cookie: None,
                    commit: false,
                };
            }
        }
    }

    // Verify BOTH ML-DSA-87 AND SLH-DSA-SHA2-256s signatures over the exact canonical v4 transcript.
    if let Err(r) = verify_catalog_dual_signatures(
        &manifest,
        body.manifest_json.as_bytes(),
        &ml_dsa_pk,
        &slh_dsa_pk,
        &body.mldsa_sig_b64,
        &body.slh_sig_b64,
    ) {
        return r;
    }

    let id = canonical_catalog_id(&id_org_seg, &body.slug, &body.version);
    // Reject duplicates (including soft-revoked versions) — published artifact versions are immutable.
    let exists = !db
        .rows::<Value>(
            "SELECT 1 FROM catalog_ddis \
             WHERE id = ? OR (publisher_org_id = ? AND slug = ? AND version = ?) LIMIT 1",
            vec![
                text(&id),
                text(&publisher_org_id),
                text(&body.slug),
                text(&body.version),
            ],
        )
        .is_empty();
    if exists {
        return Reply::error(
            "Catalog DDI version already exists and cannot be overwritten",
            409,
        );
    }

    if let Some(slot) = dry_run_out {
        let (oci_repo, oci_digest) = match oci_ref.as_deref().and_then(split_digest_pinned_oci_ref)
        {
            Some((_, r, d)) => (Some(r), Some(d)),
            None => (None, None),
        };
        *slot = Some(crate::storage_do::CatalogVerifyBackingRequest {
            tenant: expected_tenant,
            volume_id,
            repo: oci_repo,
            digest: oci_digest,
            expected_root_sha384: body.root_digest_sha384,
            allow_public_unencrypted: scope == CatalogScope::OfficialPublic,
        });
        return Reply::ok(json!({ "verified": true }));
    }

    let manifest_sha384 = sha384_hex(body.manifest_json.as_bytes());
    db.run(
        "INSERT INTO catalog_ddis(\
            id, slug, version, kind, scope, publisher_org_id, publisher_key_id, key_epoch, \
            tenant, volume_id, oci_ref, root_digest_sha384, manifest_json, manifest_sha384, \
            mldsa_sig_b64, slh_sig_b64, delegation_id, delegation_json, encryption_mode, \
            created_by, created_at, revoked_at, release_seq\
         ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
        vec![
            text(&id),
            text(&body.slug),
            text(&body.version),
            text(kind.as_str()),
            text(scope.as_str()),
            text(&publisher_org_id),
            text(&body.publisher_key_id),
            int(body.key_epoch),
            tenant.as_deref().into(),
            volume_id.as_deref().into(),
            oci_ref.as_deref().into(),
            text(&body.root_digest_sha384),
            text(&body.manifest_json),
            text(&manifest_sha384),
            text(&body.mldsa_sig_b64),
            text(&body.slh_sig_b64),
            delegation_id.as_deref().into(),
            delegation_json.as_deref().into(),
            text(expected_enc),
            int(caller.uid),
            int(now),
            manifest.release_seq.map_or(SqlStorageValue::Null, int),
        ],
    );

    // Phase 3 R5/R6 (R4-H10 + R5-H8): Mark any temporary official_public staging authorization
    // consumed once the immutable `catalog_ddis` row is durably inserted, retaining `revision`
    // for anti-replay against older signed staging requests.
    if scope == CatalogScope::OfficialPublic
        && let (Some(t), Some(v)) = (tenant.as_deref(), volume_id.as_deref())
        && has_sqlite_table(db, "catalog_official_staging")
    {
        db.run(
            "UPDATE catalog_official_staging \
             SET consumed_at_ms = ?, consumed_ddi_id = ? \
             WHERE tenant = ? AND volume_id = ? AND consumed_at_ms IS NULL",
            vec![
                int(now.saturating_mul(1000)),
                text(&id),
                text(t),
                text(v),
            ],
        );
    }

    audit_event(
        db,
        &publisher_org_id,
        caller,
        "catalog.ddi.publish",
        &id,
        "allow",
        &format!(
            "scope={} kind={} key={} epoch={}",
            scope.as_str(),
            kind.as_str(),
            body.publisher_key_id,
            body.key_epoch
        ),
    );

    let row = CatalogRow {
        id,
        slug: body.slug,
        version: body.version,
        kind: kind.as_str().to_owned(),
        scope: scope.as_str().to_owned(),
        publisher_org_id,
        publisher_key_id: body.publisher_key_id,
        key_epoch: body.key_epoch,
        tenant,
        volume_id,
        oci_ref,
        root_digest_sha384: body.root_digest_sha384,
        manifest_json: body.manifest_json,
        manifest_sha384,
        mldsa_sig_b64: body.mldsa_sig_b64,
        slh_sig_b64: body.slh_sig_b64,
        delegation_id,
        delegation_json,
        encryption_mode: expected_enc.to_owned(),
        created_by: caller.uid,
        created_at: now,
        revoked_at: None,
        release_seq: manifest.release_seq,
    };
    let mut reply = Reply::ok(json!({ "item": hydrate_catalog_item(&row) }));
    reply.status = 201;
    reply
}

/// Phase 3 R4 H6: Verify publisher backing volume head/encryption-mode and/or OCI snapshot
/// manifest/config/`NodePack` root + canonical `org.os.cowfs.encryption_mode` against `STORAGE` DO
/// before inserting an immutable `catalog_ddis` row.
async fn storage_verify_catalog_backing(
    env: &Env,
    cmd: crate::storage_do::CatalogVerifyBackingRequest,
) -> std::result::Result<(), Reply> {
    let headers = Headers::new();
    headers
        .set("Content-Type", "application/json")
        .map_err(|_| Reply::error("Failed to build backing verification request", 500))?;
    let body = serde_json::to_string(&cmd)
        .map_err(|_| Reply::error("Failed to serialize backing verification request", 500))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(body.into()));
    let req = Request::new_with_init("https://storage/internal/catalog-verify-backing", &init)
        .map_err(|_| Reply::error("Failed to construct backing verification request", 500))?;
    let mut resp = env
        .durable_object("STORAGE")
        .map_err(|_| Reply::error("Storage binding unavailable", 502))?
        .get_by_name(&format!("tenant:{}", cmd.tenant))
        .map_err(|_| Reply::error("Storage shard lookup failed", 502))?
        .fetch_with_request(req)
        .await
        .map_err(|_| Reply::error("Failed to verify catalog backing in storage", 502))?;
    if resp.status_code() != 200 {
        return Err(Reply::error(
            "Failed to verify catalog backing in storage",
            502,
        ));
    }
    let text = resp
        .text()
        .await
        .map_err(|_| Reply::error("Failed to read backing verification reply", 502))?;
    let parsed: crate::storage_do::CatalogVerifyBackingReply = serde_json::from_str(&text)
        .map_err(|_| Reply::error("Invalid backing verification reply from storage", 502))?;
    let conflict = |code: &str, msg: String| Reply {
        status: 409,
        body: json!({ "error": code, "message": msg }),
        cookie: None,
        commit: false,
    };
    match parsed.status.as_str() {
        "matched" => Ok(()),
        "not_found" => Err(conflict(
            "catalog_backing_not_materialized",
            parsed.message.unwrap_or_else(|| {
                "Catalog backing volume or OCI manifest is not materialized in publisher storage"
                    .into()
            }),
        )),
        "root_mismatch" => Err(conflict(
            "catalog_root_digest_mismatch",
            parsed.message.unwrap_or_else(|| {
                "Catalog backing root digest does not match signed root_digest_sha384".into()
            }),
        )),
        "encryption_mismatch" => Err(conflict(
            "catalog_backing_encryption_mismatch",
            parsed.message.unwrap_or_else(|| {
                "Catalog backing encryption mode does not match scope encryption_mode".into()
            }),
        )),
        "graph_limit" => Err(conflict(
            "catalog_backing_graph_limit_exceeded",
            parsed.message.unwrap_or_else(|| {
                "Catalog OCI manifest graph exceeds admission limits".into()
            }),
        )),
        _ => Err(Reply::error(
            "Unexpected backing verification response from storage",
            502,
        )),
    }
}

#[allow(clippy::too_many_arguments)]
async fn publish_catalog_ddi_http(
    env: &Env,
    state: &State,
    route_org_slug: Option<String>,
    body: PublishCatalogDdiReq,
    pin: Option<String>,
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
    expected_uid: Option<u32>,
) -> Result<Reply> {
    let check_req = {
        let route_pre = route_org_slug.clone();
        let body_pre = body.clone();
        let pin_pre = pin.clone();
        let pt_pre = proc_token.clone();
        let iid_pre = instance_id.clone();
        let key_pre = key.clone();
        let guest_pre = guest.clone();
        crate::db::transact(state, move |db| {
            let res = match resolve_api_caller_checked(
                db,
                pt_pre.as_deref(),
                iid_pre.as_deref(),
                key_pre.as_deref(),
                guest_pre.as_deref(),
                expected_uid,
            ) {
                Ok(Some(c)) => prepare_catalog_publish_backing_check_db(
                    db,
                    &c,
                    route_pre.as_deref(),
                    body_pre,
                    pin_pre.as_deref(),
                    auth::now(),
                ),
                Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                Err(r) => Err(r),
            };
            (res, false)
        })?
    };
    let check_req = match check_req {
        Ok(r) => r,
        Err(reply) => return Ok(reply),
    };
    if let Err(reply) = storage_verify_catalog_backing(env, check_req).await {
        return Ok(reply);
    }
    api::run(state, move |db| {
        let caller = match resolve_api_caller_checked(
            db,
            proc_token.as_deref(),
            instance_id.as_deref(),
            key.as_deref(),
            guest.as_deref(),
            expected_uid,
        ) {
            Ok(Some(c)) => c,
            Ok(None) => return Reply::error("Sign in to Cloud first", 401),
            Err(r) => return r,
        };
        publish_catalog_ddi_db(
            db,
            &caller,
            route_org_slug.as_deref(),
            body,
            pin.as_deref(),
            auth::now(),
        )
    })
}

pub(crate) fn revoke_catalog_ddi_db(
    db: &mut Db,
    caller: &ApiCaller,
    catalog_id: &str,
    now: u64,
) -> Reply {
    if is_guest_id(caller.uid) || caller.machine_credential() {
        return Reply::error("Permission denied", 403);
    }
    if !valid_catalog_id(catalog_id) {
        return Reply::error("Invalid catalog entry ID", 400);
    }
    let Some(row) = load_catalog_row_by_id(db, catalog_id) else {
        return Reply::error("Catalog entry not found", 404);
    };
    match CatalogScope::parse(&row.scope) {
        Some(CatalogScope::OfficialPublic) => {
            if !can_publish_official_public(db, caller) {
                return Reply::error(
                    "Only root may revoke official_public catalog entries",
                    403,
                );
            }
        }
        Some(CatalogScope::Private) => {
            if !can_read_personal_catalog(db, caller, &row.publisher_org_id) {
                return Reply::error("Catalog entry not found", 404);
            }
            if caller.forced_ro() || caller.has_narrow_resource_pin() {
                return Reply::error("Permission denied", 403);
            }
            if let Some(sc) = caller.scope.as_ref()
                && !sc.registry_push
            {
                return Reply::error("Permission denied", 403);
            }
        }
        Some(CatalogScope::Org) => {
            if !can_read_org_catalog(db, caller, &row.publisher_org_id) {
                return Reply::error("Catalog entry not found", 404);
            }
            if caller.forced_ro() || caller.has_narrow_resource_pin() {
                return Reply::error("Permission denied", 403);
            }
            if let Some(sc) = caller.scope.as_ref()
                && !sc.registry_push
            {
                return Reply::error("Permission denied", 403);
            }
            let Some(org_view) = get_org_view_by_id(db, &row.publisher_org_id) else {
                return Reply::error("Catalog entry not found", 404);
            };
            let is_owner = caller.sa_principal.is_none()
                && member_role(db, &org_view.org.id, caller.uid) == Some(OrgRole::Owner)
                && crate::iam::require_iam(
                    db,
                    &org_view.org.id,
                    &org_view.org.slug,
                    &org_view.org.id,
                    caller,
                    "org.owners.manage",
                    false,
                )
                .is_ok();
            let is_publisher_self = caller.sa_principal.is_none()
                && row.created_by == caller.uid
                && member_role(db, &org_view.org.id, caller.uid).is_some()
                && crate::iam::require_iam(
                    db,
                    &org_view.org.id,
                    &org_view.org.slug,
                    &org_view.org.id,
                    caller,
                    "registry.push",
                    false,
                )
                .is_ok();
            if !is_owner && !is_publisher_self {
                return Reply::error(
                    "Only an organization owner or the publishing member may revoke this catalog entry",
                    403,
                );
            }
        }
        None => return Reply::error("Catalog entry has unsupported scope", 403),
    }

    // M7: Enforce fine-grained `registry_repos` and `volumes`/`volumes_ro`/`ro_volume_ids`
    // scope pins on catalog revocation (matching `publish_catalog_ddi_impl`).
    if let Some(sc) = caller.scope.as_ref() {
        if let Some(ref raw_oci) = row.oci_ref
            && let Some((_, oci_repo, _)) = split_digest_pinned_oci_ref(raw_oci)
            && !sc.allows_registry(&oci_repo, true)
        {
            return Reply::error(
                "Credential registry_repos scope does not permit revoking this OCI repository",
                403,
            );
        }
        if let Some(ref vol_id) = row.volume_id
            && !sc.allows_volume(vol_id, true)
        {
            return Reply::error(
                "Credential volume scope does not permit revoking this volume-backed catalog entry",
                403,
            );
        }
    }

    if row.revoked_at.is_some() {
        return Reply::error("Catalog entry is already revoked", 409);
    }
    db.run(
        "UPDATE catalog_ddis SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        vec![int(now), text(&row.id)],
    );
    audit_event(
        db,
        &row.publisher_org_id,
        caller,
        "catalog.ddi.revoke",
        &row.id,
        "allow",
        &format!("scope={}", row.scope),
    );
    Reply::ok(json!({
        "revoked": row.id,
        "revoked_at": now,
    }))
}

fn err_publisher_key_not_pinned(msg: &str) -> Reply {
    Reply {
        status: 403,
        body: json!({
            "error": "publisher_key_not_pinned",
            "message": msg,
        }),
        cookie: None,
        commit: false,
    }
}

/// Phase 3 R2 H3: Require an active, non-revoked independent consumer pin in
/// `pinned_publisher_keys` scoped strictly to `target_org_id` (`scope_org_id = target_org_id`),
/// matching `subject_org_id == publisher_org_id`, `publisher_key_id`, BOTH dual key IDs
/// (`dsa_kid_hex`, `slh_kid_hex`), and raw dual public keys. Fails closed with HTTP `403`
/// `{ "error": "publisher_key_not_pinned" }`.
fn require_consumer_publisher_pin(
    db: &Db,
    target_org_id: &str,
    publisher_org_id: &str,
    publisher_key_id: &str,
    expected_ml_dsa_pk: &[u8],
    expected_slh_dsa_pk: &[u8],
) -> std::result::Result<(), Reply> {
    if !has_sqlite_table(db, "pinned_publisher_keys") {
        return Err(err_publisher_key_not_pinned(
            "Publisher key is not pinned in the consuming workspace/organization trust store",
        ));
    }
    #[derive(Deserialize)]
    struct ConsumerPinRow {
        scope_org_id: String,
        subject_org_id: String,
        publisher_key_id: String,
        ml_dsa_87_pk_b64: String,
        dsa_kid_hex: String,
        slh_dsa_sha2_256s_pk_b64: String,
        slh_kid_hex: String,
        revoked_at: Option<u64>,
    }
    let Some(pin) = db
        .rows::<ConsumerPinRow>(
            "SELECT scope_org_id, subject_org_id, publisher_key_id, ml_dsa_87_pk_b64, \
                    dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, revoked_at \
             FROM pinned_publisher_keys \
             WHERE scope_org_id = ? AND subject_org_id = ? AND publisher_key_id = ? \
               AND revoked_at IS NULL \
             LIMIT 1",
            vec![
                text(target_org_id),
                text(publisher_org_id),
                text(publisher_key_id),
            ],
        )
        .pop()
    else {
        return Err(err_publisher_key_not_pinned(
            "Publisher key is not actively pinned in the consuming workspace/organization trust store",
        ));
    };
    if pin.scope_org_id != target_org_id
        || pin.subject_org_id != publisher_org_id
        || pin.publisher_key_id != publisher_key_id
        || pin.revoked_at.is_some()
    {
        return Err(err_publisher_key_not_pinned(
            "Publisher key pin scope or revocation mismatch",
        ));
    }
    let Ok(pin_dsa_pk) = decode_b64url_exact_vec(
        &pin.ml_dsa_87_pk_b64,
        pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN,
        "pinned_publisher_keys.ml_dsa_87_pk_b64",
    ) else {
        return Err(err_publisher_key_not_pinned(
            "Pinned ML-DSA-87 publisher key is malformed",
        ));
    };
    let Ok(pin_slh_pk) = decode_b64url_exact_vec(
        &pin.slh_dsa_sha2_256s_pk_b64,
        pqc_verify::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN,
        "pinned_publisher_keys.slh_dsa_sha2_256s_pk_b64",
    ) else {
        return Err(err_publisher_key_not_pinned(
            "Pinned SLH-DSA-SHA2-256s publisher key is malformed",
        ));
    };
    let pin_dsa_kid = pqc_verify::key_id_hex(ALG_ML_DSA_87, &pin_dsa_pk);
    let pin_slh_kid = pqc_verify::key_id_hex(ALG_SLH_DSA_SHA2_256S, &pin_slh_pk);
    let expected_dsa_kid = pqc_verify::key_id_hex(ALG_ML_DSA_87, expected_ml_dsa_pk);
    let expected_slh_kid = pqc_verify::key_id_hex(ALG_SLH_DSA_SHA2_256S, expected_slh_dsa_pk);
    if !ct_eq_bytes(pin.dsa_kid_hex.as_bytes(), pin_dsa_kid.as_bytes())
        || !ct_eq_bytes(pin.slh_kid_hex.as_bytes(), pin_slh_kid.as_bytes())
        || !ct_eq_bytes(pin_dsa_kid.as_bytes(), expected_dsa_kid.as_bytes())
        || !ct_eq_bytes(pin_slh_kid.as_bytes(), expected_slh_kid.as_bytes())
        || !ct_eq_bytes(&pin_dsa_pk, expected_ml_dsa_pk)
        || !ct_eq_bytes(&pin_slh_pk, expected_slh_dsa_pk)
    {
        return Err(err_publisher_key_not_pinned(
            "Pinned dual publisher key does not match catalog entry publisher key",
        ));
    }
    Ok(())
}

/// Core trust/signature verification shared by claim/create/fork AND live mount/grant rechecks.
fn verify_catalog_row_trust_for_target(
    db: &Db,
    row: &CatalogRow,
    target_org_id: &str,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    now: u64,
) -> std::result::Result<(CatalogScope, CatalogDdiManifestV4), Reply> {
    if row.revoked_at.is_some() {
        return Err(Reply::error("Catalog entry has been revoked", 403));
    }
    let Some(scope) = CatalogScope::parse(&row.scope) else {
        return Err(Reply::error("3rd-party public images are not permitted", 403));
    };
    if row.encryption_mode != scope.expected_encryption_mode() {
        return Err(Reply::error(
            "Catalog entry encryption_mode violates scope policy",
            403,
        ));
    }
    if row.tenant.is_some() != row.volume_id.is_some() {
        return Err(Reply::error(
            "Catalog entry has incomplete (tenant, volume_id) locator",
            403,
        ));
    }
    let actual_manifest_sha = sha384_hex(row.manifest_json.as_bytes());
    if !ct_eq_bytes(actual_manifest_sha.as_bytes(), row.manifest_sha384.as_bytes()) {
        return Err(Reply::error("Catalog entry manifest_sha384 mismatch", 403));
    }
    let manifest: CatalogDdiManifestV4 = os_image::parse(row.manifest_json.as_bytes())
        .map_err(|_| Reply::error("Catalog entry manifest_json is invalid", 403))?;
    let expected_publisher = if scope == CatalogScope::OfficialPublic {
        "root"
    } else {
        row.publisher_org_id.as_str()
    };
    if manifest.schema_version != SCHEMA_VERSION_V4
        || manifest.publisher != expected_publisher
        || manifest.scope != row.scope
        || manifest.kind.as_str() != row.kind
        || manifest.slug != row.slug
        || manifest.version != row.version
        || manifest.publisher_key_id != row.publisher_key_id
        || manifest.key_epoch != row.key_epoch
        || manifest.root_digest_sha384 != row.root_digest_sha384
        || !is_lower_hex_96(&row.root_digest_sha384)
        || manifest
            .tenant
            .as_deref()
            .is_some_and(|t| row.tenant.as_deref() != Some(t))
        || manifest
            .volume_id
            .as_deref()
            .is_some_and(|v| row.volume_id.as_deref() != Some(v))
        || manifest.oci_ref.as_deref() != row.oci_ref.as_deref()
        || manifest.release_seq != row.release_seq
    {
        return Err(Reply::error(
            "Catalog entry metadata does not match signed manifest_json",
            403,
        ));
    }

    let (ml_dsa_pk, slh_dsa_pk) = match scope {
        CatalogScope::OfficialPublic => {
            if row.publisher_org_id != OFFICIAL_PUBLISHER_ORG_ID {
                return Err(Reply::error(
                    "official_public catalog entry has invalid publisher_org_id",
                    403,
                ));
            }
            let Some(did) = row.delegation_id.as_deref() else {
                return Err(Reply::error(
                    "official_public catalog entry is missing cold-root delegation_id",
                    403,
                ));
            };
            let (_, dsa_pk, slh_pk) = resolve_verified_official_delegation_inner(
                db,
                pinned_trust_sha384,
                require_env_pin,
                Some(did),
                &row.publisher_key_id,
                row.key_epoch,
                now,
            )?;
            (dsa_pk, slh_pk)
        }
        CatalogScope::Private | CatalogScope::Org => {
            let (dsa_pk, slh_pk) = load_and_check_org_publisher_key(
                db,
                &row.publisher_org_id,
                &row.publisher_key_id,
                row.key_epoch,
                false,
            )?;
            require_consumer_publisher_pin(
                db,
                target_org_id,
                &row.publisher_org_id,
                &row.publisher_key_id,
                &dsa_pk,
                &slh_pk,
            )?;
            (dsa_pk, slh_pk)
        }
    };

    verify_catalog_dual_signatures(
        &manifest,
        row.manifest_json.as_bytes(),
        &ml_dsa_pk,
        &slh_dsa_pk,
        &row.mldsa_sig_b64,
        &row.slh_sig_b64,
    )?;

    Ok((scope, manifest))
}

/// Re-verify a stored `catalog_ddis` row's visibility, non-revoked status, manifest digest,
/// authoritative key / cold-root delegation, independent consumer workspace pin (`H3`), and BOTH
/// `ML-DSA-87` + `SLH-DSA-SHA2-256s` signatures.
fn verify_catalog_row_for_claim(
    db: &Db,
    caller: &ApiCaller,
    row: &CatalogRow,
    target_org_id: &str,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> std::result::Result<VerifiedCatalogClaim, Reply> {
    if !can_read_catalog_row(db, caller, row) {
        return Err(Reply::error("Catalog entry not found", 404));
    }
    let (scope, _manifest) = verify_catalog_row_trust_for_target(
        db,
        row,
        target_org_id,
        pinned_trust_sha384,
        true,
        now,
    )?;
    let is_public_unencrypted_artifact = scope == CatalogScope::OfficialPublic
        && row.encryption_mode == ENCRYPTION_PUBLIC_UNENCRYPTED
        && row.publisher_org_id == OFFICIAL_PUBLISHER_ORG_ID
        && row.created_by == 0;
    let allow_public_unencrypted = is_public_unencrypted_artifact
        && caller.uid == 0
        && caller.sa_principal.is_none()
        && !caller.machine_credential()
        && !crate::tenancy::break_glass_disabled(db)
        && pinned_trust_sha384.is_some_and(is_lower_hex_96)
        && db.user_by_id(0).is_some_and(|(_, u)| !u.locked);

    let effective_image_ref = row.oci_ref.clone().unwrap_or_else(|| row.id.clone());
    Ok(VerifiedCatalogClaim {
        catalog_id: row.id.clone(),
        scope,
        publisher_org_id: row.publisher_org_id.clone(),
        root_digest_sha384: row.root_digest_sha384.clone(),
        effective_image_ref,
        source_tenant: row.tenant.clone(),
        source_volume_id: row.volume_id.clone(),
        source_oci_ref: row.oci_ref.clone(),
        allow_public_unencrypted,
        is_public_unencrypted_artifact,
    })
}

pub(crate) fn verify_catalog_entry_for_claim(
    db: &Db,
    caller: &ApiCaller,
    catalog_id: &str,
    target_org_id: &str,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> std::result::Result<VerifiedCatalogClaim, Reply> {
    if !valid_catalog_id(catalog_id) {
        return Err(Reply::error("Invalid catalog_id", 400));
    }
    let Some(row) = load_catalog_row_by_id(db, catalog_id) else {
        return Err(Reply::error("Catalog entry not found", 404));
    };
    verify_catalog_row_for_claim(db, caller, &row, target_org_id, pinned_trust_sha384, now)
}

/// Resolve and verify an `oci` sysroot create request by `catalog_id` and/or `image_ref`.
pub(crate) fn resolve_and_verify_catalog_for_oci_create(
    db: &Db,
    caller: &ApiCaller,
    target_org_id: &str,
    catalog_id: Option<&str>,
    image_ref: Option<&str>,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> std::result::Result<VerifiedCatalogClaim, Reply> {
    if let Some(cid) = catalog_id.map(str::trim).filter(|s| !s.is_empty()) {
        if !valid_catalog_id(cid) {
            return Err(Reply::error("Invalid catalog_id", 400));
        }
        let Some(row) = load_catalog_row_by_id(db, cid) else {
            return Err(Reply::error("Catalog entry not found", 404));
        };
        if !can_read_catalog_row(db, caller, &row) {
            return Err(Reply::error("Catalog entry not found", 404));
        }
        if let Some(iref) = image_ref.map(str::trim).filter(|s| !s.is_empty())
            && iref != row.id
            && row.oci_ref.as_deref() != Some(iref)
        {
            return Err(Reply::error(
                "image_ref does not match referenced catalog_id",
                400,
            ));
        }
        return verify_catalog_row_for_claim(
            db,
            caller,
            &row,
            target_org_id,
            pinned_trust_sha384,
            now,
        );
    }

    let Some(iref) = image_ref.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(Reply::error(
            "image-backed sysroot requires catalog_id or image_ref matching a verified dual-signed catalog entry",
            400,
        ));
    };
    if iref.starts_with("ddi:") {
        return verify_catalog_entry_for_claim(
            db,
            caller,
            iref,
            target_org_id,
            pinned_trust_sha384,
            now,
        );
    }
    if !valid_oci_ref(iref) {
        return Err(Reply::error("Invalid image_ref", 400));
    }
    if !has_sqlite_table(db, "catalog_ddis") {
        return Err(Reply::error(
            "Unverified OCI image_ref: register a dual-signed v4 catalog entry first",
            403,
        ));
    }
    let candidates = db.rows::<CatalogRow>(
        "SELECT id, slug, version, kind, scope, publisher_org_id, publisher_key_id, key_epoch, \
                tenant, volume_id, oci_ref, root_digest_sha384, manifest_json, manifest_sha384, \
                mldsa_sig_b64, slh_sig_b64, delegation_id, delegation_json, encryption_mode, \
                created_by, created_at, revoked_at, release_seq \
         FROM catalog_ddis WHERE oci_ref = ? ORDER BY created_at DESC, id ASC LIMIT 32",
        vec![text(iref)],
    );
    let visible: Vec<CatalogRow> = candidates
        .into_iter()
        .filter(|r| can_read_catalog_row(db, caller, r))
        .collect();
    if visible.is_empty() {
        return Err(Reply::error(
            "Unverified or unauthorized OCI image_ref: register a dual-signed v4 catalog entry first",
            403,
        ));
    }
    let active: Vec<CatalogRow> = visible
        .iter()
        .filter(|r| r.revoked_at.is_none())
        .cloned()
        .collect();
    if active.is_empty() {
        return Err(Reply::error(
            "Catalog entry for image_ref has been revoked",
            403,
        ));
    }
    if active.len() > 1 {
        return Err(Reply::error(
            "Ambiguous image_ref matches multiple catalog entries; specify catalog_id",
            409,
        ));
    }
    verify_catalog_row_for_claim(
        db,
        caller,
        &active[0],
        target_org_id,
        pinned_trust_sha384,
        now,
    )
}

#[cfg(all(test, unix))]
pub(crate) fn claim_catalog_ddi_db(
    db: &mut Db,
    caller: &ApiCaller,
    catalog_id: &str,
    body: ClaimCatalogDdiReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Reply {
    claim_catalog_ddi_with_backing_db(
        db,
        caller,
        catalog_id,
        body,
        pinned_trust_sha384,
        now,
        crate::tenancy::OciClaimBacking::Unmaterialized,
    )
}

#[cfg(all(test, unix))]
pub(crate) fn claim_catalog_ddi_with_backing_db(
    db: &mut Db,
    caller: &ApiCaller,
    catalog_id: &str,
    body: ClaimCatalogDdiReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
    backing_state: crate::tenancy::OciClaimBacking,
) -> Reply {
    if is_guest_id(caller.uid) {
        return Reply::error("Sign in to Cloud to claim catalog DDIs", 403);
    }
    if !valid_slug(&body.org) {
        return Reply::error("Invalid target organization slug", 400);
    }
    if !valid_slug(&body.namespace) {
        return Reply::error("Invalid target namespace slug", 400);
    }
    if !valid_catalog_id(catalog_id) {
        return Reply::error("Invalid catalog entry ID", 400);
    }
    let target_org_id = os_cloud_iam::tenancy::org_id_for(&body.org);
    let verified = match verify_catalog_entry_for_claim(
        db,
        caller,
        catalog_id,
        &target_org_id,
        pinned_trust_sha384,
        now,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let req = CreateSysrootReq {
        slug: body.slug,
        display_name: body.display_name,
        backing: SysrootBacking::Oci,
        image_ref: Some(verified.effective_image_ref.clone()),
        labels: body.labels,
        bootable: body.bootable,
    };
    crate::tenancy::create_sysroot_with_verified_catalog_and_backing_db(
        db,
        caller,
        &body.org,
        &body.namespace,
        req,
        Some(verified),
        backing_state,
        now,
    )
}

/// Phase 3 R2 H4: Return visibility & hidden `oci_ref` metadata so sysroot view responses can
/// mask cross-workspace `catalog_id`, `expected_root_sha384`, and source `image_ref` whenever
/// the caller lacks visibility to the source `catalog_ddis` row.
pub(crate) fn caller_catalog_visibility(
    db: &Db,
    caller: &ApiCaller,
    catalog_id: &str,
) -> (bool, Option<String>) {
    let Some(row) = load_catalog_row_by_id(db, catalog_id) else {
        return (false, None);
    };
    let visible = can_read_catalog_row(db, caller, &row);
    (visible, row.oci_ref)
}

/// Phase 3 R2 H4: Return the active, non-revoked scope for `catalog_id` at `now`.
/// For `official_public`, also confirms an active non-expired non-revoked cold-root delegation
/// against the latest verified `cold_root_trust_state` so revoked/expired entries never report
/// `os-cowfs-ddi-public` / `zk_encrypted = false`.
pub(crate) fn catalog_scope_for_id_at(
    db: &Db,
    catalog_id: &str,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Option<String> {
    let row = load_catalog_row_by_id(db, catalog_id)?;
    if row.revoked_at.is_some() {
        return None;
    }
    match CatalogScope::parse(&row.scope)? {
        CatalogScope::OfficialPublic => {
            if row.publisher_org_id != OFFICIAL_PUBLISHER_ORG_ID
                || row.encryption_mode != ENCRYPTION_PUBLIC_UNENCRYPTED
            {
                return None;
            }
            let did = row.delegation_id.as_deref()?;
            resolve_verified_official_delegation_inner(
                db,
                pinned_trust_sha384,
                pinned_trust_sha384.is_some(),
                Some(did),
                &row.publisher_key_id,
                row.key_epoch,
                now,
            )
            .ok()?;
            Some(row.scope)
        }
        CatalogScope::Private | CatalogScope::Org => Some(row.scope),
    }
}

/// Check whether a volume/registry-grant principal has source catalog read visibility for
/// catalog claims (Phase 3 R2 H4 / R3 H2), enforcing credential `scope.org_id` pin and private
/// `registry.pull` IAM parity with `can_read_personal_catalog` / `can_read_org_catalog`.
#[allow(clippy::too_many_arguments)]
fn principal_can_read_source_catalog_for_grant(
    db: &Db,
    claim_org_id: &str,
    row: &CatalogRow,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    session_key: Option<&str>,
    pinned_org_id: Option<&str>,
) -> bool {
    if is_guest_id(cred_uid) {
        return false;
    }
    match CatalogScope::parse(&row.scope) {
        Some(CatalogScope::OfficialPublic) => row.publisher_org_id == OFFICIAL_PUBLISHER_ORG_ID,
        Some(CatalogScope::Private) => {
            if sa_principal.is_some() || is_node {
                return false;
            }
            if row.publisher_org_id != personal_org_id(cred_uid) {
                return false;
            }
            if pinned_org_id.is_some_and(|p| p != row.publisher_org_id) {
                return false;
            }
            let Some(view) = get_org_view_by_id(db, &row.publisher_org_id) else {
                return false;
            };
            view.is_personal
                && view.owner_uid == Some(cred_uid)
                && crate::iam::check_tenant_permission(
                    db,
                    &view.org.id,
                    &view.org.slug,
                    &view.org.id,
                    Some("org"),
                    None,
                    cred_uid,
                    sa_principal,
                    "registry.pull",
                )
                .allowed
        }
        Some(CatalogScope::Org) => {
            if pinned_org_id.is_some_and(|p| p != row.publisher_org_id) {
                return false;
            }
            if row.publisher_org_id == claim_org_id {
                // Same-org claim: `authorize_tenant` already verified active org access, SSO
                // policy, and IAM on the sysroot/registry itself.
                return true;
            }
            let Some(view) = get_org_view_by_id(db, &row.publisher_org_id) else {
                return false;
            };
            if view.is_personal || is_org_deleting(db, &view.org.id) {
                return false;
            }
            if !crate::identity::org_login_allowed(
                db,
                &view.org.id,
                &view.org.slug,
                cred_uid,
                sa_principal,
                is_node,
                session_key,
            ) {
                return false;
            }
            if sa_principal.is_none() && member_role(db, &view.org.id, cred_uid).is_none() {
                return false;
            }
            crate::iam::check_tenant_permission(
                db,
                &view.org.id,
                &view.org.slug,
                &view.org.id,
                Some("org"),
                None,
                cred_uid,
                sa_principal,
                "registry.pull",
            )
            .allowed
        }
        None => false,
    }
}

/// Phase 3 R2 H4 / R3 H2: Re-verify an existing `SysrootBacking::Oci` claim at mount / authorize /
/// volume-grant / registry-pull time. Fails closed (`false`) if:
/// - `catalog_id` or `expected_root_sha384` is missing or mismatches the source row;
/// - source `catalog_ddis` row was revoked or tampered;
/// - for `official_public`: cold-root delegation expired, was revoked, failed dual cold-root sigs
///   against the latest rotated `cold_root_trust_state`, or failed `OS_IMAGE_TRUST_SHA384` pin;
/// - for `private` / `org`: publisher key was revoked/rotated out, OR independent consumer pin in
///   `pinned_publisher_keys` (`scope_org_id = claim_org_id`) is missing, revoked, or mismatched;
/// - caller or credential `scope.org_id` pin lacks read visibility to the source catalog entry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_oci_sysroot_claim_active_for_grant(
    db: &Db,
    sysroot_id: &str,
    claim_org_id: &str,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    session_key: Option<&str>,
    pinned_org_id: Option<&str>,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    now: u64,
) -> bool {
    if !has_sqlite_table(db, "catalog_ddis") {
        return false;
    }
    let (Some(catalog_id), Some(expected_root)) =
        crate::tenancy::lookup_sysroot_catalog_meta(db, sysroot_id)
    else {
        return false;
    };
    let Some(row) = load_catalog_row_by_id(db, &catalog_id) else {
        return false;
    };
    if !is_lower_hex_96(&expected_root)
        || !ct_eq_bytes(expected_root.as_bytes(), row.root_digest_sha384.as_bytes())
    {
        return false;
    }
    if !principal_can_read_source_catalog_for_grant(
        db,
        claim_org_id,
        &row,
        cred_uid,
        is_node,
        sa_principal,
        session_key,
        pinned_org_id,
    ) {
        return false;
    }
    verify_catalog_row_trust_for_target(
        db,
        &row,
        claim_org_id,
        pinned_trust_sha384,
        require_env_pin,
        now,
    )
    .is_ok()
}

/// Metadata describing a pre-upgrade `ready` digest-only OCI claim whose retention pins in
/// `STORAGE` DO have not yet been verified and recorded (`oci_pin_verified == 0`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct UnpinnedDigestClaim {
    pub sysroot_id: String,
    pub generation: String,
    pub repo: String,
    pub digest: String,
    pub expected_root_sha384: String,
    pub allow_public_unencrypted: bool,
    #[serde(default)]
    pub already_verified: bool,
    /// Present when a `ready` digest-only OCI claim has missing/malformed `expected_root_sha384`
    /// or malformed `image_ref` (`R6-H2`). `STORAGE` durably quarantines such entries before
    /// advancing the backfill cursor instead of silently skipping them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
}

#[derive(Deserialize)]
struct DigestClaimBackfillRow {
    id: String,
    generation: String,
    image_ref: Option<String>,
    catalog_id: Option<String>,
    expected_root_sha384: Option<String>,
    #[serde(default)]
    oci_pin_verified: u64,
}

fn to_backfill_claim(
    db: &Db,
    row: &DigestClaimBackfillRow,
    include_verified: bool,
) -> Option<UnpinnedDigestClaim> {
    if !include_verified && row.oci_pin_verified != 0 {
        return None;
    }
    let allow_public_unencrypted = row
        .catalog_id
        .as_deref()
        .and_then(|cid| load_catalog_row_by_id(db, cid))
        .is_some_and(|cat| {
            cat.scope == CatalogScope::OfficialPublic.as_str()
                && cat.encryption_mode == ENCRYPTION_PUBLIC_UNENCRYPTED
                && cat.publisher_org_id == OFFICIAL_PUBLISHER_ORG_ID
                && cat.created_by == 0
        });
    let Some((_, repo, digest)) = row
        .image_ref
        .as_deref()
        .and_then(split_digest_pinned_oci_ref)
    else {
        return Some(UnpinnedDigestClaim {
            sysroot_id: row.id.clone(),
            generation: row.generation.clone(),
            repo: String::new(),
            digest: String::new(),
            expected_root_sha384: String::new(),
            allow_public_unencrypted,
            already_verified: row.oci_pin_verified != 0,
            invalid_reason: Some("invalid_image_ref".into()),
        });
    };
    let Some(expected_root) = row
        .expected_root_sha384
        .as_deref()
        .filter(|d| is_lower_hex_96(d))
        .map(str::to_owned)
    else {
        return Some(UnpinnedDigestClaim {
            sysroot_id: row.id.clone(),
            generation: row.generation.clone(),
            repo,
            digest,
            expected_root_sha384: String::new(),
            allow_public_unencrypted,
            already_verified: row.oci_pin_verified != 0,
            invalid_reason: Some("invalid_expected_root".into()),
        });
    };
    Some(UnpinnedDigestClaim {
        sysroot_id: row.id.clone(),
        generation: row.generation.clone(),
        repo,
        digest,
        expected_root_sha384: expected_root,
        allow_public_unencrypted,
        already_verified: row.oci_pin_verified != 0,
        invalid_reason: None,
    })
}

fn to_valid_backfill_claim(
    db: &Db,
    row: &DigestClaimBackfillRow,
    include_verified: bool,
) -> Option<UnpinnedDigestClaim> {
    to_backfill_claim(db, row, include_verified).filter(|c| c.invalid_reason.is_none())
}

fn to_unpinned_claim(db: &Db, row: &DigestClaimBackfillRow) -> Option<UnpinnedDigestClaim> {
    to_valid_backfill_claim(db, row, false)
}

/// Phase 3 R5 (R4-H3 + R4-H9): List a bounded, cursor-resumable batch of `ready` digest-only OCI
/// claims in `tenant` ordered by `id ASC`. When `include_verified == true` (used after a `STORAGE`
/// DO restore/checkpoint rotation), includes `oci_pin_verified = 1` rows so local pins are
/// reconciled against AUTHORITY without drift.
pub(crate) fn list_digest_claims_for_backfill_batch(
    db: &Db,
    tenant: &str,
    after_sysroot_id: Option<&str>,
    limit: usize,
    include_verified: bool,
) -> (Vec<UnpinnedDigestClaim>, bool, Option<String>) {
    let Some(slug) = tenant.strip_prefix("org-") else {
        return (Vec::new(), false, None);
    };
    if !has_sqlite_table(db, "sysroots") {
        return (Vec::new(), false, None);
    }
    let cap = limit.clamp(1, 128);
    let fetch = cap.saturating_add(1);
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    let cursor = after_sysroot_id.unwrap_or("");
    let rows = if include_verified {
        db.rows::<DigestClaimBackfillRow>(
            "SELECT id, generation, image_ref, catalog_id, expected_root_sha384, oci_pin_verified \
             FROM sysroots \
             WHERE org_id = ? AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
               AND state = 'ready' AND id > ? \
             ORDER BY id ASC LIMIT ?",
            vec![text(&org_id), text(cursor), int(fetch)],
        )
    } else {
        db.rows::<DigestClaimBackfillRow>(
            "SELECT id, generation, image_ref, catalog_id, expected_root_sha384, oci_pin_verified \
             FROM sysroots \
             WHERE org_id = ? AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
               AND state = 'ready' AND oci_pin_verified = 0 AND id > ? \
             ORDER BY id ASC LIMIT ?",
            vec![text(&org_id), text(cursor), int(fetch)],
        )
    };
    let has_more = rows.len() > cap;
    let slice = if has_more { &rows[..cap] } else { &rows[..] };
    let next_cursor = if has_more {
        slice.last().map(|r| r.id.clone())
    } else {
        None
    };
    let claims = slice
        .iter()
        .filter_map(|r| to_backfill_claim(db, r, include_verified))
        .collect();
    (claims, has_more, next_cursor)
}

/// Phase 3 R4 H3: List all `ready` digest-only OCI claims in `tenant` that still need initial
/// retention pin verification/backfill (`oci_pin_verified = 0`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn list_unpinned_digest_claims_for_tenant(
    db: &Db,
    tenant: &str,
) -> Vec<UnpinnedDigestClaim> {
    let mut out = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let (batch, has_more, next) =
            list_digest_claims_for_backfill_batch(db, tenant, cursor.as_deref(), 128, false);
        out.extend(batch);
        if !has_more || next.is_none() {
            break;
        }
        cursor = next;
    }
    out
}

/// Phase 3 R4 H3 + R5/R6 (R4-H3 + R5-H2 + R5-M8): Record that `ready` digest-only OCI claims have
/// been verified and pinned inside `tenant`'s `STORAGE` DO, clearing any prior `oci_pin_error`.
/// For `official_public` claims (`allow_public_unencrypted`), rechecks supplied release signer IDs
/// against live pinned trust so a signer revoked mid-backfill cannot stamp `oci_pin_verified = 1`.
/// Returns any `(sysroot_id, generation)` pairs whose release signer pair was rejected/revoked.
pub(crate) fn mark_digest_claims_pinned_with_signers_for_tenant(
    db: &mut Db,
    tenant: &str,
    items: &[(String, String, Option<String>, Option<String>)],
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
) -> Vec<(String, String)> {
    let mut rejected = Vec::new();
    let Some(slug) = tenant.strip_prefix("org-") else {
        return rejected;
    };
    if !has_sqlite_table(db, "sysroots") {
        return rejected;
    }
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    for (sr_id, generation, mldsa_kid, slh_kid) in items {
        if sr_id.is_empty() || generation.is_empty() {
            continue;
        }
        let Some(row) = db
            .rows::<DigestClaimBackfillRow>(
                "SELECT id, generation, image_ref, catalog_id, expected_root_sha384, oci_pin_verified \
                 FROM sysroots \
                 WHERE id = ? AND org_id = ? AND generation = ? \
                   AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL AND state = 'ready' \
                 LIMIT 1",
                vec![text(sr_id), text(&org_id), text(generation)],
            )
            .pop()
        else {
            continue;
        };
        let is_public = row
            .catalog_id
            .as_deref()
            .and_then(|cid| load_catalog_row_by_id(db, cid))
            .is_some_and(|cat| {
                cat.scope == CatalogScope::OfficialPublic.as_str()
                    && cat.encryption_mode == ENCRYPTION_PUBLIC_UNENCRYPTED
                    && cat.publisher_org_id == OFFICIAL_PUBLISHER_ORG_ID
                    && cat.created_by == 0
            });
        if is_public {
            let active = match (mldsa_kid.as_deref(), slh_kid.as_deref()) {
                (Some(d), Some(s)) if !d.is_empty() && !s.is_empty() => {
                    release_signer_pair_active_in_trust(db, pinned_trust_sha384, require_env_pin, d, s)
                }
                _ => false,
            };
            if !active {
                let err = if mldsa_kid.is_some() && slh_kid.is_some() {
                    "signature_revoked"
                } else {
                    "signature_required"
                };
                db.run(
                    "UPDATE sysroots SET oci_pin_verified = 0, oci_pin_error = ? \
                     WHERE id = ? AND org_id = ? AND generation = ? \
                       AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL AND state = 'ready'",
                    vec![text(err), text(sr_id), text(&org_id), text(generation)],
                );
                rejected.push((sr_id.clone(), generation.clone()));
                continue;
            }
        }
        db.run(
            "UPDATE sysroots SET oci_pin_verified = 1, oci_pin_error = NULL \
             WHERE id = ? AND org_id = ? AND generation = ? \
               AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL AND state = 'ready'",
            vec![text(sr_id), text(&org_id), text(generation)],
        );
    }
    rejected
}

/// Phase 3 R4 H3 + R5 (R4-H3): Record that `ready` digest-only OCI claims have been verified and
/// pinned inside `tenant`'s `STORAGE` DO, clearing any prior `oci_pin_error`.
#[cfg(test)]
pub(crate) fn mark_digest_claims_pinned_for_tenant(
    db: &mut Db,
    tenant: &str,
    pairs: &[(String, String)],
) {
    let Some(slug) = tenant.strip_prefix("org-") else {
        return;
    };
    if !has_sqlite_table(db, "sysroots") {
        return;
    }
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    for (sr_id, generation) in pairs {
        if sr_id.is_empty() || generation.is_empty() {
            continue;
        }
        db.run(
            "UPDATE sysroots SET oci_pin_verified = 1, oci_pin_error = NULL \
             WHERE id = ? AND org_id = ? AND generation = ? \
               AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL AND state = 'ready'",
            vec![text(sr_id), text(&org_id), text(generation)],
        );
    }
}

/// Phase 3 R6 (R5-M1): Given local `(sysroot_id, generation)` pin holders unseen during a full
/// restore/upgrade scan in `tenant`, return only those confirmed absent from AUTHORITY's live
/// `sysroots` table (`ready`, `creating`, or `deleting`) so concurrent creations/deletes are never
/// pruned while resurrected pins from pre-delete restored checkpoints are cleanly released.
pub(crate) fn confirm_orphan_digest_claim_generations_for_tenant(
    db: &Db,
    tenant: &str,
    candidates: &[(String, String)],
) -> Vec<(String, String)> {
    let Some(slug) = tenant.strip_prefix("org-") else {
        return Vec::new();
    };
    if !has_sqlite_table(db, "sysroots") {
        return Vec::new();
    }
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    let mut orphans = Vec::new();
    for (sr_id, generation) in candidates.iter().take(256) {
        if sr_id.is_empty() || generation.is_empty() {
            continue;
        }
        let still_live = !db
            .rows::<Value>(
                "SELECT 1 FROM sysroots \
                 WHERE id = ? AND org_id = ? AND generation = ? \
                   AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
                   AND state IN ('ready', 'creating', 'deleting') \
                 LIMIT 1",
                vec![text(sr_id), text(&org_id), text(generation)],
            )
            .is_empty();
        if !still_live {
            orphans.push((sr_id.clone(), generation.clone()));
        }
    }
    orphans
}

/// Phase 3 R6 (R5-H4): Return the current `ready` generation for a claim-scoped digest-only OCI
/// sysroot in `tenant`, used to scope `ListReferrers` to verified active-generation pins only.
pub(crate) fn active_digest_oci_claim_generation_for_tenant(
    db: &Db,
    tenant: &str,
    sysroot_id: &str,
) -> Option<String> {
    let slug = tenant.strip_prefix("org-")?;
    if !has_sqlite_table(db, "sysroots") {
        return None;
    }
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    #[derive(Deserialize)]
    struct GenRow {
        generation: String,
    }
    db.rows::<GenRow>(
        "SELECT generation FROM sysroots \
         WHERE id = ? AND org_id = ? AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
           AND state = 'ready' AND image_ref IS NOT NULL \
         LIMIT 1",
        vec![text(sysroot_id), text(&org_id)],
    )
    .pop()
    .map(|r| r.generation)
}

/// Phase 3 R5 (R4-H3 + R4-H9): Record explicit per-claim unresolved/quarantined state keyed by
/// `(sysroot_id, generation)` and keep/reset `oci_pin_verified = 0` (including after a `STORAGE`
/// DO restore where local pins were lost so AUTHORITY never drifts).
pub(crate) fn mark_digest_claims_unresolved_for_tenant(
    db: &mut Db,
    tenant: &str,
    items: &[(String, String, String)],
) {
    let Some(slug) = tenant.strip_prefix("org-") else {
        return;
    };
    if !has_sqlite_table(db, "sysroots") {
        return;
    }
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    for (sr_id, generation, reason) in items {
        if sr_id.is_empty() || generation.is_empty() {
            continue;
        }
        let clean_reason: String = reason
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .take(64)
            .collect();
        let stored = if clean_reason.is_empty() {
            "unresolved"
        } else {
            clean_reason.as_str()
        };
        db.run(
            "UPDATE sysroots SET oci_pin_verified = 0, oci_pin_error = ? \
             WHERE id = ? AND org_id = ? AND generation = ? \
               AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL AND state = 'ready'",
            vec![text(stored), text(sr_id), text(&org_id), text(generation)],
        );
    }
}

/// Phase 3 R4 H4 + R5 (R4-H4 + R4-H6 + R4-H7): Scoped revocation and pinned-graph membership check
/// for digest-only OCI sysroot claims.
///
/// - When `scope.sysroot_id` is pinned, evaluates ONLY that exact `(id, generation, repo)` claim
///   and fails closed when `claim` is missing/inactive OR when reading a manifest/blob outside its
///   pinned graph (`require_pinned_membership` enforces membership even if `claim_holders` is empty!).
/// - For unpinned callers, exact-digest matches succeed when **at least one** matching claim is
///   active (never vetoing a healthy sibling on the first revoked match), OR when `used_by_unpinned`
///   confirms the target is reachable from an ordinary unpinned repository index.
/// - Holder checks verify exact `(repo, sysroot_id, generation)` tuples so authorization never
///   crosses repository or recreated-sysroot generation boundaries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_registry_pull_digest_claims_with_backfill(
    db: &Db,
    org_id: &str,
    scope: &abi::auth_v2::RemoteScope,
    target_repo: Option<&str>,
    target_digest: Option<&str>,
    claim_holders: &[crate::storage_do::ClaimPinHolder],
    require_pinned_membership: bool,
    used_by_unpinned: bool,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    session_key: Option<&str>,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    now: u64,
) -> (bool, Vec<UnpinnedDigestClaim>) {
    if !has_sqlite_table(db, "sysroots") {
        return (true, Vec::new());
    }
    let check_one = |claim_id: &str| {
        verify_oci_sysroot_claim_active_for_grant(
            db,
            claim_id,
            org_id,
            cred_uid,
            is_node,
            sa_principal,
            session_key,
            scope.org_id.as_deref(),
            pinned_trust_sha384,
            require_env_pin,
            now,
        )
    };
    let mut backfill = Vec::new();
    if let Some(pinned_sr) = scope.sysroot_id.as_deref() {
        let Some(claim) = db
            .rows::<DigestClaimBackfillRow>(
                "SELECT id, generation, image_ref, catalog_id, expected_root_sha384, oci_pin_verified \
                 FROM sysroots \
                 WHERE id = ? AND org_id = ? AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
                   AND state = 'ready' AND image_ref IS NOT NULL LIMIT 1",
                vec![text(pinned_sr), text(org_id)],
            )
            .pop()
        else {
            // If `sysroot_id` does not resolve to an active digest-only OCI claim in `org_id`,
            // fail closed on scoped object reads (and grant checks).
            return (false, Vec::new());
        };
        let Some((_, claim_repo, claim_dig)) = claim
            .image_ref
            .as_deref()
            .and_then(split_digest_pinned_oci_ref)
        else {
            return (false, Vec::new());
        };
        let repo_matches = match target_repo {
            Some(r) => claim_repo == r,
            None => scope.allows_registry(&claim_repo, false),
        };
        if !repo_matches {
            return (false, Vec::new());
        }
        if !check_one(&claim.id) {
            return (false, Vec::new());
        }
        let unpinned = to_unpinned_claim(db, &claim);
        let holder_matches = claim_holders.iter().any(|h| {
            h.readable
                && h.repo == claim_repo
                && h.sysroot_id == claim.id
                && h.generation == claim.generation
        });
        let norm_digest = target_digest
            .map(str::trim)
            .map(|d| d.strip_prefix("sha256:").unwrap_or(d))
            .filter(|d| !d.is_empty());
        if let Some(req_dig) = norm_digest {
            // Phase 3 R7 (`R6-H1`): During an incomplete upgrade/restore scan
            // (`require_pinned_membership == true`), even an exact root digest read must have a
            // currently verified local pin (`holder_matches`) before authorizing access.
            let exact_root_allowed = !require_pinned_membership
                && ct_eq_bytes(claim_dig.as_bytes(), req_dig.as_bytes());
            if exact_root_allowed || holder_matches {
                if let Some(u) = unpinned {
                    backfill.push(u);
                }
                return (true, backfill);
            }
            if let Some(u) = to_valid_backfill_claim(db, &claim, require_pinned_membership) {
                // Trigger one-shot on-demand backfill/re-verification in STORAGE, then retry.
                backfill.push(u);
            }
            return (false, backfill);
        }
        if require_pinned_membership {
            if holder_matches {
                if let Some(u) = unpinned {
                    backfill.push(u);
                }
                return (true, backfill);
            }
            if let Some(u) = unpinned {
                backfill.push(u);
            }
            return (false, backfill);
        }
        if !claim_holders.is_empty() && !holder_matches {
            return (false, Vec::new());
        }
        if let Some(u) = unpinned {
            backfill.push(u);
        }
        return (true, backfill);
    }

    let norm_digest = target_digest
        .map(str::trim)
        .map(|d| d.strip_prefix("sha256:").unwrap_or(d))
        .filter(|d| !d.is_empty());
    let repo_has_ready_claims = |collect_unpinned: &mut Vec<UnpinnedDigestClaim>| -> bool {
        let rows = db.rows::<DigestClaimBackfillRow>(
            "SELECT id, generation, image_ref, catalog_id, expected_root_sha384, oci_pin_verified \
             FROM sysroots \
             WHERE org_id = ? AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
               AND state = 'ready' AND image_ref IS NOT NULL",
            vec![text(org_id)],
        );
        let mut found = false;
        for claim in rows {
            let Some((_, claim_repo, _)) = claim
                .image_ref
                .as_deref()
                .and_then(split_digest_pinned_oci_ref)
            else {
                continue;
            };
            let repo_matches = match target_repo {
                Some(r) => claim_repo == r,
                None => scope.allows_registry(&claim_repo, false),
            };
            if repo_matches {
                found = true;
                if collect_unpinned.len() < 32
                    && let Some(u) = to_unpinned_claim(db, &claim)
                {
                    collect_unpinned.push(u);
                }
            }
        }
        found
    };
    if norm_digest.is_none() && claim_holders.is_empty() {
        // Phase 3 R6 (R5-H3): When `STORAGE` did NOT skip the empty-holder blob check (because a
        // versioned backfill/restore scan is still incomplete or an unresolved quarantined claim
        // exists in `target_repo`), fail closed whenever `target_repo` has any `ready` digest-only
        // OCI claim and `!used_by_unpinned`!
        if require_pinned_membership && !used_by_unpinned && repo_has_ready_claims(&mut backfill) {
            return (false, backfill);
        }
        return (true, Vec::new());
    }

    if let Some(req_dig) = norm_digest {
        let claims = db.rows::<DigestClaimBackfillRow>(
            "SELECT id, generation, image_ref, catalog_id, expected_root_sha384, oci_pin_verified \
             FROM sysroots \
             WHERE org_id = ? AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
               AND state = 'ready' AND image_ref IS NOT NULL",
            vec![text(org_id)],
        );
        let mut matched_any = false;
        let mut any_active = false;
        let mut any_active_readable_holder = false;
        for claim in claims {
            let Some((_, claim_repo, claim_dig)) = claim
                .image_ref
                .as_deref()
                .and_then(split_digest_pinned_oci_ref)
            else {
                continue;
            };
            let repo_matches = match target_repo {
                Some(r) => claim_repo == r,
                None => scope.allows_registry(&claim_repo, false),
            };
            if repo_matches && ct_eq_bytes(claim_dig.as_bytes(), req_dig.as_bytes()) {
                matched_any = true;
                if check_one(&claim.id) {
                    any_active = true;
                    let has_readable = claim_holders.iter().any(|h| {
                        h.readable
                            && h.repo == claim_repo
                            && h.sysroot_id == claim.id
                            && h.generation == claim.generation
                    });
                    any_active_readable_holder |= has_readable;
                    let need_repair = require_pinned_membership && !has_readable;
                    if let Some(u) = to_valid_backfill_claim(db, &claim, need_repair) {
                        backfill.push(u);
                    }
                }
            }
        }
        if matched_any {
            if any_active {
                if !require_pinned_membership || any_active_readable_holder {
                    return (true, backfill);
                }
                return (false, backfill);
            }
            if used_by_unpinned {
                return (true, Vec::new());
            }
            // Phase 3 R6 (R5-M2): Only deny immediately when there are no parent index claim
            // holders left to evaluate; otherwise fall through so a healthy parent claimed index
            // can authorize its shared child manifest.
            if claim_holders.is_empty() {
                return (false, Vec::new());
            }
        }
    }

    if !claim_holders.is_empty() {
        if used_by_unpinned {
            return (true, Vec::new());
        }
        let mut any_holder_active = false;
        for h in claim_holders {
            if target_repo.is_some_and(|r| h.repo != r) {
                continue;
            }
            let Some(claim) = db
                .rows::<DigestClaimBackfillRow>(
                    "SELECT id, generation, image_ref, catalog_id, expected_root_sha384, oci_pin_verified \
                     FROM sysroots \
                     WHERE id = ? AND org_id = ? AND generation = ? \
                       AND backing = 'oci' AND tenant IS NULL AND volume_id IS NULL \
                       AND state = 'ready' AND image_ref IS NOT NULL LIMIT 1",
                    vec![text(&h.sysroot_id), text(org_id), text(&h.generation)],
                )
                .pop()
            else {
                continue;
            };
            let Some((_, claim_repo, _)) = claim
                .image_ref
                .as_deref()
                .and_then(split_digest_pinned_oci_ref)
            else {
                continue;
            };
            if claim_repo != h.repo {
                continue;
            }
            // Phase 3 R7 (`R6-H1` + `R6-H3`): ONLY verified readable holders (`h.readable == true`,
            // i.e. `readable_by_claim = 1`, current `verifier_version`, and current `restore_epoch`)
            // may authorize reads. Retention-only holders (`h.readable == false`, e.g. late
            // unverified v4 referrers, unresolved claims, or pre-restore pins) still block the
            // empty-holder shortcut above without ever granting read access!
            if h.readable {
                if check_one(&claim.id) {
                    any_holder_active = true;
                    if let Some(u) = to_unpinned_claim(db, &claim) {
                        backfill.push(u);
                    }
                }
            } else if claim.oci_pin_verified == 0
                && check_one(&claim.id)
                && let Some(u) = to_unpinned_claim(db, &claim)
            {
                backfill.push(u);
            }
        }
        // Phase 3 R6 (R5-H3): When holder tuples exist and ZERO are currently active (even if all
        // are stale generations, deleted, non-ready, or wrong repo), fail closed unless
        // independently reachable from an ordinary unpinned repository manifest (`used_by_unpinned`).
        if !any_holder_active {
            return (false, backfill);
        }
        return (true, backfill);
    }

    // Phase 3 R6 (R5-H3): For `GetManifest` / `ListReferrers` during an incomplete versioned
    // migration scan (`require_pinned_membership == true`) where `norm_digest` did not match an
    // exact claim root and local `claim_holders` is empty (could be a child manifest of an
    // unscanned index claim), fail closed if `target_repo` has any `ready` digest-only OCI claim.
    if require_pinned_membership && !used_by_unpinned && repo_has_ready_claims(&mut backfill) {
        return (false, backfill);
    }

    (true, backfill)
}

/// Phase 3 R4 H4: Scoped boolean wrapper around [`check_registry_pull_digest_claims_with_backfill`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_registry_pull_digest_claims_active(
    db: &Db,
    org_id: &str,
    scope: &abi::auth_v2::RemoteScope,
    target_repo: Option<&str>,
    target_digest: Option<&str>,
    claim_holders: &[crate::storage_do::ClaimPinHolder],
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    session_key: Option<&str>,
    pinned_trust_sha384: Option<&str>,
    require_env_pin: bool,
    now: u64,
) -> bool {
    check_registry_pull_digest_claims_with_backfill(
        db,
        org_id,
        scope,
        target_repo,
        target_digest,
        claim_holders,
        false,
        false,
        cred_uid,
        is_node,
        sa_principal,
        session_key,
        pinned_trust_sha384,
        require_env_pin,
        now,
    )
    .0
}

/// Tenant-scoped wrapper around [`verify_registry_pull_digest_claims_active`] for `creds.rs`
/// internal registry auth verifiers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_registry_pull_digest_claims_for_tenant(
    db: &Db,
    tenant: &str,
    scope: &abi::auth_v2::RemoteScope,
    target_repo: Option<&str>,
    target_digest: Option<&str>,
    claim_holders: &[crate::storage_do::ClaimPinHolder],
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    session_key: Option<&str>,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> bool {
    let Some(slug) = tenant.strip_prefix("org-") else {
        return true;
    };
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    verify_registry_pull_digest_claims_active(
        db,
        &org_id,
        scope,
        target_repo,
        target_digest,
        claim_holders,
        cred_uid,
        is_node,
        sa_principal,
        session_key,
        pinned_trust_sha384,
        true,
        now,
    )
}

/// Tenant-scoped wrapper returning `(allowed, unpinned_backfill_claims)` for `creds.rs`
/// `backfill_mode = "check_digest"`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_registry_pull_digest_claims_for_tenant_with_backfill(
    db: &Db,
    tenant: &str,
    scope: &abi::auth_v2::RemoteScope,
    target_repo: Option<&str>,
    target_digest: Option<&str>,
    claim_holders: &[crate::storage_do::ClaimPinHolder],
    require_pinned_membership: bool,
    used_by_unpinned: bool,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    session_key: Option<&str>,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> (bool, Vec<UnpinnedDigestClaim>) {
    let Some(slug) = tenant.strip_prefix("org-") else {
        return (true, Vec::new());
    };
    let org_id = os_cloud_iam::tenancy::org_id_for(slug);
    check_registry_pull_digest_claims_with_backfill(
        db,
        &org_id,
        scope,
        target_repo,
        target_digest,
        claim_holders,
        require_pinned_membership,
        used_by_unpinned,
        cred_uid,
        is_node,
        sa_principal,
        session_key,
        pinned_trust_sha384,
        true,
        now,
    )
}

/// Convenience wrapper for `creds.rs` volume-grant verification: returns `true` for non-OCI
/// sysroots and non-sysroot volumes, and re-verifies live catalog trust + env pin + consumer pin
/// + credential `scope.org_id` pin for `SysrootBacking::Oci` sysroots.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_volume_grant_catalog_claim_if_oci(
    db: &Db,
    tenant: &str,
    sysroot_id: Option<&str>,
    cred_uid: u32,
    is_node: bool,
    sa_principal: Option<&str>,
    session_key: Option<&str>,
    pinned_org_id: Option<&str>,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> bool {
    let Some(sr_id) = sysroot_id else {
        return true;
    };
    let Some(slug) = tenant.strip_prefix("org-") else {
        return true;
    };
    #[derive(Deserialize)]
    struct BackingRow {
        org_id: String,
        backing: String,
    }
    let Some(sr) = db
        .rows::<BackingRow>(
            "SELECT org_id, backing FROM sysroots WHERE id = ? LIMIT 1",
            vec![text(sr_id)],
        )
        .pop()
    else {
        return false;
    };
    if sr.org_id != os_cloud_iam::tenancy::org_id_for(slug) {
        return false;
    }
    if sr.backing != SysrootBacking::Oci.as_str() {
        return true;
    }
    verify_oci_sysroot_claim_active_for_grant(
        db,
        sr_id,
        &sr.org_id,
        cred_uid,
        is_node,
        sa_principal,
        session_key,
        pinned_org_id,
        pinned_trust_sha384,
        true,
        now,
    )
}

/// Phase 3 R2 H6: Decide whether an OCI catalog fork destination may inherit
/// `VolumeEncryptionMode::PublicUnencrypted`. Returns `true` **ONLY** for unlocked human `root`
/// (`uid == 0`, non-SA, non-machine) forking a non-revoked `root`-published `official_public`
/// catalog DDI whose cold-root delegation actively verifies against `OS_IMAGE_TRUST_SHA384` and
/// the latest rotated `cold_root_trust_state`.
pub(crate) fn catalog_entry_allows_public_unencrypted_for_caller(
    db: &Db,
    caller: &ApiCaller,
    catalog_id: &str,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> bool {
    if caller.uid != 0 || caller.sa_principal.is_some() || caller.machine_credential() {
        return false;
    }
    if !db.user_by_id(0).is_some_and(|(_, u)| !u.locked) {
        return false;
    }
    let Some(pin) = pinned_trust_sha384.filter(|p| is_lower_hex_96(p)) else {
        return false;
    };
    let Some(cat) = load_catalog_row_by_id(db, catalog_id) else {
        return false;
    };
    if cat.scope != CatalogScope::OfficialPublic.as_str()
        || cat.encryption_mode != ENCRYPTION_PUBLIC_UNENCRYPTED
        || cat.publisher_org_id != OFFICIAL_PUBLISHER_ORG_ID
        || cat.created_by != 0
        || cat.revoked_at.is_some()
    {
        return false;
    }
    let Some(did) = cat.delegation_id.as_deref() else {
        return false;
    };
    resolve_verified_official_delegation_inner(
        db,
        Some(pin),
        true,
        Some(did),
        &cat.publisher_key_id,
        cat.key_epoch,
        now,
    )
    .is_ok()
}

pub(crate) fn soft_revoke_org_catalog_ddis(db: &mut Db, org_id: &str, now: u64) {
    if !has_sqlite_table(db, "catalog_ddis") {
        return;
    }
    db.run(
        "UPDATE catalog_ddis SET revoked_at = COALESCE(revoked_at, ?) WHERE publisher_org_id = ?",
        vec![int(now), text(org_id)],
    );
}

/// Strictly decide whether a `StorageVolume` grant may initialize or preserve
/// `VolumeEncryptionMode::PublicUnencrypted` (`creds.rs:1030`, `tenancy.rs:617`).
///
/// Grants `true` **ONLY** when:
/// - Caller is unlocked human `root` (`uid == 0`, no service account, not a node credential).
/// - An explicit `volume_id` is targeted (never on unscoped volume grants).
/// - The volume is bound to a non-revoked, `root`-published `official_public` `catalog_ddis` row
///   (`encryption_mode = 'public_unencrypted'`) — either directly via `(tenant, volume_id)` (not
///   aliasing any private/org sysroot) or via an `oci` `sysroots` row's `catalog_id`.
/// - That catalog entry's `cold_root_delegations` row is active (`not_before <= now < expires_at`),
///   non-revoked, meets `cold_root_trust_state.min_delegation_revocation_seq`, is not in
///   `revoked_delegations_json`, and matches `pinned_trust_sha384` (when provided).
///
/// All `private` and `org` `cowfs`/`oci` sysroots, all non-root callers, and all uncataloged
/// volumes unconditionally receive **`false`** (mandatory Wave E ZK encryption).
/// Verified `PublicUnencrypted` policy carried from `AUTHORITY` to `STORAGE` volume grants
/// (`R6-H5`), binding every initial epoch-0 -> epoch-1 seal and fork destination to the dual-signed
/// SHA-384 root digest (and staging revision when authorized via `catalog_official_staging`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublicUnencryptedGrant {
    pub expected_root_sha384: String,
    pub staging_revision: Option<u64>,
}

/// Strictly resolve the verified `PublicUnencrypted` grant policy (signed `expected_root_sha384`
/// and optional staging `revision`) for a `StorageVolume` grant (`R6-H5` + `R6-H7`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn volume_public_unencrypted_policy(
    db: &Db,
    tenant: &str,
    volume_id: Option<&str>,
    sysroot_id: Option<&str>,
    cred_uid: u32,
    sa_principal: Option<&str>,
    is_node: bool,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Option<PublicUnencryptedGrant> {
    if cred_uid != 0
        || sa_principal.is_some()
        || is_node
        || crate::tenancy::break_glass_disabled(db)
    {
        return None;
    }
    let vol_id = volume_id.filter(|v| !v.is_empty())?;
    if !db.user_by_id(0).is_some_and(|(_, u)| !u.locked) {
        return None;
    }
    if !has_sqlite_table(db, "catalog_ddis")
        || !has_sqlite_table(db, "cold_root_delegations")
        || !has_sqlite_table(db, "cold_root_trust_state")
    {
        return None;
    }
    if let Some(pin) = pinned_trust_sha384
        && !is_lower_hex_96(pin)
    {
        return None;
    }

    let catalog_row = if let Some(sr_id) = sysroot_id {
        #[derive(Deserialize)]
        struct SrCat {
            backing: String,
            catalog_id: Option<String>,
        }
        let sr_cat = db
            .rows::<SrCat>(
                "SELECT backing, catalog_id FROM sysroots WHERE id = ? LIMIT 1",
                vec![text(sr_id)],
            )
            .pop()?;
        if sr_cat.backing != SysrootBacking::Oci.as_str() {
            return None;
        }
        let cid = sr_cat.catalog_id.as_deref()?;
        load_catalog_row_by_id(db, cid)
    } else {
        // Direct catalog volume publish/access: must not alias any sysroot volume.
        if !db
            .rows::<Value>(
                "SELECT 1 FROM sysroots WHERE tenant = ? AND volume_id = ? LIMIT 1",
                vec![text(tenant), text(vol_id)],
            )
            .is_empty()
        {
            return None;
        }
        db.rows::<CatalogRow>(
            "SELECT id, slug, version, kind, scope, publisher_org_id, publisher_key_id, key_epoch, \
                    tenant, volume_id, oci_ref, root_digest_sha384, manifest_json, manifest_sha384, \
                    mldsa_sig_b64, slh_sig_b64, delegation_id, delegation_json, encryption_mode, \
                    created_by, created_at, revoked_at, release_seq \
             FROM catalog_ddis \
             WHERE tenant = ? AND volume_id = ? AND scope = 'official_public' AND revoked_at IS NULL \
             LIMIT 1",
            vec![text(tenant), text(vol_id)],
        )
        .pop()
    };

    let Some(cat) = catalog_row else {
        // Phase 3 R5/R7 (R4-H10 + R6-H5 + R6-H7): Break the fresh `official_public` volume
        // bootstrap deadlock ONLY via an unexpired, dual-signed (`sig_version = 4`), unconsumed,
        // delegation-verified `catalog_official_staging` row in `org-personal-0`.
        if sysroot_id.is_some()
            || tenant != org_tenant_name(&personal_org_slug(0))
            || vol_id.starts_with("sr_")
            || !has_sqlite_table(db, "catalog_official_staging")
            || !crate::tenancy::has_column(db, "catalog_official_staging", "sig_version")
        {
            return None;
        }
        if !db
            .rows::<Value>(
                "SELECT 1 FROM catalog_ddis \
                 WHERE tenant = ? AND volume_id = ? AND scope != 'official_public' LIMIT 1",
                vec![text(tenant), text(vol_id)],
            )
            .is_empty()
        {
            return None;
        }
        #[derive(Deserialize)]
        struct StagingRow {
            delegation_id: String,
            expected_root_sha384: String,
            revision: u64,
        }
        let now_ms = now.saturating_mul(1000);
        let staged = db
            .rows::<StagingRow>(
                "SELECT delegation_id, expected_root_sha384, revision FROM catalog_official_staging \
                 WHERE tenant = ? AND volume_id = ? AND publisher_uid = 0 \
                   AND sig_version = 4 \
                   AND consumed_at_ms IS NULL \
                   AND expected_root_sha384 IS NOT NULL AND expected_root_sha384 != '' \
                   AND expires_at_ms > ? \
                 LIMIT 1",
                vec![text(tenant), text(vol_id), int(now_ms)],
            )
            .pop()?;
        if !is_lower_hex_96(&staged.expected_root_sha384)
            || staged.expected_root_sha384.bytes().all(|b| b == b'0')
            || staged.revision == 0
            || staged.revision > i64::MAX as u64
        {
            return None;
        }
        resolve_verified_official_delegation_by_id(
            db,
            pinned_trust_sha384,
            pinned_trust_sha384.is_some(),
            &staged.delegation_id,
            None,
            None,
            now,
        )
        .ok()?;
        return Some(PublicUnencryptedGrant {
            expected_root_sha384: staged.expected_root_sha384,
            staging_revision: Some(staged.revision),
        });
    };
    if cat.scope != CatalogScope::OfficialPublic.as_str()
        || cat.encryption_mode != ENCRYPTION_PUBLIC_UNENCRYPTED
        || cat.publisher_org_id != OFFICIAL_PUBLISHER_ORG_ID
        || cat.created_by != 0
        || cat.revoked_at.is_some()
        || !is_lower_hex_96(&cat.root_digest_sha384)
    {
        return None;
    }
    let did = cat.delegation_id.as_deref()?;
    resolve_verified_official_delegation_inner(
        db,
        pinned_trust_sha384,
        pinned_trust_sha384.is_some(),
        Some(did),
        &cat.publisher_key_id,
        cat.key_epoch,
        now,
    )
    .ok()?;
    Some(PublicUnencryptedGrant {
        expected_root_sha384: cat.root_digest_sha384,
        staging_revision: None,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn volume_allows_public_unencrypted(
    db: &Db,
    tenant: &str,
    volume_id: Option<&str>,
    sysroot_id: Option<&str>,
    cred_uid: u32,
    sa_principal: Option<&str>,
    is_node: bool,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> bool {
    volume_public_unencrypted_policy(
        db,
        tenant,
        volume_id,
        sysroot_id,
        cred_uid,
        sa_principal,
        is_node,
        pinned_trust_sha384,
        now,
    )
    .is_some()
}

/// Phase 3 R5/R6 (R4-H10 + R5-H8): Wire request for `POST /api/cloud/catalog/stage-official-volume`.
const MAX_CATALOG_PREFLIGHT_REQ_BYTES: usize = 16 * 1024;
/// SLH-DSA-SHA2-256s (~39.7 KiB b64url) + ML-DSA-87 (~6.2 KiB b64url) + coordinates fit well in 128 KiB.
const MAX_CATALOG_STAGING_REQ_BYTES: usize = 128 * 1024;
const OFFICIAL_STAGING_MIN_TTL_SECS: u64 = 60;
const OFFICIAL_STAGING_MAX_TTL_SECS: u64 = 3600;
const OFFICIAL_STAGING_MAX_ACTIVE_ROWS: usize = 256;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StageOfficialVolumeReq {
    pub volume_id: String,
    #[serde(default)]
    pub tenant: Option<String>,
    pub delegation_id: String,
    #[serde(default)]
    pub publisher_key_id: Option<String>,
    #[serde(default)]
    pub key_epoch: Option<u32>,
    pub expected_root_sha384: String,
    pub revision: u64,
    pub expires_at_ms: u64,
    pub mldsa_sig_b64: String,
    pub slh_sig_b64: String,
}

/// Phase 3 R5/R6 (R4-H10 + R4-H13 + R5-H8): Authorize a bounded-TTL, dual-signed staging row
/// allowing unlocked human `uid == 0` with an active verified `ColdRootDelegationV4` keypair to
/// write and seal (`epoch >= 1`) the initial `PublicUnencrypted` head of a fresh non-sysroot
/// `official_public` catalog volume prior to immutable `POST /api/cloud/catalog` publication.
pub(crate) fn stage_official_volume_db(
    db: &mut Db,
    caller: &ApiCaller,
    body: StageOfficialVolumeReq,
    pinned_trust_sha384: Option<&str>,
    now: u64,
) -> Reply {
    if caller.uid != 0
        || caller.sa_principal.is_some()
        || caller.machine_credential()
        || is_guest_id(caller.uid)
        || crate::tenancy::break_glass_disabled(db)
        || !db.user_by_id(0).is_some_and(|(_, u)| !u.locked)
    {
        return Reply::error(
            "Only unlocked human root (uid 0) may stage official_public volumes",
            403,
        );
    }
    if caller.forced_ro() || caller.has_narrow_resource_pin() {
        return Reply::error(
            "Credential scope does not permit staging official_public volumes",
            403,
        );
    }
    if caller.pinned_org().is_some() {
        return Reply::error("Permission denied", 403);
    }
    // Phase 3 R6 (R5-L1): Use the same catalog `valid_volume_id` rules as final publication.
    if !valid_volume_id(&body.volume_id) {
        return Reply::error("Invalid volume_id", 400);
    }
    if body.delegation_id.trim().is_empty() || body.delegation_id != body.delegation_id.trim() {
        return Reply::error("Invalid delegation_id", 400);
    }
    // Phase 3 R7 (`R6-M9`): Cap staging `revision` to `1..=i64::MAX as u64` so SQLite signed
    // integer binding never saturates values above `i64::MAX` on replay checks.
    if body.revision == 0 || body.revision > i64::MAX as u64 {
        return Reply::error(
            "revision must be between 1 and 9223372036854775807",
            400,
        );
    }
    if let Some(sc) = caller.scope.as_ref()
        && ((!sc.registry_push && !sc.volumes)
            || sc.volumes_ro
            || sc.is_volume_read_only(&body.volume_id))
    {
        return Reply::error(
            "Credential lacks writable publish scope for staging official_public volume",
            403,
        );
    }
    let expected_tenant = org_tenant_name(&personal_org_slug(0));
    if let Some(ref asked_t) = body.tenant
        && asked_t != &expected_tenant
    {
        return Reply::error(
            "official_public staging tenant must be org-personal-0",
            403,
        );
    }
    if !is_lower_hex_96(&body.expected_root_sha384)
        || body.expected_root_sha384.bytes().all(|b| b == b'0')
    {
        return Reply::error(
            "expected_root_sha384 must be a non-zero lowercase 96-hex SHA-384 digest",
            400,
        );
    }
    let now_ms = now.saturating_mul(1000);
    let min_exp_ms = now_ms.saturating_add(OFFICIAL_STAGING_MIN_TTL_SECS * 1000);
    let max_exp_ms = now_ms.saturating_add(OFFICIAL_STAGING_MAX_TTL_SECS * 1000);
    if body.expires_at_ms < min_exp_ms || body.expires_at_ms > max_exp_ms {
        return Reply::error(
            "expires_at_ms must be between 60 and 3600 seconds in the future",
            400,
        );
    }
    let conflict_aliased = |msg: &str| Reply {
        status: 409,
        body: json!({
            "error": "catalog_backing_volume_aliased",
            "message": msg,
        }),
        cookie: None,
        commit: false,
    };
    if body.volume_id.starts_with("sr_") {
        return conflict_aliased(
            "official_public volume_id must not use the reserved sysroot 'sr_' prefix",
        );
    }
    if !db
        .rows::<Value>(
            "SELECT 1 FROM sysroots WHERE tenant = ? AND volume_id = ? LIMIT 1",
            vec![text(&expected_tenant), text(&body.volume_id)],
        )
        .is_empty()
    {
        return conflict_aliased(
            "official_public volume_id must not alias an existing sysroot volume",
        );
    }
    if !db
        .rows::<Value>(
            "SELECT 1 FROM catalog_ddis \
             WHERE tenant = ? AND volume_id = ? AND scope != 'official_public' LIMIT 1",
            vec![text(&expected_tenant), text(&body.volume_id)],
        )
        .is_empty()
    {
        return conflict_aliased(
            "official_public volume_id conflicts with a private/org catalog entry",
        );
    }
    let (del_row, ml_dsa_pk, slh_dsa_pk) = match resolve_verified_official_delegation_by_id(
        db,
        pinned_trust_sha384,
        true,
        &body.delegation_id,
        body.publisher_key_id.as_deref(),
        body.key_epoch,
        now,
    ) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let effective_expires_at_ms = body
        .expires_at_ms
        .min(del_row.expires_at.saturating_mul(1000));
    if effective_expires_at_ms <= now_ms {
        return Reply::error("Cold-root delegation is expired", 403);
    }
    // Phase 3 R6 (R5-H8): Verify BOTH ML-DSA-87 AND SLH-DSA-SHA2-256s signatures over the exact
    // canonical `os.catalog.official.stage.v4` transcript using the active verified delegation's
    // publisher keypair (over exact signed `body.expires_at_ms` before delegation clamping).
    if body.mldsa_sig_b64.is_empty() || body.slh_sig_b64.is_empty() {
        return Reply::error(
            "Both ML-DSA-87 and SLH-DSA-SHA2-256s signatures are required",
            403,
        );
    }
    let mldsa_sig = match decode_b64url_exact_vec(
        &body.mldsa_sig_b64,
        pqc_verify::ML_DSA_87_SIGNATURE_LEN,
        "mldsa_sig_b64",
    ) {
        Ok(s) => s,
        Err(e) => return Reply::error(&e, 403),
    };
    let slh_sig = match decode_b64url_exact_vec(
        &body.slh_sig_b64,
        pqc_verify::SLH_DSA_SHA2_256S_SIGNATURE_LEN,
        "slh_sig_b64",
    ) {
        Ok(s) => s,
        Err(e) => return Reply::error(&e, 403),
    };
    let transcript = official_stage_v4_transcript(
        &expected_tenant,
        &body.volume_id,
        &body.expected_root_sha384,
        &del_row.delegation_id,
        body.revision,
        body.expires_at_ms,
    );
    if !pqc_verify::verify_ml_dsa_87(
        SIGNING_DOMAIN_OFFICIAL_STAGE_V4,
        &transcript,
        &ml_dsa_pk,
        &mldsa_sig,
    ) {
        return Reply::error(
            "Invalid ML-DSA-87 signature over official volume staging transcript",
            403,
        );
    }
    if !pqc_verify::verify_slh_dsa_sha2_256s(
        SIGNING_DOMAIN_OFFICIAL_STAGE_V4,
        &transcript,
        &slh_dsa_pk,
        &slh_sig,
    ) {
        return Reply::error(
            "Invalid SLH-DSA-SHA2-256s signature over official volume staging transcript",
            403,
        );
    }
    #[derive(Deserialize)]
    struct ExistingStageRow {
        revision: u64,
        expires_at_ms: u64,
        consumed_at_ms: Option<u64>,
    }
    let existing = db
        .rows::<ExistingStageRow>(
            "SELECT revision, expires_at_ms, consumed_at_ms FROM catalog_official_staging \
             WHERE tenant = ? AND volume_id = ? LIMIT 1",
            vec![text(&expected_tenant), text(&body.volume_id)],
        )
        .pop();
    if let Some(ref prev) = existing
        && body.revision <= prev.revision
    {
        return Reply {
            status: 409,
            body: json!({
                "error": "catalog_staging_revision_replay",
                "message": format!(
                    "Staging revision {} must be strictly greater than existing revision {}",
                    body.revision, prev.revision
                ),
            }),
            cookie: None,
            commit: false,
        };
    }
    let already_active = existing
        .as_ref()
        .is_some_and(|r| r.consumed_at_ms.is_none() && r.expires_at_ms > now_ms);
    if !already_active {
        #[derive(Deserialize)]
        struct CountRow {
            n: i64,
        }
        let active_count = db
            .rows::<CountRow>(
                "SELECT COUNT(*) n FROM catalog_official_staging \
                 WHERE consumed_at_ms IS NULL AND expires_at_ms > ?",
                vec![int(now_ms)],
            )
            .pop()
            .map_or(0, |r| r.n as usize);
        if active_count >= OFFICIAL_STAGING_MAX_ACTIVE_ROWS {
            return Reply::error("Too many active official_public volume staging grants", 429);
        }
    }
    db.run(
        "INSERT INTO catalog_official_staging(\
            tenant, volume_id, publisher_uid, delegation_id, expected_root_sha384, \
            revision, sig_version, created_at_ms, expires_at_ms, consumed_at_ms, consumed_ddi_id\
         ) VALUES(?, ?, 0, ?, ?, ?, 4, ?, ?, NULL, NULL) \
         ON CONFLICT(tenant, volume_id) DO UPDATE SET \
            publisher_uid = 0, \
            delegation_id = excluded.delegation_id, \
            expected_root_sha384 = excluded.expected_root_sha384, \
            revision = excluded.revision, \
            sig_version = 4, \
            created_at_ms = excluded.created_at_ms, \
            expires_at_ms = excluded.expires_at_ms, \
            consumed_at_ms = NULL, \
            consumed_ddi_id = NULL",
        vec![
            text(&expected_tenant),
            text(&body.volume_id),
            text(&del_row.delegation_id),
            text(&body.expected_root_sha384),
            int(body.revision),
            int(now_ms),
            int(effective_expires_at_ms),
        ],
    );
    audit_event(
        db,
        OFFICIAL_PUBLISHER_ORG_ID,
        caller,
        "catalog.official_volume.stage",
        &body.volume_id,
        "allow",
        &format!(
            "delegation={} revision={} expires_at_ms={effective_expires_at_ms}",
            del_row.delegation_id, body.revision
        ),
    );
    Reply::ok(json!({
        "ok": true,
        "tenant": expected_tenant,
        "volume_id": body.volume_id,
        "delegation_id": del_row.delegation_id,
        "expected_root_sha384": body.expected_root_sha384,
        "revision": body.revision,
        "expires_at_ms": effective_expires_at_ms,
    }))
}

/// Phase 3 R5 (R4-H10 + R4-H13): Wire request for read-only preflight
/// `POST /api/cloud/catalog/verify-backing`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifyCatalogBackingReq {
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub org_id: Option<String>,
    #[serde(default)]
    pub org: Option<String>,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub volume_id: Option<String>,
    #[serde(default)]
    pub oci_ref: Option<String>,
    pub expected_root_sha384: String,
    #[serde(default)]
    pub zk_encrypted: Option<bool>,
}

fn parse_scope_str(raw: &str) -> Option<CatalogScope> {
    match raw {
        "official_public" => Some(CatalogScope::OfficialPublic),
        "private" => Some(CatalogScope::Private),
        "org" => Some(CatalogScope::Org),
        _ => None,
    }
}

/// Pre-body authorization predicate for `POST /api/cloud/catalog/verify-backing` (`R8-H1`,
/// `#1249`/`#1250`). Permits explicitly `volume_ids`-pinned callers (`volumes == true`, no
/// namespace/sysroot pin, and not `volume_pin_restricted`) past the pre-body gate so
/// [`prepare_verify_backing_preflight_db`] can enforce exact `body.volume_id` membership.
pub(crate) fn caller_allows_verify_backing_pre_body(caller: &ApiCaller) -> bool {
    if is_guest_id(caller.uid) || caller.machine_credential() || caller.forced_ro() {
        return false;
    }
    if !caller.has_narrow_resource_pin() {
        return true;
    }
    caller.pinned_ns().is_none()
        && caller.pinned_sr().is_none()
        && !caller.is_volume_pin_restricted()
        && caller
            .scope
            .as_ref()
            .is_some_and(|sc| sc.volumes && !sc.volume_ids.is_empty())
}

/// Authorize caller and normalize a read-only `POST /api/cloud/catalog/verify-backing` preflight
/// request into a `CatalogVerifyBackingRequest` for `STORAGE` DO.
pub(crate) fn prepare_verify_backing_preflight_db(
    db: &Db,
    caller: &ApiCaller,
    body: VerifyCatalogBackingReq,
) -> std::result::Result<(crate::storage_do::CatalogVerifyBackingRequest, &'static str, bool), Reply>
{
    // Phase 3 R8 (`#1249`/`#1250`): On read-only `verify-backing`, allow an explicit positive
    // `volume_ids` pin (no namespace/sysroot pin and not `volume_pin_restricted`) when `volume_id`
    // is present and authorized by `scope.allows_volume(v, false)`, keeping `volumes: false`
    // registry-only creds denied (`R6-M11`) and unlisted sibling volumes denied (`R5-M6`).
    let allow_explicit_volume_pin = caller.pinned_ns().is_none()
        && caller.pinned_sr().is_none()
        && !caller.is_volume_pin_restricted()
        && body.volume_id.as_deref().is_some_and(|v| {
            valid_volume_id(v)
                && caller
                    .scope
                    .as_ref()
                    .is_some_and(|sc| sc.allows_volume(v, false))
        });
    if is_guest_id(caller.uid)
        || caller.machine_credential()
        || caller.forced_ro()
        || (!allow_explicit_volume_pin && caller.has_narrow_resource_pin())
    {
        return Err(Reply::error(
            "Credential scope does not permit catalog backing verification",
            403,
        ));
    }
    let scope_str = match (body.visibility.as_deref(), body.scope.as_deref()) {
        (Some(v), Some(s)) if v != s => {
            return Err(Reply::error("visibility and scope fields disagree", 400));
        }
        (Some(v), _) => v,
        (None, Some(s)) => s,
        (None, None) => {
            return Err(Reply::error("Specify visibility or scope", 400));
        }
    };
    let Some(scope) = parse_scope_str(scope_str) else {
        return Err(Reply::error(
            "Invalid visibility/scope (expected private, org, or official_public)",
            400,
        ));
    };
    if !is_lower_hex_96(&body.expected_root_sha384)
        || body.expected_root_sha384.bytes().all(|b| b == b'0')
    {
        return Err(Reply::error(
            "expected_root_sha384 must be a non-zero lowercase 96-hex SHA-384 digest",
            400,
        ));
    }
    let volume_id = match body.volume_id {
        Some(v) => {
            // Phase 3 R6 (R5-L1): Match final publication's `valid_volume_id` rules.
            if !valid_volume_id(&v) {
                return Err(Reply::error("Invalid volume_id", 400));
            }
            Some(v)
        }
        None => None,
    };
    let (oci_repo, oci_digest) = match body.oci_ref.as_deref() {
        Some(raw) => {
            let Some((_, repo, dig)) = split_digest_pinned_oci_ref(raw) else {
                return Err(Reply::error(
                    "oci_ref must be a canonical digest-pinned <repo>@sha256:<64hex> reference",
                    400,
                ));
            };
            (Some(repo), Some(dig))
        }
        None => (None, None),
    };
    if volume_id.is_none() && oci_repo.is_none() {
        return Err(Reply::error(
            "Specify at least one of volume_id or oci_ref",
            400,
        ));
    }
    let allow_public_unencrypted = scope == CatalogScope::OfficialPublic;
    let want_zk = !allow_public_unencrypted;
    let enc_mode = if allow_public_unencrypted {
        ENCRYPTION_PUBLIC_UNENCRYPTED
    } else {
        "encrypted"
    };
    let expected_tenant = match scope {
        CatalogScope::OfficialPublic => {
            if caller.uid != 0
                || caller.sa_principal.is_some()
                || crate::tenancy::break_glass_disabled(db)
                || !db.user_by_id(0).is_some_and(|(_, u)| !u.locked)
            {
                return Err(Reply::error(
                    "Only unlocked human root (uid 0) may verify official_public backing",
                    403,
                ));
            }
            if caller.pinned_org().is_some() {
                return Err(Reply::error("Permission denied", 403));
            }
            if let Some(sc) = caller.scope.as_ref()
                && !sc.registry_push
                && !(oci_repo.is_none() && sc.volumes)
            {
                return Err(Reply::error(
                    "Credential lacks publish scope for official_public backing verification",
                    403,
                ));
            }
            let p_slug = personal_org_slug(0);
            let p_tenant = org_tenant_name(&p_slug);
            if body.org.as_deref().is_some_and(|s| s != p_slug)
                || body
                    .org_id
                    .as_deref()
                    .is_some_and(|id| id != OFFICIAL_PUBLISHER_ORG_ID)
                || body.tenant.as_deref().is_some_and(|t| t != p_tenant)
            {
                return Err(Reply::error(
                    "official_public backing tenant must be org-personal-0",
                    403,
                ));
            }
            p_tenant
        }
        CatalogScope::Private => {
            if caller.sa_principal.is_some() {
                return Err(Reply::error(
                    "Service accounts cannot publish to a human personal workspace",
                    403,
                ));
            }
            let p_slug = personal_org_slug(caller.uid);
            let p_org_id = personal_org_id(caller.uid);
            let p_tenant = org_tenant_name(&p_slug);
            if body.org.as_deref().is_some_and(|s| s != p_slug)
                || body.org_id.as_deref().is_some_and(|id| id != p_org_id)
                || body.tenant.as_deref().is_some_and(|t| t != p_tenant)
            {
                return Err(Reply::error(
                    "Private backing must belong to caller's own personal workspace",
                    403,
                ));
            }
            let Some(org_view) = get_org_view_by_id(db, &p_org_id) else {
                return Err(Reply::error("Personal workspace not found", 404));
            };
            if !org_view.is_personal || org_view.owner_uid != Some(caller.uid) {
                return Err(Reply::error("Permission denied", 403));
            }
            if is_org_deleting(db, &p_org_id) {
                return Err(Reply::error("Personal workspace is being deleted", 409));
            }
            if !caller.allows_org(db, &p_org_id) {
                return Err(Reply::error("Permission denied", 403));
            }
            if let Some(sc) = caller.scope.as_ref()
                && !sc.registry_push
            {
                return Err(Reply::error(
                    "Credential lacks registry.push scope for catalog publishing",
                    403,
                ));
            }
            p_tenant
        }
        CatalogScope::Org => {
            let from_org = body.org.as_deref();
            let from_org_id = match body.org_id.as_deref() {
                Some(raw) => Some(raw.strip_prefix("org:").ok_or_else(|| {
                    Reply::error("org_id must use canonical 'org:<slug>' format", 400)
                })?),
                None => None,
            };
            let from_tenant = match body.tenant.as_deref() {
                Some(raw) => Some(raw.strip_prefix("org-").ok_or_else(|| {
                    Reply::error("tenant must use canonical 'org-<slug>' format", 400)
                })?),
                None => None,
            };
            let mut resolved_slug: Option<&str> = None;
            for cand in [from_org, from_org_id, from_tenant].into_iter().flatten() {
                if let Some(prev) = resolved_slug
                    && prev != cand
                {
                    return Err(Reply::error(
                        "org, org_id, and tenant fields disagree",
                        400,
                    ));
                }
                resolved_slug = Some(cand);
            }
            let Some(slug) = resolved_slug else {
                return Err(Reply::error(
                    "Specify org, org_id, or tenant for org visibility",
                    400,
                ));
            };
            if !valid_slug(slug) {
                return Err(Reply::error("Invalid organization slug", 400));
            }
            let Some(org_view) = get_org_view_by_slug(db, slug) else {
                return Err(Reply::error("Organization not found", 404));
            };
            if org_view.is_personal {
                return Err(Reply::error(
                    "Use scope 'private' for a personal workspace",
                    400,
                ));
            }
            if is_org_deleting(db, &org_view.org.id) {
                return Err(Reply::error("Organization is being deleted", 409));
            }
            require_org_publish_iam_inner(
                db,
                caller,
                &org_view.org.id,
                &org_view.org.slug,
                allow_explicit_volume_pin,
            )?;
            // Phase 3 R6 (R5-M6): Require volume/sysroot read auth when checking a `volume_id`
            // so a registry-publish-only grant cannot probe missing/encryption/root volume state.
            if let Some(ref v) = volume_id {
                let sr = crate::tenancy::get_sysroot_by_volume(db, &org_view.org.id, v)
                    .map_err(|_| Reply::error("Permission denied", 403))?;
                let can_read_vol = if let Some(ref sr) = sr {
                    caller.includes_sysroot_read(sr)
                        && crate::iam::check_permission_actor(
                            db,
                            &org_view.org.id,
                            &org_view.org.slug,
                            &sr.id,
                            Some("sysroot"),
                            Some(sr.backing.as_str()),
                            caller,
                            "sysroot.roots.mount_ro",
                        )
                        .allowed
                        && crate::iam::check_permission_actor(
                            db,
                            &org_view.org.id,
                            &org_view.org.slug,
                            &sr.id,
                            Some("sysroot"),
                            Some(sr.backing.as_str()),
                            caller,
                            "volume.read",
                        )
                        .effect
                            != os_cloud_iam::iam::IamEffect::Deny
                } else {
                    crate::iam::check_permission_actor(
                        db,
                        &org_view.org.id,
                        &org_view.org.slug,
                        &org_view.org.id,
                        Some("volume"),
                        None,
                        caller,
                        "volume.read",
                    )
                    .allowed
                };
                if !can_read_vol {
                    return Err(Reply::error(
                        "Caller lacks read authorization for target volume_id",
                        403,
                    ));
                }
            }
            org_tenant_name(&org_view.org.slug)
        }
    };
    // Phase 3 R7 (`R6-M11`): Require `scope.allows_volume(v, false)` (both `volumes == true` and
    // positive `volume_ids` allowlist match) so a registry-push-only cred cannot probe volume state.
    if let Some(ref v) = volume_id
        && let Some(sc) = caller.scope.as_ref()
        && !sc.allows_volume(v, false)
    {
        return Err(Reply::error(
            "Credential volumes scope does not permit inspecting this volume_id",
            403,
        ));
    }
    if let Some(ref repo) = oci_repo
        && let Some(sc) = caller.scope.as_ref()
        && !sc.allows_registry(repo, true)
    {
        return Err(Reply::error(
            "Credential registry_repos scope does not permit publishing this OCI repository",
            403,
        ));
    }
    if let Some(zk) = body.zk_encrypted
        && zk != want_zk
    {
        return Err(Reply {
            status: 409,
            body: json!({
                "error": "catalog_backing_encryption_mismatch",
                "message": format!(
                    "Requested zk_encrypted={zk} conflicts with scope '{}' (requires {enc_mode})",
                    scope.as_str()
                ),
            }),
            cookie: None,
            commit: false,
        });
    }
    if let Some(ref v) = volume_id {
        let conflict_aliased = |msg: &str| Reply {
            status: 409,
            body: json!({
                "error": "catalog_backing_volume_aliased",
                "message": msg,
            }),
            cookie: None,
            commit: false,
        };
        if scope == CatalogScope::OfficialPublic {
            if v.starts_with("sr_") {
                return Err(conflict_aliased(
                    "official_public volume_id must not use the reserved sysroot 'sr_' prefix",
                ));
            }
            if !db
                .rows::<Value>(
                    "SELECT 1 FROM sysroots WHERE tenant = ? AND volume_id = ? LIMIT 1",
                    vec![text(&expected_tenant), text(v)],
                )
                .is_empty()
            {
                return Err(conflict_aliased(
                    "official_public volume_id must not alias an existing sysroot volume",
                ));
            }
            if !db
                .rows::<Value>(
                    "SELECT 1 FROM catalog_ddis \
                     WHERE tenant = ? AND volume_id = ? AND scope != 'official_public' LIMIT 1",
                    vec![text(&expected_tenant), text(v)],
                )
                .is_empty()
            {
                return Err(conflict_aliased(
                    "official_public volume_id conflicts with a private/org catalog entry",
                ));
            }
        } else if !db
            .rows::<Value>(
                "SELECT 1 FROM catalog_ddis \
                 WHERE tenant = ? AND volume_id = ? AND scope = 'official_public' LIMIT 1",
                vec![text(&expected_tenant), text(v)],
            )
            .is_empty()
        {
            return Err(conflict_aliased(
                "Private/org volume_id conflicts with an official_public catalog entry",
            ));
        }
    }
    Ok((
        crate::storage_do::CatalogVerifyBackingRequest {
            tenant: expected_tenant,
            volume_id,
            repo: oci_repo,
            digest: oci_digest,
            expected_root_sha384: body.expected_root_sha384,
            allow_public_unencrypted,
        },
        enc_mode,
        want_zk,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn verify_backing_preflight_http(
    env: &Env,
    state: &State,
    body: VerifyCatalogBackingReq,
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
    expected_uid: Option<u32>,
) -> Result<Reply> {
    let prep = crate::db::transact(state, move |db| {
        let res = match resolve_api_caller_checked(
            db,
            proc_token.as_deref(),
            instance_id.as_deref(),
            key.as_deref(),
            guest.as_deref(),
            expected_uid,
        ) {
            Ok(Some(c)) => prepare_verify_backing_preflight_db(db, &c, body),
            Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
            Err(r) => Err(r),
        };
        (res, false)
    })?;
    let (check_req, enc_mode, zk_encrypted) = match prep {
        Ok(v) => v,
        Err(reply) => return Ok(reply),
    };
    let tenant = check_req.tenant.clone();
    let root_digest = check_req.expected_root_sha384.clone();
    if let Err(reply) = storage_verify_catalog_backing(env, check_req).await {
        return Ok(reply);
    }
    Ok(Reply::ok(json!({
        "ok": true,
        "tenant": tenant,
        "root_digest": root_digest,
        "encryption_mode": enc_mode,
        "zk_encrypted": zk_encrypted,
    })))
}

// ---------------------------------------------------------------------------
// HTTP Route Dispatchers (pre-auth + X-OS-Expected-Uid + bounded body stream)
// ---------------------------------------------------------------------------

fn query_param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

fn query_flag(url: &Url, name: &str) -> bool {
    query_param(url, name).is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_top_route(
    req: &mut Request,
    url: &Url,
    env: &Env,
    state: &State,
    segs: &[&str],
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
) -> Result<Option<Reply>> {
    let expected_uid = match auth::parse_expected_uid(req) {
        Ok(v) => v,
        Err(r) => return Ok(Some(r)),
    };
    let method = req.method();
    match (method, segs) {
        // GET /api/cloud/trust/delegations
        (Method::Get, ["trust", "delegations"]) => {
            let include_revoked = query_flag(url, "include_revoked");
            let pin = pinned_trust_sha384_from_env(env);
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                list_delegations_db(db, &caller, pin.as_deref(), include_revoked, auth::now())
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/trust/delegations
        (Method::Post, ["trust", "delegations"]) => {
            let pin = pinned_trust_sha384_from_env(env);
            // Pre-authenticate root + active pqcSudo BEFORE reading request body.
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let auth_check = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => require_root_with_sudo(db, &c),
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            if pin.is_none() {
                return Ok(Some(Reply::error(
                    "OS_IMAGE_TRUST_SHA384 is not configured; cannot register cold-root delegation",
                    503,
                )));
            }
            let raw = match read_bounded_body_bytes(req, MAX_DELEGATION_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = os_image::parse::<RegisterDelegationReq>(&raw) else {
                return Ok(Some(Reply::error(
                    "Invalid cold-root delegation request",
                    400,
                )));
            };
            // Re-verify live root + pqcSudo + X-OS-Expected-Uid after async body read.
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                register_delegation_db(db, &caller, body, pin.as_deref(), auth::now())
            })?;
            Ok(Some(reply))
        }
        (_, ["trust", "delegations"]) => Ok(Some(Reply::error("Method not allowed", 405))),

        // DELETE /api/cloud/trust/delegations/:id
        (Method::Delete, ["trust", "delegations", del_id]) => {
            let del_id = (*del_id).to_owned();
            let bump_min_seq = query_flag(url, "bump_min_seq");
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                revoke_delegation_db(db, &caller, &del_id, bump_min_seq, auth::now())
            })?;
            Ok(Some(reply))
        }
        (_, ["trust", "delegations", _]) => Ok(Some(Reply::error("Method not allowed", 405))),

        // POST /api/cloud/trust/rotations (Phase 3 R2 H5: signed `os.trust.rotation.v3` chain)
        (Method::Post, ["trust", "rotations"]) => {
            let pin = pinned_trust_sha384_from_env(env);
            // Pre-authenticate unlocked root + active pqcSudo BEFORE reading request body.
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let auth_check = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => require_root_with_sudo(db, &c),
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            if pin.is_none() {
                return Ok(Some(Reply::error(
                    "OS_IMAGE_TRUST_SHA384 is not configured; cannot apply cold-root trust rotation",
                    503,
                )));
            }
            let raw = match read_bounded_body_bytes(req, MAX_ROTATION_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = os_image::parse::<ApplyTrustRotationsReq>(&raw) else {
                return Ok(Some(Reply::error(
                    "Invalid cold-root trust rotation request",
                    400,
                )));
            };
            // Re-verify live root + pqcSudo + X-OS-Expected-Uid after async body read.
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                apply_trust_rotations_db(db, &caller, body, pin.as_deref(), auth::now())
            })?;
            Ok(Some(reply))
        }
        (_, ["trust", "rotations"]) => Ok(Some(Reply::error("Method not allowed", 405))),

        // GET /api/cloud/catalog
        (Method::Get, ["catalog"]) => {
            let scope = query_param(url, "scope");
            let kind = query_param(url, "kind");
            let org = query_param(url, "org");
            let include_revoked = query_flag(url, "include_revoked");
            let pin = pinned_trust_sha384_from_env(env);
            let metadata_ttl_secs = offline_metadata_ttl_secs_from_env(env);
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                list_catalog_db_with_feed(
                    db,
                    &caller,
                    scope.as_deref(),
                    kind.as_deref(),
                    org.as_deref(),
                    include_revoked,
                    pin.as_deref(),
                    metadata_ttl_secs,
                    auth::now(),
                )
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/catalog
        (Method::Post, ["catalog"]) => {
            let pin = pinned_trust_sha384_from_env(env);
            // Pre-authenticate caller + reject narrow pins/RO/guest BEFORE reading bounded body.
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let auth_check = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => {
                        if is_guest_id(c.uid)
                            || c.machine_credential()
                            || c.forced_ro()
                            || c.has_narrow_resource_pin()
                            || c.scope.as_ref().is_some_and(|s| !s.registry_push)
                        {
                            Err(Reply::error(
                                "Credential scope does not permit publishing catalog artifacts",
                                403,
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            let raw = match read_bounded_body_bytes(req, MAX_CATALOG_PUBLISH_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = os_image::parse::<PublishCatalogDdiReq>(&raw) else {
                return Ok(Some(Reply::error("Invalid catalog publish request", 400)));
            };
            let reply = publish_catalog_ddi_http(
                env,
                state,
                None,
                body,
                pin,
                proc_token,
                instance_id,
                key,
                guest,
                expected_uid,
            )
            .await?;
            Ok(Some(reply))
        }
        (_, ["catalog"]) => Ok(Some(Reply::error("Method not allowed", 405))),

        // POST /api/cloud/catalog/stage-official-volume (Phase 3 R5 R4-H10)
        (Method::Post, ["catalog", "stage-official-volume"]) => {
            let pin = pinned_trust_sha384_from_env(env);
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let auth_check = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => {
                        if c.uid != 0
                            || c.sa_principal.is_some()
                            || c.machine_credential()
                            || is_guest_id(c.uid)
                            || c.forced_ro()
                            || c.has_narrow_resource_pin()
                            || crate::tenancy::break_glass_disabled(db)
                            || !db.user_by_id(0).is_some_and(|(_, u)| !u.locked)
                        {
                            Err(Reply::error(
                                "Only unlocked human root (uid 0) may stage official_public volumes",
                                403,
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            let raw = match read_bounded_body_bytes(req, MAX_CATALOG_STAGING_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = os_image::parse::<StageOfficialVolumeReq>(&raw) else {
                return Ok(Some(Reply::error(
                    "Invalid stage-official-volume request",
                    400,
                )));
            };
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                stage_official_volume_db(db, &caller, body, pin.as_deref(), auth::now())
            })?;
            Ok(Some(reply))
        }
        (_, ["catalog", "stage-official-volume"]) => {
            Ok(Some(Reply::error("Method not allowed", 405)))
        }

        // POST /api/cloud/catalog/verify-backing (Phase 3 R5 R4-H10 + R4-H13)
        (Method::Post, ["catalog", "verify-backing"]) => {
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let auth_check = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => {
                        if !caller_allows_verify_backing_pre_body(&c) {
                            Err(Reply::error(
                                "Credential scope does not permit catalog backing verification",
                                403,
                            ))
                        } else {
                            Ok(())
                        }
                    }
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            let raw = match read_bounded_body_bytes(req, MAX_CATALOG_PREFLIGHT_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = os_image::parse::<VerifyCatalogBackingReq>(&raw) else {
                return Ok(Some(Reply::error("Invalid verify-backing request", 400)));
            };
            let reply = verify_backing_preflight_http(
                env,
                state,
                body,
                proc_token,
                instance_id,
                key,
                guest,
                expected_uid,
            )
            .await?;
            Ok(Some(reply))
        }
        (_, ["catalog", "verify-backing"]) => Ok(Some(Reply::error("Method not allowed", 405))),

        // GET / DELETE /api/cloud/catalog/:id
        (Method::Get, ["catalog", catalog_id]) => {
            let catalog_id = (*catalog_id).to_owned();
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                get_catalog_db(db, &caller, &catalog_id)
            })?;
            Ok(Some(reply))
        }
        (Method::Delete, ["catalog", catalog_id]) => {
            let catalog_id = (*catalog_id).to_owned();
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                revoke_catalog_ddi_db(db, &caller, &catalog_id, auth::now())
            })?;
            Ok(Some(reply))
        }
        (_, ["catalog", _]) => Ok(Some(Reply::error("Method not allowed", 405))),

        // POST /api/cloud/catalog/:id/claim
        (Method::Post, ["catalog", catalog_id, "claim"]) => {
            let catalog_id = (*catalog_id).to_owned();
            let pin = pinned_trust_sha384_from_env(env);
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let cid_pre = catalog_id.clone();
            let auth_check = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => {
                        if is_guest_id(c.uid) || c.forced_ro() || c.pinned_sr().is_some() {
                            Err(Reply::error("Permission denied", 403))
                        } else if !valid_catalog_id(&cid_pre) {
                            Err(Reply::error("Invalid catalog entry ID", 400))
                        } else {
                            match load_catalog_row_by_id(db, &cid_pre) {
                                Some(row) if can_read_catalog_row(db, &c, &row) => {
                                    if row.revoked_at.is_some() {
                                        Err(Reply::error("Catalog entry has been revoked", 403))
                                    } else {
                                        Ok(())
                                    }
                                }
                                _ => Err(Reply::error("Catalog entry not found", 404)),
                            }
                        }
                    }
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            let raw = match read_bounded_body_bytes(req, MAX_CLAIM_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = os_image::parse::<ClaimCatalogDdiReq>(&raw) else {
                return Ok(Some(Reply::error("Invalid catalog claim request", 400)));
            };
            if !valid_slug(&body.org) {
                return Ok(Some(Reply::error("Invalid target organization slug", 400)));
            }
            if !valid_slug(&body.namespace) {
                return Ok(Some(Reply::error("Invalid target namespace slug", 400)));
            }
            let create_req = CreateSysrootReq {
                slug: body.slug,
                display_name: body.display_name,
                backing: SysrootBacking::Oci,
                image_ref: None,
                labels: body.labels,
                bootable: body.bootable,
            };
            let reply = crate::tenancy::materialize_oci_catalog_claim_http(
                env,
                state,
                body.org,
                body.namespace,
                create_req,
                Some(catalog_id),
                pin,
                proc_token,
                instance_id,
                key,
                guest,
                expected_uid,
            )
            .await?;
            Ok(Some(reply))
        }
        (_, ["catalog", _, "claim"]) => Ok(Some(Reply::error("Method not allowed", 405))),

        _ => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_org_route(
    req: &mut Request,
    url: &Url,
    env: &Env,
    state: &State,
    org_slug: &str,
    sub: &[&str],
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
) -> Result<Option<Reply>> {
    let expected_uid = match auth::parse_expected_uid(req) {
        Ok(v) => v,
        Err(r) => return Ok(Some(r)),
    };
    let method = req.method();
    let org_slug_owned = org_slug.to_owned();
    match (method, sub) {
        // GET /api/cloud/orgs/:org/catalog
        (Method::Get, ["catalog"]) => {
            let kind = query_param(url, "kind");
            let include_revoked = query_flag(url, "include_revoked");
            let pin = pinned_trust_sha384_from_env(env);
            let metadata_ttl_secs = offline_metadata_ttl_secs_from_env(env);
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller_checked(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => c,
                    Ok(None) => return Reply::error("Sign in to Cloud first", 401),
                    Err(r) => return r,
                };
                list_org_catalog_db_with_feed(
                    db,
                    &caller,
                    &org_slug_owned,
                    kind.as_deref(),
                    include_revoked,
                    pin.as_deref(),
                    metadata_ttl_secs,
                    auth::now(),
                )
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/catalog
        (Method::Post, ["catalog"]) => {
            let pin = pinned_trust_sha384_from_env(env);
            let pt_pre = proc_token.clone();
            let iid_pre = instance_id.clone();
            let key_pre = key.clone();
            let guest_pre = guest.clone();
            let slug_pre = org_slug_owned.clone();
            let auth_check = crate::db::transact(state, move |db| {
                let res = match resolve_api_caller_checked(
                    db,
                    pt_pre.as_deref(),
                    iid_pre.as_deref(),
                    key_pre.as_deref(),
                    guest_pre.as_deref(),
                    expected_uid,
                ) {
                    Ok(Some(c)) => {
                        let Some(org_view) = get_org_view_by_slug(db, &slug_pre) else {
                            return (Err(Reply::error("Organization not found", 404)), false);
                        };
                        if is_org_deleting(db, &org_view.org.id) {
                            Err(Reply::error("Organization is being deleted", 409))
                        } else if org_view.is_personal {
                            if c.sa_principal.is_some()
                                || c.machine_credential()
                                || is_guest_id(c.uid)
                                || c.forced_ro()
                                || c.has_narrow_resource_pin()
                                || org_view.owner_uid != Some(c.uid)
                                || !c.allows_org(db, &org_view.org.id)
                                || c.scope.as_ref().is_some_and(|s| !s.registry_push)
                            {
                                Err(Reply::error("Permission denied", 403))
                            } else {
                                Ok(())
                            }
                        } else {
                            require_org_publish_iam(db, &c, &org_view.org.id, &org_view.org.slug)
                        }
                    }
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            let raw = match read_bounded_body_bytes(req, MAX_CATALOG_PUBLISH_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = os_image::parse::<PublishCatalogDdiReq>(&raw) else {
                return Ok(Some(Reply::error("Invalid catalog publish request", 400)));
            };
            let reply = publish_catalog_ddi_http(
                env,
                state,
                Some(org_slug_owned),
                body,
                pin,
                proc_token,
                instance_id,
                key,
                guest,
                expected_uid,
            )
            .await?;
            Ok(Some(reply))
        }
        (_, ["catalog"]) => Ok(Some(Reply::error("Method not allowed", 405))),
        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests (real deterministic ML-DSA-87 + SLH-DSA-SHA2-256s)
// ---------------------------------------------------------------------------

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use crate::{
        tenancy::{
            OciClaimBacking, TenantService, authorize_tenant, authorize_tenant_at,
            create_org_db, create_sysroot_db, create_sysroot_with_catalog_and_backing_db,
            publisher_keys::{
                CreatePublisherKeyReq, CreatePublisherPinReq, create_pin_db,
                create_publisher_key_db, delete_pin_db,
            },
            sysroot_claim_view_for_caller_at, upsert_member_db, validate_oci_fork_source_db,
        },
        test_sql,
    };
    use abi::auth_v2::RemoteScope;
    use os_cloud_iam::tenancy::{CreateOrgReq, UpsertMemberReq};
    use pqc_auth::publisher_key::{PublisherKeyBundle, sign_dual_with_publisher_bundle_ctx};
    use std::sync::OnceLock;

    const NOW: u64 = 1_780_000_000;
    const ROOT_DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ROOT_DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    struct KeyFixture {
        bundle: PublisherKeyBundle,
        dsa_pk_b64: String,
        dsa_kid: String,
        slh_pk_b64: String,
        slh_kid: String,
    }

    impl KeyFixture {
        fn from_tag(tag: u8) -> Self {
            let bundle = PublisherKeyBundle {
                ml_dsa_87_seed: [tag; 32],
                slh_dsa_sk_seed: [tag.wrapping_add(1); 32],
                slh_dsa_sk_prf: [tag.wrapping_add(2); 32],
                slh_dsa_pk_seed: [tag.wrapping_add(3); 32],
            };
            let pk = bundle.public_keys();
            Self {
                bundle,
                dsa_pk_b64: URL_SAFE_NO_PAD.encode(&pk.ml_dsa_87_pk),
                dsa_kid: pk.dsa_kid_hex,
                slh_pk_b64: URL_SAFE_NO_PAD.encode(&pk.slh_dsa_sha2_256s_pk),
                slh_kid: pk.slh_kid_hex,
            }
        }

        fn sign_dual(&self, domain: &str, msg: &[u8]) -> (String, String) {
            let (ml, slh) =
                sign_dual_with_publisher_bundle_ctx(&self.bundle, msg, domain.as_bytes())
                    .expect("deterministic dual sign");
            (URL_SAFE_NO_PAD.encode(&ml), URL_SAFE_NO_PAD.encode(&slh))
        }
    }

    struct SignedFixtures {
        cold_root: KeyFixture,
        official_delegate: KeyFixture,
        org_key: KeyFixture,
        personal_key: KeyFixture,
        trust_json: String,
        trust_sha384: String,
        valid_del_json: String,
        wrong_scope_del_json: String,
        expired_del_json: String,
        low_seq_del_json: String,
        official_pub_req: PublishCatalogDdiReq,
        org_pub_req: PublishCatalogDdiReq,
        personal_pub_req: PublishCatalogDdiReq,
    }

    fn sign_delegation(
        cold_root: &KeyFixture,
        d: ColdRootDelegationV4,
    ) -> SignedColdRootDelegationV4 {
        let dsa_pk = URL_SAFE_NO_PAD.decode(&d.ml_dsa_87_pk_b64).unwrap();
        let slh_pk = URL_SAFE_NO_PAD.decode(&d.slh_dsa_sha2_256s_pk_b64).unwrap();
        let msg = delegation_v4_transcript(&d, &dsa_pk, &slh_pk);
        let (ml_sig, slh_sig) = cold_root.sign_dual(SIGNING_DOMAIN_DELEGATION_V4, &msg);
        SignedColdRootDelegationV4 {
            delegation: d,
            signature: DualSignatureV4 {
                version: SCHEMA_VERSION_V4,
                domain: SIGNING_DOMAIN_DELEGATION_V4.to_owned(),
                mldsa: DetachedSigV4 {
                    format: DETACHED_FORMAT.to_owned(),
                    version: SCHEMA_VERSION_V4,
                    alg: ALG_ML_DSA_87.to_owned(),
                    key: cold_root.dsa_kid.clone(),
                    signature: ml_sig,
                },
                slh: DetachedSigV4 {
                    format: DETACHED_FORMAT.to_owned(),
                    version: SCHEMA_VERSION_V4,
                    alg: ALG_SLH_DSA_SHA2_256S.to_owned(),
                    key: cold_root.slh_kid.clone(),
                    signature: slh_sig,
                },
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_catalog_req(
        key: &KeyFixture,
        publisher: &str,
        scope: &str,
        kind: DdiKind,
        slug: &str,
        version: &str,
        publisher_key_id: &str,
        key_epoch: u32,
        root_digest: &str,
        encryption_mode: &str,
        tenant: Option<&str>,
        volume_id: Option<&str>,
        oci_ref: Option<&str>,
        delegation_id: Option<&str>,
    ) -> PublishCatalogDdiReq {
        let manifest = CatalogDdiManifestV4 {
            schema_version: SCHEMA_VERSION_V4,
            publisher: publisher.to_owned(),
            scope: scope.to_owned(),
            kind,
            slug: slug.to_owned(),
            version: version.to_owned(),
            publisher_key_id: publisher_key_id.to_owned(),
            key_epoch,
            root_digest_sha384: root_digest.to_owned(),
            encryption_mode: Some(encryption_mode.to_owned()),
            oci_ref: oci_ref.map(str::to_owned),
            volume_id: volume_id.map(str::to_owned),
            tenant: tenant.map(str::to_owned),
            description: Some("Signed test DDI".to_owned()),
            architecture: Some("wasm32-wasix".to_owned()),
            size_bytes: Some(4096),
            created_at: Some(NOW),
            release_seq: (scope == "official_public").then_some(1),
        };
        let manifest_json = serde_json::to_string(&manifest).unwrap();
        let transcript = catalog_ddi_v4_transcript(&manifest, manifest_json.as_bytes());
        let (ml_sig, slh_sig) = key.sign_dual(SIGNING_DOMAIN_CATALOG_DDI_V4, &transcript);
        PublishCatalogDdiReq {
            publisher: publisher.to_owned(),
            scope: scope.to_owned(),
            kind: kind.as_str().to_owned(),
            slug: slug.to_owned(),
            version: version.to_owned(),
            publisher_key_id: publisher_key_id.to_owned(),
            key_epoch,
            root_digest_sha384: root_digest.to_owned(),
            manifest_json,
            mldsa_sig_b64: ml_sig,
            slh_sig_b64: slh_sig,
            org: None,
            tenant: tenant.map(str::to_owned),
            volume_id: volume_id.map(str::to_owned),
            oci_ref: oci_ref.map(str::to_owned),
            delegation_id: delegation_id.map(str::to_owned),
            encryption_mode: Some(encryption_mode.to_owned()),
        }
    }

    fn fixtures() -> &'static SignedFixtures {
        static CACHE: OnceLock<SignedFixtures> = OnceLock::new();
        CACHE.get_or_init(|| {
            let cold_root = KeyFixture::from_tag(0x10);
            let official_delegate = KeyFixture::from_tag(0x20);
            let org_key = KeyFixture::from_tag(0x30);
            let personal_key = KeyFixture::from_tag(0x40);

            let mut root_mldsa_keys = BTreeMap::new();
            root_mldsa_keys.insert(
                cold_root.dsa_kid.clone(),
                TrustKeyEntryWire {
                    alg: ALG_ML_DSA_87.to_owned(),
                    public_key: cold_root.dsa_pk_b64.clone(),
                },
            );
            let mut root_slh_keys = BTreeMap::new();
            root_slh_keys.insert(
                cold_root.slh_kid.clone(),
                TrustKeyEntryWire {
                    alg: ALG_SLH_DSA_SHA2_256S.to_owned(),
                    public_key: cold_root.slh_pk_b64.clone(),
                },
            );
            let trust = TrustBundleWire {
                format: TRUST_FORMAT.to_owned(),
                version: SCHEMA_VERSION_V4,
                epoch: 1,
                min_release_seq: 1,
                root_mldsa_keys,
                root_slh_keys,
                release_keys: BTreeMap::new(),
                release_slh_keys: BTreeMap::new(),
                revoked: BTreeSet::new(),
                min_delegation_revocation_seq: 5,
                revoked_delegations: BTreeSet::new(),
                delegations: Vec::new(),
            };
            let trust_json = serde_json::to_string(&trust).unwrap();
            let trust_sha384 = sha384_hex(trust_json.as_bytes());

            let base_del = ColdRootDelegationV4 {
                version: SCHEMA_VERSION_V4,
                delegation_id: "del-official-2026-01".to_owned(),
                scope: "official_public".to_owned(),
                publisher: "root".to_owned(),
                publisher_key_id: "pk:official:release".to_owned(),
                key_epoch: 1,
                ml_dsa_87_pk_b64: official_delegate.dsa_pk_b64.clone(),
                dsa_kid_hex: official_delegate.dsa_kid.clone(),
                slh_dsa_sha2_256s_pk_b64: official_delegate.slh_pk_b64.clone(),
                slh_kid_hex: official_delegate.slh_kid.clone(),
                not_before: NOW - 60,
                expires_at: NOW + 3600,
                revocation_seq: 5,
            };
            let valid_del = sign_delegation(&cold_root, base_del.clone());
            let valid_del_json = serde_json::to_string(&valid_del).unwrap();

            let mut wrong_scope = base_del.clone();
            wrong_scope.delegation_id = "del-wrong-scope".to_owned();
            wrong_scope.scope = "org".to_owned();
            let wrong_scope_del_json = serde_json::to_string(&SignedColdRootDelegationV4 {
                delegation: wrong_scope,
                signature: valid_del.signature.clone(),
            })
            .unwrap();

            let mut expired = base_del.clone();
            expired.delegation_id = "del-expired".to_owned();
            expired.not_before = NOW - 7200;
            expired.expires_at = NOW - 1;
            let expired_del_json = serde_json::to_string(&SignedColdRootDelegationV4 {
                delegation: expired,
                signature: valid_del.signature.clone(),
            })
            .unwrap();

            let mut low_seq = base_del;
            low_seq.delegation_id = "del-low-seq".to_owned();
            low_seq.revocation_seq = 4;
            let low_seq_del_json = serde_json::to_string(&SignedColdRootDelegationV4 {
                delegation: low_seq,
                signature: valid_del.signature.clone(),
            })
            .unwrap();

            let official_pub_req = sign_catalog_req(
                &official_delegate,
                "root",
                "official_public",
                DdiKind::Rootfs,
                "os-base",
                "1.0.0",
                "pk:official:release",
                1,
                ROOT_DIGEST_A,
                ENCRYPTION_PUBLIC_UNENCRYPTED,
                Some("org-personal-0"),
                Some("vol_official_os_base_1_0_0"),
                Some(&format!(
                    "registry.internal/official/os-base@sha256:{}",
                    "1".repeat(64)
                )),
                Some("del-official-2026-01"),
            );
            let org_pub_req = sign_catalog_req(
                &org_key,
                "org:acme",
                "org",
                DdiKind::Sysext,
                "devtools",
                "2.1.0",
                "pk:acme:ci",
                1,
                ROOT_DIGEST_B,
                ENCRYPTION_ENCRYPTED,
                Some("org-acme"),
                Some("vol_acme_devtools_2_1_0"),
                Some(&format!(
                    "registry.internal/acme/devtools@sha256:{}",
                    "2".repeat(64)
                )),
                None,
            );
            let personal_pub_req = sign_catalog_req(
                &personal_key,
                "org:personal-501",
                "private",
                DdiKind::Rootfs,
                "my-root",
                "0.1.0",
                "pk:personal-501:me",
                1,
                ROOT_DIGEST_A,
                ENCRYPTION_ENCRYPTED,
                Some("org-personal-501"),
                Some("vol_alice_my_root_0_1_0"),
                Some(&format!(
                    "registry.internal/alice/my-root@sha256:{}",
                    "3".repeat(64)
                )),
                None,
            );

            SignedFixtures {
                cold_root,
                official_delegate,
                org_key,
                personal_key,
                trust_json,
                trust_sha384,
                valid_del_json,
                wrong_scope_del_json,
                expired_del_json,
                low_seq_del_json,
                official_pub_req,
                org_pub_req,
                personal_pub_req,
            }
        })
    }

    fn caller(uid: u32, username: &str, session_key: Option<&str>) -> ApiCaller {
        ApiCaller {
            uid,
            username: username.to_owned(),
            sa_principal: None,
            session_key: session_key.map(str::to_owned),
            scope: None,
            cred: None,
        }
    }

    fn seed_root_sudo_session(db: &mut Db) -> String {
        let (_, root_tok) = auth::issue(db, None, 0);
        let root_sess_key = auth::token_hash(&root_tok);
        let mut s = db.session(&root_sess_key).expect("root session");
        s.sudo_until = auth::now() + 3600;
        db.set_session(&root_sess_key, &s);
        root_sess_key
    }

    fn flip_b64_byte(b64: &str) -> String {
        let mut raw = URL_SAFE_NO_PAD.decode(b64).unwrap();
        raw[0] ^= 0x01;
        URL_SAFE_NO_PAD.encode(&raw)
    }

    fn setup_db() -> (Db, ApiCaller, ApiCaller, ApiCaller) {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        test_sql::user(&mut db, 501, "alice");
        test_sql::user(&mut db, 502, "bob");
        let root_sess_key = seed_root_sudo_session(&mut db);
        let root = caller(0, "root", Some(&root_sess_key));
        let alice = caller(501, "alice", None);
        let bob = caller(502, "bob", None);

        let r = create_org_db(
            &mut db,
            &alice,
            CreateOrgReq {
                slug: "acme".into(),
                display_name: "Acme".into(),
            },
            Some(16),
        );
        assert_eq!(r.status, 201, "{:?}", r.body);

        let fx = fixtures();
        let pk_org = create_publisher_key_db(
            &mut db,
            &alice,
            "acme",
            CreatePublisherKeyReq {
                publisher_key_id: Some("pk:acme:ci".into()),
                slug: "ci".into(),
                custody_mode: "offline_ci".into(),
                ml_dsa_87_pk_b64: fx.org_key.dsa_pk_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.org_key.slh_pk_b64.clone(),
                dsa_kid_hex: Some(fx.org_key.dsa_kid.clone()),
                slh_kid_hex: Some(fx.org_key.slh_kid.clone()),
                key_version: Some(1),
                wraps: Vec::new(),
            },
        );
        assert_eq!(pk_org.status, 201, "org key create: {:?}", pk_org.body);

        let pk_priv = create_publisher_key_db(
            &mut db,
            &alice,
            "personal-501",
            CreatePublisherKeyReq {
                publisher_key_id: Some("pk:personal-501:me".into()),
                slug: "me".into(),
                custody_mode: "offline_ci".into(),
                ml_dsa_87_pk_b64: fx.personal_key.dsa_pk_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.personal_key.slh_pk_b64.clone(),
                dsa_kid_hex: Some(fx.personal_key.dsa_kid.clone()),
                slh_kid_hex: Some(fx.personal_key.slh_kid.clone()),
                key_version: Some(1),
                wraps: Vec::new(),
            },
        );
        assert_eq!(pk_priv.status, 201, "personal key create: {:?}", pk_priv.body);

        (db, root, alice, bob)
    }

    #[test]
    fn official_delegation_gates_and_dual_sig_publish() {
        let fx = fixtures();
        let (mut db, root, alice, _bob) = setup_db();
        let root_no_sudo = caller(0, "root", None);

        // Missing OS_IMAGE_TRUST_SHA384 fails closed with 503.
        let r_unpinned = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                rotations: Vec::new(),
                trust_json: Some(fx.trust_json.clone()),
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
            },
            None,
            NOW,
        );
        assert_eq!(r_unpinned.status, 503);

        // Non-root gets 403; root without active pqcSudo gets 403.
        assert_eq!(
            register_delegation_db(
                &mut db,
                &alice,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root_no_sudo,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );

        // Wrong OS_IMAGE_TRUST_SHA384 pin rejected BEFORE parsing JSON (403).
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some("not-even-json".into()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );

        // Wrong scope, expired, and revocation_seq below floor delegations all rejected (403).
        for (label, bad_del) in [
            ("wrong_scope", &fx.wrong_scope_del_json),
            ("expired", &fx.expired_del_json),
            ("low_seq", &fx.low_seq_del_json),
        ] {
            let r = register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(bad_del.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            );
            assert_eq!(r.status, 403, "expected 403 for {label}: {:?}", r.body);
        }

        // Not-yet-valid and expired (cryptographically valid!) delegations rejected (403).
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW - 120,
            )
            .status,
            403
        );
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW + 3600,
            )
            .status,
            403
        );

        // Valid cold-root delegation succeeds (201), duplicate returns 409.
        let ok_del = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                rotations: Vec::new(),
                trust_json: Some(fx.trust_json.clone()),
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(ok_del.status, 201, "{:?}", ok_del.body);
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: None,
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            409
        );

        // GET /api/cloud/trust/delegations shows the active delegation to signed-in callers.
        let list_r = list_delegations_db(&db, &alice, Some(&fx.trust_sha384), false, NOW);
        assert_eq!(list_r.status, 200);
        assert_eq!(list_r.body["delegations"].as_array().unwrap().len(), 1);
        assert_eq!(list_r.body["min_delegation_revocation_seq"], json!(5));

        // Non-root attempting official_public publish gets 403.
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &alice,
                None,
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );

        // Any 3rd-party "public" / "community" scope gets 403 even for root.
        for bad_scope in ["public", "community", "global"] {
            let mut req = fx.org_pub_req.clone();
            req.scope = bad_scope.to_owned();
            assert_eq!(
                publish_catalog_ddi_db(
                    &mut db,
                    &alice,
                    None,
                    req.clone(),
                    Some(&fx.trust_sha384),
                    NOW,
                )
                .status,
                403
            );
            assert_eq!(
                publish_catalog_ddi_db(&mut db, &root, None, req, Some(&fx.trust_sha384), NOW)
                    .status,
                403
            );
        }

        // Root official_public publish succeeds (201) with canonical un-squattable ID.
        let pub_r = publish_catalog_ddi_db(
            &mut db,
            &root,
            None,
            fx.official_pub_req.clone(),
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(pub_r.status, 201, "{:?}", pub_r.body);
        assert_eq!(pub_r.body["item"]["id"], json!("ddi:official_public:os-base:1.0.0"));
        assert_eq!(pub_r.body["item"]["encryption_mode"], json!("public_unencrypted"));

        // Duplicate version rejected with 409 (immutable!).
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root,
                None,
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            409
        );

        // Non-root cannot revoke official delegation; root without sudo cannot revoke; root+sudo can.
        assert_eq!(
            revoke_delegation_db(&mut db, &alice, "del-official-2026-01", true, NOW).status,
            403
        );
        assert_eq!(
            revoke_delegation_db(&mut db, &root_no_sudo, "del-official-2026-01", true, NOW).status,
            403
        );
        let rev_r = revoke_delegation_db(&mut db, &root, "del-official-2026-01", true, NOW);
        assert_eq!(rev_r.status, 200);
        assert_eq!(rev_r.body["min_delegation_revocation_seq"], json!(6));

        // Re-registering the revoked delegation is permanently rejected (403).
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );

        // Claiming the official DDI after its delegation is revoked is rejected (403).
        let claim_after_rev = claim_catalog_ddi_db(
            &mut db,
            &alice,
            "ddi:official_public:os-base:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "base-img".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(claim_after_rev.status, 403);
    }

    #[test]
    fn org_and_private_dual_sig_tamper_rotation_and_isolation() {
        let fx = fixtures();
        let (mut db, root, alice, bob) = setup_db();

        // Single-sig (missing ML-DSA or missing SLH-DSA) rejected (403).
        let mut no_ml = fx.org_pub_req.clone();
        no_ml.mldsa_sig_b64.clear();
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), no_ml, None, NOW).status,
            403
        );
        let mut no_slh = fx.org_pub_req.clone();
        no_slh.slh_sig_b64.clear();
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), no_slh, None, NOW).status,
            403
        );

        // Corrupted ML-DSA-87 or corrupted SLH-DSA-SHA2-256s rejected (403).
        let mut bad_ml = fx.org_pub_req.clone();
        bad_ml.mldsa_sig_b64 = flip_b64_byte(&bad_ml.mldsa_sig_b64);
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), bad_ml, None, NOW).status,
            403
        );
        let mut bad_slh = fx.org_pub_req.clone();
        bad_slh.slh_sig_b64 = flip_b64_byte(&bad_slh.slh_sig_b64);
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), bad_slh, None, NOW).status,
            403
        );

        // Padded base64url signature rejected (403).
        let mut padded_sig = fx.org_pub_req.clone();
        padded_sig.mldsa_sig_b64.push('=');
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), padded_sig, None, NOW).status,
            403
        );

        // Tampered (publisher, scope, root_digest_sha384, key_epoch) rejected.
        let mut t_pub = fx.org_pub_req.clone();
        t_pub.publisher = "org:other".into();
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), t_pub, None, NOW).status,
            400
        );
        let mut t_scope = fx.org_pub_req.clone();
        t_scope.scope = "private".into();
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), t_scope, None, NOW).status,
            400
        );
        let mut t_digest = fx.org_pub_req.clone();
        t_digest.root_digest_sha384 = ROOT_DIGEST_A.into();
        t_digest.manifest_json = t_digest.manifest_json.replace(ROOT_DIGEST_B, ROOT_DIGEST_A);
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), t_digest, None, NOW).status,
            403
        );
        let mut t_epoch = fx.org_pub_req.clone();
        t_epoch.key_epoch = 2;
        t_epoch.manifest_json = t_epoch
            .manifest_json
            .replace("\"key_epoch\":1", "\"key_epoch\":2");
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), t_epoch, None, NOW).status,
            409
        );

        // Private/org attempting public_unencrypted rejected (403).
        let mut t_plain = fx.org_pub_req.clone();
        t_plain.encryption_mode = Some(ENCRYPTION_PUBLIC_UNENCRYPTED.into());
        t_plain.manifest_json = t_plain
            .manifest_json
            .replace(ENCRYPTION_ENCRYPTED, ENCRYPTION_PUBLIC_UNENCRYPTED);
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), t_plain, None, NOW).status,
            403
        );

        // Foreign user Bob and non-member root cannot publish to org:acme (403).
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &bob, Some("acme"), fx.org_pub_req.clone(), None, NOW)
                .status,
            403
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &root, Some("acme"), fx.org_pub_req.clone(), None, NOW)
                .status,
            403
        );

        // Narrow resource pin cannot publish to org catalog (403).
        let mut pinned_alice = caller(501, "alice", None);
        let mut sc = RemoteScope::full();
        sc.namespace_id = Some("ns:acme:default".into());
        pinned_alice.scope = Some(sc);
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &pinned_alice,
                Some("acme"),
                fx.org_pub_req.clone(),
                None,
                NOW,
            )
            .status,
            403
        );

        // rotation_required == 1 key MUST be rejected with 409!
        db.run(
            "UPDATE publisher_keys SET rotation_required = 1 WHERE owner_id = 'org:acme' AND id = 'pk:acme:ci'",
            vec![],
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), fx.org_pub_req.clone(), None, NOW)
                .status,
            409
        );
        db.run(
            "UPDATE publisher_keys SET rotation_required = 0 WHERE owner_id = 'org:acme' AND id = 'pk:acme:ci'",
            vec![],
        );

        // Valid org & personal dual-sig publishes succeed (201).
        let r_org = publish_catalog_ddi_db(
            &mut db,
            &alice,
            Some("acme"),
            fx.org_pub_req.clone(),
            None,
            NOW,
        );
        assert_eq!(r_org.status, 201, "{:?}", r_org.body);
        assert_eq!(r_org.body["item"]["id"], json!("ddi:acme:devtools:2.1.0"));
        assert_eq!(r_org.body["item"]["encryption_mode"], json!("encrypted"));

        let r_priv =
            publish_catalog_ddi_db(&mut db, &alice, None, fx.personal_pub_req.clone(), None, NOW);
        assert_eq!(r_priv.status, 201, "{:?}", r_priv.body);
        assert_eq!(
            r_priv.body["item"]["id"],
            json!("ddi:personal-501:my-root:0.1.0")
        );

        // Cross-tenant isolation: Bob & root get 404 on GET/DELETE and empty list!
        for outsider in [&bob, &root] {
            assert_eq!(
                get_catalog_db(&db, outsider, "ddi:acme:devtools:2.1.0").status,
                404
            );
            assert_eq!(
                get_catalog_db(&db, outsider, "ddi:personal-501:my-root:0.1.0").status,
                404
            );
            assert_eq!(
                revoke_catalog_ddi_db(&mut db, outsider, "ddi:acme:devtools:2.1.0", NOW).status,
                404
            );
            let lst = list_catalog_db(&db, outsider, None, None, None, false);
            assert_eq!(lst.body["items"].as_array().unwrap().len(), 0);
            let lst_f = list_catalog_db(&db, outsider, None, None, Some("acme"), false);
            assert_eq!(lst_f.body["items"].as_array().unwrap().len(), 0);
        }

        // Alice sees both her org and private DDIs.
        let lst_a = list_catalog_db(&db, &alice, None, None, None, false);
        assert_eq!(lst_a.body["items"].as_array().unwrap().len(), 2);

        // Adding Bob as Viewer lets him read org:acme DDI, NOT Alice's private DDI, and NOT revoke.
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "acme",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Viewer,
                },
            )
            .0
            .status,
            200
        );
        assert_eq!(
            get_catalog_db(&db, &bob, "ddi:acme:devtools:2.1.0").status,
            200
        );
        assert_eq!(
            get_catalog_db(&db, &bob, "ddi:personal-501:my-root:0.1.0").status,
            404
        );
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &bob, "ddi:acme:devtools:2.1.0", NOW).status,
            403
        );

        // Soft revoke by Alice succeeds; version remains permanently reserved (409 on re-publish).
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &alice, "ddi:acme:devtools:2.1.0", NOW).status,
            200
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), fx.org_pub_req.clone(), None, NOW)
                .status,
            409
        );
    }

    #[test]
    fn oci_claim_fork_validation_and_public_unencrypted_tightening() {
        let fx = fixtures();
        let (mut db, root, alice, bob) = setup_db();

        // Register official delegation + publish official_public, org, and private DDIs.
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root,
                None,
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), fx.org_pub_req.clone(), None, NOW)
                .status,
            201
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, None, fx.personal_pub_req.clone(), None, NOW)
                .status,
            201
        );

        // Unsigned/unverified OCI ref rejected (403); empty ref rejected (400).
        let unverified = create_sysroot_db(
            &mut db,
            &alice,
            "acme",
            "default",
            CreateSysrootReq {
                slug: "bad-oci".into(),
                display_name: String::new(),
                backing: SysrootBacking::Oci,
                image_ref: Some("docker.io/random/unsigned:latest".into()),
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(unverified.status, 403);

        // Foreign private/org OCI ref rejected for Bob (403, zero leak).
        let foreign_oci = create_sysroot_db(
            &mut db,
            &bob,
            "personal-502",
            "default",
            CreateSysrootReq {
                slug: "steal".into(),
                display_name: String::new(),
                backing: SysrootBacking::Oci,
                image_ref: Some(format!(
                    "registry.internal/acme/devtools@sha256:{}",
                    "2".repeat(64)
                )),
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(foreign_oci.status, 403);

        // H3: Unpinned org OCI claim fails closed with 403 { "error": "publisher_key_not_pinned" }.
        let unpinned_org_claim = create_sysroot_db(
            &mut db,
            &alice,
            "acme",
            "default",
            CreateSysrootReq {
                slug: "devimg".into(),
                display_name: "Dev Image".into(),
                backing: SysrootBacking::Oci,
                image_ref: Some(format!(
                    "registry.internal/acme/devtools@sha256:{}",
                    "2".repeat(64)
                )),
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(unpinned_org_claim.status, 403, "{:?}", unpinned_org_claim.body);
        assert_eq!(
            unpinned_org_claim.body["error"],
            json!("publisher_key_not_pinned")
        );

        // Pin `pk:acme:ci` independently in consuming org `acme` (`scope_org_id = org:acme`).
        assert_eq!(
            create_pin_db(
                &mut db,
                &alice,
                CreatePublisherPinReq {
                    scope_org_id: None,
                    scope_org: Some("acme".into()),
                    subject_org_id: "org:acme".into(),
                    publisher_key_id: "pk:acme:ci".into(),
                    label: "Acme CI key".into(),
                    ml_dsa_87_pk_b64: fx.org_key.dsa_pk_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: fx.org_key.slh_pk_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                },
            )
            .status,
            201
        );

        // B1: Pinned but unmaterialized OCI claim MUST NOT return 201 (409 catalog_backing_not_materialized).
        let unmat_org_claim = create_sysroot_db(
            &mut db,
            &alice,
            "acme",
            "default",
            CreateSysrootReq {
                slug: "devimg".into(),
                display_name: "Dev Image".into(),
                backing: SysrootBacking::Oci,
                image_ref: Some(format!(
                    "registry.internal/acme/devtools@sha256:{}",
                    "2".repeat(64)
                )),
                labels: BTreeMap::new(),
                bootable: false,
            },
        );
        assert_eq!(unmat_org_claim.status, 409, "{:?}", unmat_org_claim.body);
        assert_eq!(
            unmat_org_claim.body["error"],
            json!("catalog_backing_not_materialized")
        );

        // Verified, pinned, materialized org dual-signed OCI claim succeeds (201) with storage_class = os-cowfs-ddi-zk.
        let org_claim = create_sysroot_with_catalog_and_backing_db(
            &mut db,
            &alice,
            "acme",
            "default",
            CreateSysrootReq {
                slug: "devimg".into(),
                display_name: "Dev Image".into(),
                backing: SysrootBacking::Oci,
                image_ref: Some(format!(
                    "registry.internal/acme/devtools@sha256:{}",
                    "2".repeat(64)
                )),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(org_claim.status, 201, "{:?}", org_claim.body);
        assert_eq!(org_claim.body["sysroot"]["storage_class"], json!("os-cowfs-ddi-zk"));
        assert_eq!(org_claim.body["sysroot"]["zk_encrypted"], json!(true));
        assert_eq!(
            org_claim.body["sysroot"]["catalog_id"],
            json!("ddi:acme:devtools:2.1.0")
        );
        assert_eq!(
            org_claim.body["sysroot"]["expected_root_sha384"],
            json!(ROOT_DIGEST_B)
        );
        assert_eq!(
            org_claim.body["sysroot"]["volume_id"],
            json!("sr_acme_default_devimg")
        );

        // Verified official_public same-tenant volume claim by root succeeds (201) with os-cowfs-ddi-public.
        let root_off_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &root,
            "ddi:official_public:os-base:1.0.0",
            ClaimCatalogDdiReq {
                org: "personal-0".into(),
                namespace: "default".into(),
                slug: "official-base".into(),
                display_name: "Official Base".into(),
                labels: BTreeMap::new(),
                bootable: true,
            },
            Some(&fx.trust_sha384),
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(root_off_claim.status, 201, "{:?}", root_off_claim.body);
        assert_eq!(
            root_off_claim.body["sysroot"]["storage_class"],
            json!("os-cowfs-ddi-public")
        );
        assert_eq!(root_off_claim.body["sysroot"]["zk_encrypted"], json!(false));

        // Cross-tenant volume materialization into `acme` is rejected (409); digest-pinned OCI succeeds with null volume_id.
        let alice_cross_vol = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:official_public:os-base:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "official-base".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: true,
            },
            Some(&fx.trust_sha384),
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(alice_cross_vol.status, 409, "{:?}", alice_cross_vol.body);

        let alice_off_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:official_public:os-base:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "official-base".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: true,
            },
            Some(&fx.trust_sha384),
            NOW,
            OciClaimBacking::MaterializedDigestOci {
                image_ref: format!("registry.internal/official/os-base@sha256:{}", "e".repeat(64)),
            },
        );
        assert_eq!(alice_off_claim.status, 201, "{:?}", alice_off_claim.body);
        assert_eq!(
            alice_off_claim.body["sysroot"]["storage_class"],
            json!("os-cowfs-ddi-public")
        );
        assert!(alice_off_claim.body["sysroot"]["volume_id"].is_null());
        assert!(alice_off_claim.body["sysroot"]["tenant"].is_null());

        // Create plain cowfs sysroots for both alice (org) and root (personal).
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &alice,
                "acme",
                "default",
                CreateSysrootReq {
                    slug: "privcow".into(),
                    display_name: String::new(),
                    backing: SysrootBacking::Cowfs,
                    image_ref: None,
                    labels: BTreeMap::new(),
                    bootable: false,
                },
            )
            .status,
            201
        );
        assert_eq!(
            create_sysroot_db(
                &mut db,
                &root,
                "personal-0",
                "default",
                CreateSysrootReq {
                    slug: "rootpriv".into(),
                    display_name: String::new(),
                    backing: SysrootBacking::Cowfs,
                    image_ref: None,
                    labels: BTreeMap::new(),
                    bootable: false,
                },
            )
            .status,
            201
        );

        // CRITICAL `allow_public_unencrypted` tightening checks:
        // 1. Alice's org cowfs sysroot -> FALSE!
        let mut s = RemoteScope::full();
        let tg_alice_cow = authorize_tenant(
            &db,
            501,
            false,
            None,
            &mut s,
            None,
            Some("org-acme"),
            true,
            TenantService::Volume {
                volume_id: Some("sr_acme_default_privcow"),
            },
        )
        .unwrap();
        assert!(!tg_alice_cow.allow_public_unencrypted);

        // 2. Alice's org OCI sysroot -> FALSE!
        let mut s = RemoteScope::full();
        let tg_alice_oci = authorize_tenant(
            &db,
            501,
            false,
            None,
            &mut s,
            None,
            Some("org-acme"),
            true,
            TenantService::Volume {
                volume_id: Some("sr_acme_default_devimg"),
            },
        )
        .unwrap();
        assert!(!tg_alice_oci.allow_public_unencrypted);

        // 3. Alice's org claim of official_public -> FALSE (non-root can never init plaintext storage!).
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-acme",
            Some("sr_acme_default_official-base"),
            Some("sr:acme:default:official-base"),
            501,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW,
        ));

        // 4. Root's OWN private cowfs sysroot -> FALSE!
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("sr_personal-0_default_rootpriv"),
            Some("sr:personal-0:default:rootpriv"),
            0,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW,
        ));

        // 5. Root's direct official_public catalog volume with valid delegation -> TRUE!
        assert!(volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("vol_official_os_base_1_0_0"),
            None,
            0,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW,
        ));

        // 6. Root's official_public OCI claim with valid delegation -> TRUE!
        assert!(volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("sr_personal-0_default_official-base"),
            Some("sr:personal-0:default:official-base"),
            0,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW,
        ));

        // 7. Root's official_public volume when delegation expired -> FALSE!
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("vol_official_os_base_1_0_0"),
            None,
            0,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW + 4000,
        ));

        // 8. Root's official_public volume with wrong pin -> FALSE!
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("vol_official_os_base_1_0_0"),
            None,
            0,
            None,
            false,
            Some(ROOT_DIGEST_A),
            NOW,
        ));

        // 9. Root SA or node credential -> FALSE!
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("vol_official_os_base_1_0_0"),
            None,
            0,
            Some("serviceAccount:personal-0:bot"),
            false,
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("vol_official_os_base_1_0_0"),
            None,
            0,
            None,
            true,
            Some(&fx.trust_sha384),
            NOW,
        ));

        // 10. OCI fork source validation passes while active, fails (403) once revoked!
        let sr = crate::tenancy::get_sysroot_by_id(&db, "sr:acme:default:devimg").unwrap();
        let fork_ok = validate_oci_fork_source_db(&db, &alice, &sr, Some(&fx.trust_sha384), NOW);
        assert!(fork_ok.is_ok(), "fork validation failed: {:?}", fork_ok);
        let (cid, root_sha) = fork_ok.unwrap();
        assert_eq!(cid, "ddi:acme:devtools:2.1.0");
        assert_eq!(root_sha, ROOT_DIGEST_B);

        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &alice, "ddi:acme:devtools:2.1.0", NOW).status,
            200
        );
        let fork_rev = validate_oci_fork_source_db(&db, &alice, &sr, Some(&fx.trust_sha384), NOW);
        assert_eq!(fork_rev.unwrap_err().status, 403);

        // Revoking the official catalog entry also drops allow_public_unencrypted to FALSE!
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &root, "ddi:official_public:os-base:1.0.0", NOW).status,
            200
        );
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("vol_official_os_base_1_0_0"),
            None,
            0,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW,
        ));
    }

    #[test]
    fn canonical_id_squatting_blocked() {
        // `_` is rejected by `valid_slug`, so no user org can squat `ddi:official_public:*`.
        assert!(!valid_slug(OFFICIAL_ID_SEGMENT));
        assert!(valid_catalog_id("ddi:official_public:os-base:1.0.0"));
        assert!(valid_catalog_id("ddi:acme:devtools:2.1.0-rc.1+build7"));
        assert!(!valid_catalog_id("ddi:official_public:../escape:1.0.0"));
        assert!(!valid_catalog_id("ddi:acme:devtools:.."));
        assert!(!valid_catalog_id("ddi:acme:devtools:.hidden"));
        assert!(!valid_catalog_id("ddi:acme:devtools:1.0:extra"));
        assert!(!valid_catalog_id("pk:acme:devtools:1.0"));
    }

    #[test]
    fn transcript_layouts_match_frozen_contract_byte_for_byte() {
        let fx = fixtures();
        let manifest: CatalogDdiManifestV4 =
            serde_json::from_str(&fx.org_pub_req.manifest_json).unwrap();
        let got = catalog_ddi_v4_transcript(&manifest, fx.org_pub_req.manifest_json.as_bytes());
        let expected_digest = Sha384::digest(fx.org_pub_req.manifest_json.as_bytes());
        let expected = pqc_common::encode_fields(&[
            b"os.catalog.ddi.v4",
            b"4",
            b"org:acme",
            b"org",
            b"sysext",
            b"devtools",
            b"2.1.0",
            b"pk:acme:ci",
            &1u32.to_be_bytes(),
            ROOT_DIGEST_B.as_bytes(),
            expected_digest.as_slice(),
        ]);
        assert_eq!(got, expected);

        let signed: SignedColdRootDelegationV4 =
            serde_json::from_str(&fx.valid_del_json).unwrap();
        let d = &signed.delegation;
        let dsa_pk = URL_SAFE_NO_PAD.decode(&d.ml_dsa_87_pk_b64).unwrap();
        let slh_pk = URL_SAFE_NO_PAD.decode(&d.slh_dsa_sha2_256s_pk_b64).unwrap();
        assert_eq!(dsa_pk.len(), 2592);
        assert_eq!(slh_pk.len(), 64);
        let got_del = delegation_v4_transcript(d, &dsa_pk, &slh_pk);
        let expected_del = pqc_common::encode_fields(&[
            b"os.delegation.v4",
            b"4",
            d.delegation_id.as_bytes(),
            b"official_public",
            b"root",
            d.publisher_key_id.as_bytes(),
            &d.key_epoch.to_be_bytes(),
            d.dsa_kid_hex.as_bytes(),
            d.slh_kid_hex.as_bytes(),
            &d.not_before.to_be_bytes(),
            &d.expires_at.to_be_bytes(),
            &d.revocation_seq.to_be_bytes(),
            &dsa_pk,
            &slh_pk,
        ]);
        assert_eq!(got_del, expected_del);
        // Verify real cold_root signature field matches expected key IDs.
        assert_eq!(signed.signature.mldsa.key, fx.cold_root.dsa_kid);
        assert_eq!(signed.signature.slh.key, fx.cold_root.slh_kid);
        assert_eq!(d.dsa_kid_hex, fx.official_delegate.dsa_kid);
        assert_eq!(d.slh_kid_hex, fx.official_delegate.slh_kid);
    }

    #[test]
    fn phase2_hygiene_strict_json_corrupted_delegation_and_revoked_pubkeys() {
        let fx = fixtures();
        let (mut db, root, alice, _bob) = setup_db();

        // Corrupted ML-DSA-87 and SLH-DSA-SHA2-256s cold-root signatures on delegation rejected (403).
        let parsed_del: SignedColdRootDelegationV4 =
            serde_json::from_str(&fx.valid_del_json).unwrap();
        let mut bad_ml_del = parsed_del.clone();
        bad_ml_del.signature.mldsa.signature = flip_b64_byte(&bad_ml_del.signature.mldsa.signature);
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: None,
                    delegation: Some(bad_ml_del),
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        let mut bad_slh_del = parsed_del.clone();
        bad_slh_del.signature.slh.signature = flip_b64_byte(&bad_slh_del.signature.slh.signature);
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: None,
                    delegation: Some(bad_slh_del),
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );

        // Unknown fields rejected on request/manifest/delegation structs (`deny_unknown_fields`).
        assert!(os_image::parse::<ClaimCatalogDdiReq>(
            br#"{"org":"acme","namespace":"default","slug":"x","extra":1}"#
        )
        .is_err());
        assert!(os_image::parse::<RegisterDelegationReq>(br#"{"unknown":true}"#).is_err());
        let dup_manifest = format!(
            "{{\"schema_version\":4,\"schema_version\":4,{}}}",
            fx.org_pub_req
                .manifest_json
                .trim_start_matches("{\"schema_version\":4,")
        );
        let mut dup_req = fx.org_pub_req.clone();
        dup_req.manifest_json = dup_manifest;
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), dup_req, None, NOW).status,
            400
        );

        // official_public rejected on org-scoped route; org mismatch rejected (400).
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root,
                Some("acme"),
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        let mut mismatch_org = fx.org_pub_req.clone();
        mismatch_org.org = Some("other".into());
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), mismatch_org, None, NOW).status,
            400
        );

        // Cross-tenant volume spoofing rejected (403).
        let mut spoof_tenant = fx.org_pub_req.clone();
        spoof_tenant.tenant = Some("org-victim".into());
        spoof_tenant.manifest_json = spoof_tenant
            .manifest_json
            .replace("org-acme", "org-victim");
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), spoof_tenant, None, NOW).status,
            403
        );

        // Org-pinned root process token cannot publish official_public; unpinned token with
        // registry_push can publish official_public once delegation is registered.
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );
        let mut root_org_pinned = caller(0, "root", None);
        let mut sc_pin = RemoteScope::full();
        sc_pin.org_id = Some("org:personal-0".into());
        root_org_pinned.scope = Some(sc_pin);
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root_org_pinned,
                None,
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        let mut root_no_push = caller(0, "root", None);
        let mut sc_nopush = RemoteScope::full();
        sc_nopush.registry_push = false;
        root_no_push.scope = Some(sc_nopush);
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root_no_push,
                None,
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        let mut root_tok = caller(0, "root", None);
        root_tok.scope = Some(RemoteScope::full());
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root_tok,
                None,
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );

        // Revoking an org's publisher key blocks claiming previously published org DDIs (403).
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), fx.org_pub_req.clone(), None, NOW)
                .status,
            201
        );
        db.run(
            "UPDATE publisher_keys SET status = 'revoked', revoked_at = ? WHERE owner_id = 'org:acme' AND id = 'pk:acme:ci'",
            vec![int(NOW)],
        );
        let claim_rev_key = claim_catalog_ddi_db(
            &mut db,
            &alice,
            "ddi:acme:devtools:2.1.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "after-rev".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
        );
        assert_eq!(claim_rev_key.status, 403);

        // Single-pass decode_cloud_path_segments handles percent-encoded canonical catalog IDs
        // and rejects traversal / `%2f` / `%00` / `%5c`.
        let segs = crate::tenancy::decode_cloud_path_segments(
            "/api/cloud/catalog/ddi%3Aofficial_public%3Aos-base%3A1.0.0/claim",
        )
        .unwrap();
        assert_eq!(
            segs,
            vec!["catalog", "ddi:official_public:os-base:1.0.0", "claim"]
        );
        assert!(
            crate::tenancy::decode_cloud_path_segments("/api/cloud/catalog/ddi%2Fescape").is_err()
        );
        assert!(crate::tenancy::decode_cloud_path_segments("/api/cloud/catalog/..").is_err());

        // Org deletion soft-revokes all org catalog_ddis rows.
        soft_revoke_org_catalog_ddis(&mut db, "org:acme", NOW + 10);
        let item = get_catalog_db(&db, &alice, "ddi:acme:devtools:2.1.0");
        assert_eq!(item.status, 200);
        assert_eq!(item.body["item"]["revoked"], json!(true));
    }

    #[test]
    fn cross_crate_byte_parity_os_image_and_pqc_auth_wrapped_dual_sigs() {
        use pqc_auth::publisher_key::{
            PublisherWrapRecipient, generate_publisher_key_wrapped,
            sign_wrapped_publisher_dual_ctx,
        };

        // Helper: reconstruct FIPS 205 128-byte SLH-DSA-SHA2-256s secret key
        // (SK.seed || SK.prf || PK.seed || PK.root) from a PublisherKeyBundle.
        let bundle_to_slh_sk = |bundle: &PublisherKeyBundle| -> [u8; 128] {
            let pk = bundle.public_keys();
            assert_eq!(pk.slh_dsa_sha2_256s_pk.len(), 64);
            assert_eq!(&pk.slh_dsa_sha2_256s_pk[..32], &bundle.slh_dsa_pk_seed);
            let mut sk = [0u8; 128];
            sk[0..32].copy_from_slice(&bundle.slh_dsa_sk_seed);
            sk[32..64].copy_from_slice(&bundle.slh_dsa_sk_prf);
            sk[64..128].copy_from_slice(&pk.slh_dsa_sha2_256s_pk);
            assert_eq!(
                os_image::slh_dsa_public_key_from_secret(&sk).unwrap(),
                pk.slh_dsa_sha2_256s_pk
            );
            assert_eq!(
                os_image::mldsa87_public_key_from_seed(&bundle.ml_dsa_87_seed),
                pk.ml_dsa_87_pk
            );
            assert_eq!(
                os_image::key_id_hex(ALG_ML_DSA_87, &pk.ml_dsa_87_pk),
                pk.dsa_kid_hex
            );
            assert_eq!(
                os_image::key_id_hex(ALG_SLH_DSA_SHA2_256S, &pk.slh_dsa_sha2_256s_pk),
                pk.slh_kid_hex
            );
            sk
        };

        let (mut db, root, alice, _bob) = setup_db();
        let fx = fixtures();

        // 1. Official cold-root delegation signed via `os_image::sign_cold_root_delegation_v4`
        //    + official_public DDI signed via `os_image::sign_catalog_ddi_v4`.
        let root_fx = &fx.cold_root;
        let root_slh_sk = bundle_to_slh_sk(&root_fx.bundle);
        let del_fx = &fx.official_delegate;
        let del_slh_sk = bundle_to_slh_sk(&del_fx.bundle);

        let mut img_trust = os_image::Trust {
            format: TRUST_FORMAT.into(),
            version: os_image::TRUST_VERSION,
            epoch: 1,
            min_release_seq: 1,
            root_mldsa_keys: BTreeMap::new(),
            root_slh_keys: BTreeMap::new(),
            release_keys: BTreeMap::new(),
            release_slh_keys: BTreeMap::new(),
            revoked: BTreeSet::new(),
            min_delegation_revocation_seq: 7,
            revoked_delegations: BTreeSet::new(),
            delegations: Vec::new(),
            homed_keys: BTreeMap::new(),
        };
        img_trust
            .root_mldsa_keys
            .insert(
                root_fx.dsa_kid.clone(),
                os_image::TrustKeyEntry {
                    alg: ALG_ML_DSA_87.into(),
                    public_key: root_fx.dsa_pk_b64.clone(),
                },
            );
        img_trust
            .root_slh_keys
            .insert(
                root_fx.slh_kid.clone(),
                os_image::TrustKeyEntry {
                    alg: ALG_SLH_DSA_SHA2_256S.into(),
                    public_key: root_fx.slh_pk_b64.clone(),
                },
            );
        let trust_json = serde_json::to_string(&img_trust).unwrap();
        let trust_sha384 = sha384_hex(trust_json.as_bytes());

        let img_delegation = os_image::ColdRootDelegationV4 {
            version: os_image::DELEGATION_VERSION,
            delegation_id: "del-parity-2026".into(),
            scope: os_image::CatalogScope::OfficialPublic.as_str().into(),
            publisher: os_image::OFFICIAL_PUBLISHER.into(),
            publisher_key_id: "pk:official:parity".into(),
            key_epoch: 2,
            ml_dsa_87_pk_b64: del_fx.dsa_pk_b64.clone(),
            dsa_kid_hex: del_fx.dsa_kid.clone(),
            slh_dsa_sha2_256s_pk_b64: del_fx.slh_pk_b64.clone(),
            slh_kid_hex: del_fx.slh_kid.clone(),
            not_before: NOW - 60,
            expires_at: NOW + 3600,
            revocation_seq: 7,
        };
        let signed_del = os_image::sign_cold_root_delegation_v4(
            img_delegation,
            &root_fx.bundle.ml_dsa_87_seed,
            &root_slh_sk,
        )
        .expect("os_image sign_cold_root_delegation_v4");
        let signed_del_json = serde_json::to_string(&signed_del).unwrap();

        let reg_res = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                rotations: Vec::new(),
                trust_json: Some(trust_json),
                delegation_json: Some(signed_del_json),
                delegation: None,
            },
            Some(&trust_sha384),
            NOW,
        );
        assert_eq!(reg_res.status, 201, "delegation parity failed: {:?}", reg_res.body);

        let official_manifest = os_image::CatalogDdiManifestV4 {
            schema_version: os_image::CATALOG_DDI_VERSION,
            publisher: "root".into(),
            scope: os_image::CatalogScope::OfficialPublic,
            kind: os_image::DdiKind::Rootfs,
            slug: "parity-base".into(),
            version: "1.0.0".into(),
            publisher_key_id: "pk:official:parity".into(),
            key_epoch: 2,
            root_digest_sha384: ROOT_DIGEST_A.into(),
            encryption_mode: Some(ENCRYPTION_PUBLIC_UNENCRYPTED.into()),
            oci_ref: Some(format!(
                "registry.internal/official/parity-base@sha256:{}",
                "1".repeat(64)
            )),
            volume_id: Some("vol_official_parity_base".into()),
            tenant: Some("org-personal-0".into()),
            description: Some("Cross-crate parity DDI".into()),
            architecture: Some("wasm32-wasix".into()),
            size_bytes: Some(8192),
            created_at: Some(NOW),
            release_seq: Some(1),
        };
        let official_manifest_json = serde_json::to_string(&official_manifest).unwrap();
        let official_sig = os_image::sign_catalog_ddi_v4(
            official_manifest_json.as_bytes(),
            &del_fx.bundle.ml_dsa_87_seed,
            &del_slh_sk,
        )
        .expect("os_image sign_catalog_ddi_v4");

        // Verify worker transcript matches `os_image::catalog_ddi_v4_transcript` byte-for-byte.
        let worker_official_manifest: CatalogDdiManifestV4 =
            os_image::parse(official_manifest_json.as_bytes()).unwrap();
        assert_eq!(
            catalog_ddi_v4_transcript(&worker_official_manifest, official_manifest_json.as_bytes()),
            os_image::catalog_ddi_v4_transcript(
                &official_manifest,
                official_manifest_json.as_bytes()
            )
            .unwrap()
        );

        let official_req = PublishCatalogDdiReq {
            publisher: "root".into(),
            scope: "official_public".into(),
            kind: "rootfs".into(),
            slug: "parity-base".into(),
            version: "1.0.0".into(),
            publisher_key_id: "pk:official:parity".into(),
            key_epoch: 2,
            root_digest_sha384: ROOT_DIGEST_A.into(),
            manifest_json: official_manifest_json,
            mldsa_sig_b64: official_sig.mldsa.signature.clone(),
            slh_sig_b64: official_sig.slh.signature.clone(),
            org: None,
            tenant: Some("org-personal-0".into()),
            volume_id: Some("vol_official_parity_base".into()),
            oci_ref: Some(format!(
                "registry.internal/official/parity-base@sha256:{}",
                "1".repeat(64)
            )),
            delegation_id: Some("del-parity-2026".into()),
            encryption_mode: Some(ENCRYPTION_PUBLIC_UNENCRYPTED.into()),
        };

        // Tampering any of (publisher, scope, root_digest_sha384, key_epoch, publisher_key_id)
        // on the official DDI must be rejected.
        for (label, mutate) in [
            (
                "publisher",
                Box::new(|m: &mut serde_json::Value, r: &mut PublishCatalogDdiReq| {
                    m["publisher"] = json!("org:acme");
                    r.publisher = "org:acme".into();
                }) as Box<dyn Fn(&mut serde_json::Value, &mut PublishCatalogDdiReq)>,
            ),
            (
                "scope",
                Box::new(|m, r| {
                    m["scope"] = json!("org");
                    r.scope = "org".into();
                }),
            ),
            (
                "root_digest_sha384",
                Box::new(|m, r| {
                    m["root_digest_sha384"] = json!(ROOT_DIGEST_B);
                    r.root_digest_sha384 = ROOT_DIGEST_B.into();
                }),
            ),
            (
                "key_epoch",
                Box::new(|m, r| {
                    m["key_epoch"] = json!(3);
                    r.key_epoch = 3;
                }),
            ),
            (
                "publisher_key_id",
                Box::new(|m, r| {
                    m["publisher_key_id"] = json!("pk:official:other");
                    r.publisher_key_id = "pk:official:other".into();
                }),
            ),
        ] {
            let mut tampered = official_req.clone();
            let mut m: serde_json::Value = serde_json::from_str(&tampered.manifest_json).unwrap();
            mutate(&mut m, &mut tampered);
            tampered.manifest_json = serde_json::to_string(&m).unwrap();
            let res = publish_catalog_ddi_db(
                &mut db,
                &root,
                None,
                tampered,
                Some(&trust_sha384),
                NOW,
            );
            assert!(
                matches!(res.status, 400 | 403 | 409),
                "expected tampered official {label} rejection, got {}: {:?}",
                res.status,
                res.body
            );
        }

        let ok_off = publish_catalog_ddi_db(
            &mut db,
            &root,
            None,
            official_req,
            Some(&trust_sha384),
            NOW,
        );
        assert_eq!(ok_off.status, 201, "official parity publish failed: {:?}", ok_off.body);

        // 2. Org DDI signed via `pqc_auth::publisher_key::sign_wrapped_publisher_dual_ctx`
        //    (the exact browser vault-host unwrap + dual-sign path).
        let mut user_bundle_bytes = [0u8; 96];
        for (i, b) in user_bundle_bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17).wrapping_add(0x23);
        }
        let mut alice_kem_seed = [0u8; 64];
        alice_kem_seed.copy_from_slice(&user_bundle_bytes[0..64]);
        let mut alice_dsa_seed = [0u8; 32];
        alice_dsa_seed.copy_from_slice(&user_bundle_bytes[64..96]);
        let (alice_ek_b64, alice_vk_b64) =
            pqc_auth::derive_public_keys_from_bundle_bytes(&user_bundle_bytes).unwrap();
        let alice_ek = URL_SAFE_NO_PAD.decode(&alice_ek_b64).unwrap();
        let alice_vk = URL_SAFE_NO_PAD.decode(&alice_vk_b64).unwrap();
        let alice_kem_kid = pqc_auth::dek_wrap::volume_key_id_hex(&alice_ek);

        let wrapped_gen = generate_publisher_key_wrapped(
            "pk:acme:vault",
            "org:acme",
            1,
            &[PublisherWrapRecipient {
                uid: Some(501),
                kem_kid_hex: Some(alice_kem_kid),
                kem_pk_b64: alice_ek_b64,
            }],
            &alice_dsa_seed,
        )
        .expect("generate wrapped publisher key");

        let pk_vault = create_publisher_key_db(
            &mut db,
            &alice,
            "acme",
            CreatePublisherKeyReq {
                publisher_key_id: Some("pk:acme:vault".into()),
                slug: "vault".into(),
                custody_mode: "offline_ci".into(),
                ml_dsa_87_pk_b64: wrapped_gen.ml_dsa_87_pk_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: wrapped_gen.slh_dsa_sha2_256s_pk_b64.clone(),
                dsa_kid_hex: Some(wrapped_gen.dsa_kid_hex.clone()),
                slh_kid_hex: Some(wrapped_gen.slh_kid_hex.clone()),
                key_version: Some(1),
                wraps: Vec::new(),
            },
        );
        assert_eq!(pk_vault.status, 201, "vault key create: {:?}", pk_vault.body);

        let org_manifest = os_image::CatalogDdiManifestV4 {
            schema_version: os_image::CATALOG_DDI_VERSION,
            publisher: "org:acme".into(),
            scope: os_image::CatalogScope::Org,
            kind: os_image::DdiKind::Sysext,
            slug: "vault-ext".into(),
            version: "1.2.3".into(),
            publisher_key_id: "pk:acme:vault".into(),
            key_epoch: 1,
            root_digest_sha384: ROOT_DIGEST_B.into(),
            encryption_mode: Some(ENCRYPTION_ENCRYPTED.into()),
            oci_ref: Some(format!(
                "registry.internal/acme/vault-ext@sha256:{}",
                "2".repeat(64)
            )),
            volume_id: Some("vol_acme_vault_ext".into()),
            tenant: Some("org-acme".into()),
            description: Some("Vault-signed sysext".into()),
            architecture: Some("wasm32-wasix".into()),
            size_bytes: Some(16384),
            created_at: Some(NOW),
            release_seq: None,
        };
        let org_manifest_json = serde_json::to_string(&org_manifest).unwrap();
        let org_transcript =
            os_image::catalog_ddi_v4_transcript(&org_manifest, org_manifest_json.as_bytes())
                .unwrap();

        let (pubkeys, ml_sig, slh_sig) = sign_wrapped_publisher_dual_ctx(
            &wrapped_gen.wraps[0],
            "pk:acme:vault",
            "org:acme",
            1,
            &alice_kem_seed,
            &alice_ek,
            &alice_vk,
            &org_transcript,
            os_image::SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
        )
        .expect("pqc_auth sign_wrapped_publisher_dual_ctx");
        let ml_sig_b64 = URL_SAFE_NO_PAD.encode(&ml_sig);
        let slh_sig_b64 = URL_SAFE_NO_PAD.encode(&slh_sig);

        // Confirm `os_image::verify_catalog_ddi_v4` accepts the `pqc_auth` wrapped dual sig too!
        let dual_sig = os_image::DualSignatureV4 {
            version: os_image::SIGNATURE_VERSION,
            domain: os_image::SIGNING_DOMAIN_CATALOG_DDI_V4.into(),
            mldsa: os_image::Detached {
                format: DETACHED_FORMAT.into(),
                version: os_image::SIGNATURE_VERSION,
                alg: ALG_ML_DSA_87.into(),
                key: pubkeys.dsa_kid_hex.clone(),
                signature: ml_sig_b64.clone(),
            },
            slh: os_image::Detached {
                format: DETACHED_FORMAT.into(),
                version: os_image::SIGNATURE_VERSION,
                alg: ALG_SLH_DSA_SHA2_256S.into(),
                key: pubkeys.slh_kid_hex.clone(),
                signature: slh_sig_b64.clone(),
            },
        };
        os_image::verify_catalog_ddi_v4(
            org_manifest_json.as_bytes(),
            &dual_sig,
            &pubkeys.ml_dsa_87_pk,
            &pubkeys.slh_dsa_sha2_256s_pk,
        )
        .expect("os_image accepts pqc_auth dual signature");

        let org_req = PublishCatalogDdiReq {
            publisher: "org:acme".into(),
            scope: "org".into(),
            kind: "sysext".into(),
            slug: "vault-ext".into(),
            version: "1.2.3".into(),
            publisher_key_id: "pk:acme:vault".into(),
            key_epoch: 1,
            root_digest_sha384: ROOT_DIGEST_B.into(),
            manifest_json: org_manifest_json,
            mldsa_sig_b64: ml_sig_b64,
            slh_sig_b64,
            org: Some("acme".into()),
            tenant: Some("org-acme".into()),
            volume_id: Some("vol_acme_vault_ext".into()),
            oci_ref: Some(format!(
                "registry.internal/acme/vault-ext@sha256:{}",
                "2".repeat(64)
            )),
            delegation_id: None,
            encryption_mode: Some(ENCRYPTION_ENCRYPTED.into()),
        };

        // Tampering any of (publisher, scope, root_digest_sha384, key_epoch, publisher_key_id)
        // on the wrapped-key org DDI must be rejected!
        for (label, mutate) in [
            (
                "publisher",
                Box::new(|m: &mut serde_json::Value, r: &mut PublishCatalogDdiReq| {
                    m["publisher"] = json!("org:personal-501");
                    r.publisher = "org:personal-501".into();
                }) as Box<dyn Fn(&mut serde_json::Value, &mut PublishCatalogDdiReq)>,
            ),
            (
                "scope",
                Box::new(|m, r| {
                    m["scope"] = json!("private");
                    r.scope = "private".into();
                }),
            ),
            (
                "root_digest_sha384",
                Box::new(|m, r| {
                    m["root_digest_sha384"] = json!(ROOT_DIGEST_A);
                    r.root_digest_sha384 = ROOT_DIGEST_A.into();
                }),
            ),
            (
                "key_epoch",
                Box::new(|m, r| {
                    m["key_epoch"] = json!(2);
                    r.key_epoch = 2;
                }),
            ),
            (
                "publisher_key_id",
                Box::new(|m, r| {
                    m["publisher_key_id"] = json!("pk:acme:ci");
                    r.publisher_key_id = "pk:acme:ci".into();
                }),
            ),
        ] {
            let mut tampered = org_req.clone();
            let mut m: serde_json::Value = serde_json::from_str(&tampered.manifest_json).unwrap();
            mutate(&mut m, &mut tampered);
            tampered.manifest_json = serde_json::to_string(&m).unwrap();
            // Even with the SAME keypair, os_image::verify_catalog_ddi_v4 MUST reject every tampered field!
            assert!(
                os_image::verify_catalog_ddi_v4(
                    tampered.manifest_json.as_bytes(),
                    &dual_sig,
                    &pubkeys.ml_dsa_87_pk,
                    &pubkeys.slh_dsa_sha2_256s_pk,
                )
                .is_err(),
                "expected os_image dual-sig rejection for tampered {label}"
            );
            let res = publish_catalog_ddi_db(&mut db, &alice, Some("acme"), tampered, None, NOW);
            assert!(
                matches!(res.status, 400 | 403 | 409),
                "expected tampered org {label} rejection, got {}: {:?}",
                res.status,
                res.body
            );
            if matches!(label, "root_digest_sha384" | "publisher_key_id") {
                assert_eq!(res.status, 403, "expected 403 sig failure for {label}: {:?}", res.body);
            }
        }

        let ok_org = publish_catalog_ddi_db(&mut db, &alice, Some("acme"), org_req, None, NOW);
        assert_eq!(ok_org.status, 201, "org vault parity publish failed: {:?}", ok_org.body);
    }

    #[test]
    fn phase3_r2_b1_h3_h4_h5_h6_security_closures() {
        let fx = fixtures();
        let (mut db, root, alice, bob) = setup_db();

        // --- B1: digest-pinned OCI reference parsing ---
        let good_sha = "0123456789abcdef".repeat(4);
        assert_eq!(
            parse_digest_pinned_oci_ref(&format!("registry.internal/acme/app@sha256:{good_sha}")),
            Some((
                format!("registry.internal/acme/app@sha256:{good_sha}"),
                good_sha.clone(),
            ))
        );
        assert_eq!(
            parse_digest_pinned_oci_ref(&format!("oci:acme/app@sha256:{good_sha}")),
            Some((format!("acme/app@sha256:{good_sha}"), good_sha.clone()))
        );
        for bad in [
            "registry.internal/acme/app:1.0.0",
            "ddi:acme:app:1.0.0",
            "registry.internal/acme/app@sha256:SHORT",
            &format!("registry.internal/acme/app@sha256:{}", "A".repeat(64)),
            &format!("registry.internal/../app@sha256:{good_sha}"),
            &format!("localhost:5000/acme/app@sha256:{good_sha}"),
        ] {
            assert!(
                parse_digest_pinned_oci_ref(bad).is_none(),
                "expected invalid digest-pinned OCI ref: {bad}"
            );
        }

        // Publish org DDI (`org:acme`) + create second org `beta` shared by Alice (owner) & Bob (member).
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), fx.org_pub_req.clone(), None, NOW)
                .status,
            201
        );
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "beta".into(),
                    display_name: "Beta Workspace".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "beta",
                UpsertMemberReq {
                    username: bob.username.clone(),
                    role: OrgRole::Member,
                },
            )
            .0
            .status,
            200
        );

        // --- H3: Cross-scope pin isolation, decoy key mismatch, revocation, and exact 403 code ---
        // 1. Unpinned claim fails 403 { "error": "publisher_key_not_pinned" }.
        let r_unpinned = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:acme:devtools:2.1.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "dt1".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(r_unpinned.status, 403, "{:?}", r_unpinned.body);
        assert_eq!(r_unpinned.body["error"], json!("publisher_key_not_pinned"));

        // 2. Pinning ONLY in Alice's personal scope does NOT satisfy `org:acme` claim!
        let personal_pin = create_pin_db(
            &mut db,
            &alice,
            CreatePublisherPinReq {
                scope_org_id: None,
                scope_org: None,
                subject_org_id: "org:acme".into(),
                publisher_key_id: "pk:acme:ci".into(),
                label: "Personal scope only".into(),
                ml_dsa_87_pk_b64: fx.org_key.dsa_pk_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.org_key.slh_pk_b64.clone(),
                dsa_kid_hex: None,
                slh_kid_hex: None,
            },
        );
        assert_eq!(personal_pin.status, 201, "{:?}", personal_pin.body);
        let r_wrong_scope_pin = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:acme:devtools:2.1.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "dt1".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(r_wrong_scope_pin.status, 403);
        assert_eq!(
            r_wrong_scope_pin.body["error"],
            json!("publisher_key_not_pinned")
        );

        // 3. Pinning a mismatched decoy dual key in `org:acme` fails closed (403 publisher_key_not_pinned).
        let decoy_pin = create_pin_db(
            &mut db,
            &alice,
            CreatePublisherPinReq {
                scope_org_id: None,
                scope_org: Some("acme".into()),
                subject_org_id: "org:acme".into(),
                publisher_key_id: "pk:acme:ci".into(),
                label: "Decoy key".into(),
                ml_dsa_87_pk_b64: fx.personal_key.dsa_pk_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.personal_key.slh_pk_b64.clone(),
                dsa_kid_hex: None,
                slh_kid_hex: None,
            },
        );
        assert_eq!(decoy_pin.status, 201);
        let decoy_pin_id = decoy_pin.body["pin"]["id"].as_str().unwrap().to_owned();
        let r_decoy = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:acme:devtools:2.1.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "dt1".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(r_decoy.status, 403);
        assert_eq!(r_decoy.body["error"], json!("publisher_key_not_pinned"));
        assert_eq!(delete_pin_db(&mut db, &alice, &decoy_pin_id).status, 200);

        // 4. Pinning authentic dual key in `org:acme` succeeds (201) when materialized, 409 when unmaterialized.
        let acme_pin = create_pin_db(
            &mut db,
            &alice,
            CreatePublisherPinReq {
                scope_org_id: Some("org:acme".into()),
                scope_org: None,
                subject_org_id: "org:acme".into(),
                publisher_key_id: "pk:acme:ci".into(),
                label: "Real Acme key".into(),
                ml_dsa_87_pk_b64: fx.org_key.dsa_pk_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.org_key.slh_pk_b64.clone(),
                dsa_kid_hex: None,
                slh_kid_hex: None,
            },
        );
        assert_eq!(acme_pin.status, 201, "{:?}", acme_pin.body);
        let acme_pin_id = acme_pin.body["pin"]["id"].as_str().unwrap().to_owned();

        let r_unmat = claim_catalog_ddi_db(
            &mut db,
            &alice,
            "ddi:acme:devtools:2.1.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "dt1".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
        );
        assert_eq!(r_unmat.status, 409);
        assert_eq!(r_unmat.body["error"], json!("catalog_backing_not_materialized"));

        let r_ok = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:acme:devtools:2.1.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "dt1".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(r_ok.status, 201, "{:?}", r_ok.body);

        // --- H4: Live re-verification on authorize/grant + fork when consumer pin or DDI is revoked ---
        let sr_dt1 = crate::tenancy::get_sysroot_by_id(&db, "sr:acme:default:dt1").unwrap();
        assert!(validate_oci_fork_source_db(&db, &alice, &sr_dt1, None, NOW).is_ok());
        let mut s = RemoteScope::full();
        assert!(
            authorize_tenant_at(
                &db,
                alice.uid,
                false,
                None,
                &mut s,
                None,
                Some("org-acme"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_acme_default_dt1"),
                },
                NOW,
            )
            .is_some()
        );
        assert!(verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-acme",
            Some("sr:acme:default:dt1"),
            alice.uid,
            false,
            None,
            None,
            None,
            None,
            NOW,
        ));

        // Revoking `acme`'s consumer pin IMMEDIATELY blocks mount/authorize/grant AND fork on existing claim!
        assert_eq!(delete_pin_db(&mut db, &alice, &acme_pin_id).status, 200);
        let fork_unpinned = validate_oci_fork_source_db(&db, &alice, &sr_dt1, None, NOW).unwrap_err();
        assert_eq!(fork_unpinned.status, 403);
        assert_eq!(fork_unpinned.body["error"], json!("publisher_key_not_pinned"));
        let mut s = RemoteScope::full();
        assert!(
            authorize_tenant_at(
                &db,
                alice.uid,
                false,
                None,
                &mut s,
                None,
                Some("org-acme"),
                false,
                TenantService::Volume {
                    volume_id: Some("sr_acme_default_dt1"),
                },
                NOW,
            )
            .is_none(),
            "revoking consumer pin must immediately block authorize_tenant on existing claim"
        );
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-acme",
            Some("sr:acme:default:dt1"),
            alice.uid,
            false,
            None,
            None,
            None,
            None,
            NOW,
        ));

        // Re-pin -> access returns; then revoke source DDI -> immediately blocked again!
        assert_eq!(
            create_pin_db(
                &mut db,
                &alice,
                CreatePublisherPinReq {
                    scope_org_id: Some("org:acme".into()),
                    scope_org: None,
                    subject_org_id: "org:acme".into(),
                    publisher_key_id: "pk:acme:ci".into(),
                    label: "Re-pinned".into(),
                    ml_dsa_87_pk_b64: fx.org_key.dsa_pk_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: fx.org_key.slh_pk_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                },
            )
            .status,
            201
        );
        assert!(verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-acme",
            Some("sr:acme:default:dt1"),
            alice.uid,
            false,
            None,
            None,
            None,
            None,
            NOW,
        ));

        // --- H4: Cross-workspace source `catalog_id`/`expected_root_sha384` masking ---
        assert_eq!(
            create_pin_db(
                &mut db,
                &alice,
                CreatePublisherPinReq {
                    scope_org_id: Some("org:beta".into()),
                    scope_org: None,
                    subject_org_id: "org:acme".into(),
                    publisher_key_id: "pk:acme:ci".into(),
                    label: "Cross-org Acme pin".into(),
                    ml_dsa_87_pk_b64: fx.org_key.dsa_pk_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: fx.org_key.slh_pk_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                },
            )
            .status,
            201
        );
        let cross_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:acme:devtools:2.1.0",
            ClaimCatalogDdiReq {
                org: "beta".into(),
                namespace: "default".into(),
                slug: "shared-dt".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedDigestOci {
                image_ref: format!("registry.internal/acme/devtools@sha256:{good_sha}"),
            },
        );
        // Phase 3 R4 B1: Encrypted cross-org digest-only claim is rejected with 409.
        assert_eq!(cross_claim.status, 409, "{:?}", cross_claim.body);
        assert_eq!(
            cross_claim.body["error"],
            json!("encrypted_registry_only_claim_unsupported")
        );
        // Seed a legacy pre-existing cross-org row to verify metadata masking & grant denial.
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:beta:default:shared-dt', 'org:beta', 'ns:beta:default', 'shared-dt', 'shared-dt', 'oci', NULL, NULL, ?, '{}', ?, ?, 'ready', 'legacy-gen', 'ddi:acme:devtools:2.1.0', ?, 1)",
            vec![
                text(&format!("registry.internal/acme/devtools@sha256:{good_sha}")),
                int(alice.uid),
                int(NOW),
                text(ROOT_DIGEST_B),
            ],
        );
        let beta_sr = crate::tenancy::get_sysroot_by_id(&db, "sr:beta:default:shared-dt").unwrap();
        // Alice (member of both `acme` and `beta`) sees `catalog_id` and `expected_root_sha384`.
        let alice_view = sysroot_claim_view_for_caller_at(&db, &alice, beta_sr.clone(), NOW);
        assert_eq!(
            alice_view.catalog_id.as_deref(),
            Some("ddi:acme:devtools:2.1.0")
        );
        assert_eq!(
            alice_view.expected_root_sha384.as_deref(),
            Some(ROOT_DIGEST_B)
        );
        // Bob (member of `beta`, NOT `acme`) has source `catalog_id` & `expected_root_sha384` masked!
        let bob_view = sysroot_claim_view_for_caller_at(&db, &bob, beta_sr, NOW);
        assert!(bob_view.catalog_id.is_none());
        assert!(bob_view.expected_root_sha384.is_none());
        // And Bob cannot obtain a volume grant for Alice's cross-org `acme` claim.
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-beta",
            Some("sr:beta:default:shared-dt"),
            bob.uid,
            false,
            None,
            None,
            None,
            None,
            NOW,
        ));
        assert!(verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-beta",
            Some("sr:beta:default:shared-dt"),
            alice.uid,
            false,
            None,
            None,
            None,
            None,
            NOW,
        ));
        // R2-H2: Credential pinned to consumer org `org:beta` cannot satisfy cross-org `org:acme` read visibility.
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-beta",
            Some("sr:beta:default:shared-dt"),
            alice.uid,
            false,
            None,
            None,
            Some("org:beta"),
            None,
            NOW,
        ));

        // Revoking source `acme` DDI immediately revokes volume grants on existing claim.
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &alice, "ddi:acme:devtools:2.1.0", NOW).status,
            200
        );
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-acme",
            Some("sr:acme:default:dt1"),
            alice.uid,
            false,
            None,
            None,
            None,
            None,
            NOW,
        ));
        assert!(catalog_scope_for_id_at(&db, "ddi:acme:devtools:2.1.0", None, NOW).is_none());

        // --- H5 & H4/H6: Signed `os.trust.rotation.v3` cold-root trust rotations ---
        // Register initial epoch-1 trust + delegation `del-official-2026-01` (seq = 5) and publish.
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    trust_json: Some(fx.trust_json.clone()),
                    rotations: Vec::new(),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root,
                None,
                fx.official_pub_req.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );
        let root_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &root,
            "ddi:official_public:os-base:1.0.0",
            ClaimCatalogDdiReq {
                org: "personal-0".into(),
                namespace: "default".into(),
                slug: "off-rot".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: true,
            },
            Some(&fx.trust_sha384),
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(root_claim.status, 201, "{:?}", root_claim.body);

        // H6 catalog helper: `true` ONLY for unlocked human root on active official_public with valid pin.
        assert!(catalog_entry_allows_public_unencrypted_for_caller(
            &db,
            &root,
            "ddi:official_public:os-base:1.0.0",
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(!catalog_entry_allows_public_unencrypted_for_caller(
            &db,
            &alice,
            "ddi:official_public:os-base:1.0.0",
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(!catalog_entry_allows_public_unencrypted_for_caller(
            &db,
            &root,
            "ddi:acme:devtools:2.1.0",
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(!catalog_entry_allows_public_unencrypted_for_caller(
            &db,
            &root,
            "ddi:official_public:os-base:1.0.0",
            None,
            NOW,
        ));

        // H4: Existing official_public claim passes at NOW with pin, fails when pin absent or expired!
        assert!(verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-personal-0",
            Some("sr:personal-0:default:off-rot"),
            0,
            false,
            None,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-personal-0",
            Some("sr:personal-0:default:off-rot"),
            0,
            false,
            None,
            None,
            None,
            None,
            NOW,
        ));
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-personal-0",
            Some("sr:personal-0:default:off-rot"),
            0,
            false,
            None,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW + 3600,
        ));
        assert!(
            catalog_scope_for_id_at(
                &db,
                "ddi:official_public:os-base:1.0.0",
                Some(&fx.trust_sha384),
                NOW + 3600,
            )
            .is_none()
        );

        // Build real dual-signed `os.trust.rotation.v3` epoch 1 -> 2 adding a second cold-root key
        // AND revoking `del-official-2026-01` + bumping `min_delegation_revocation_seq` to 7!
        let cold_slh_pk = URL_SAFE_NO_PAD.decode(&fx.cold_root.slh_pk_b64).unwrap();
        let mut cold_slh_sk = [0u8; 128];
        cold_slh_sk[0..32].copy_from_slice(&fx.cold_root.bundle.slh_dsa_sk_seed);
        cold_slh_sk[32..64].copy_from_slice(&fx.cold_root.bundle.slh_dsa_sk_prf);
        cold_slh_sk[64..128].copy_from_slice(&cold_slh_pk);

        let new_cold_root = KeyFixture::from_tag(0x91);
        let mut trust_e2 = os_image::Trust::parse(fx.trust_json.as_bytes()).unwrap();
        trust_e2.epoch = 2;
        trust_e2.min_delegation_revocation_seq = 7;
        trust_e2
            .revoked_delegations
            .insert("del-official-2026-01".into());
        trust_e2.root_mldsa_keys.insert(
            new_cold_root.dsa_kid.clone(),
            os_image::TrustKeyEntry {
                alg: ALG_ML_DSA_87.into(),
                public_key: new_cold_root.dsa_pk_b64.clone(),
            },
        );
        trust_e2.root_slh_keys.insert(
            new_cold_root.slh_kid.clone(),
            os_image::TrustKeyEntry {
                alg: ALG_SLH_DSA_SHA2_256S.into(),
                public_key: new_cold_root.slh_pk_b64.clone(),
            },
        );
        let trust_e2_json = serde_json::to_string(&trust_e2).unwrap();
        let (rot12_raw, sig12_raw) = os_image::sign_trust_rotation(
            fx.trust_json.as_bytes(),
            trust_e2_json.as_bytes(),
            &fx.cold_root.bundle.ml_dsa_87_seed,
            &cold_slh_sk,
        )
        .unwrap();
        let sig12: os_image::RotationSignatures = os_image::parse(&sig12_raw).unwrap();
        let step12 = TrustRotationStepReq {
            payload_b64: Some(URL_SAFE_NO_PAD.encode(&rot12_raw)),
            signature: Some(sig12),
            rotation_json: None,
            signature_json: None,
        };

        // Non-root & unpinned rotation calls fail closed (403 / 503).
        assert_eq!(
            apply_trust_rotations_db(
                &mut db,
                &alice,
                ApplyTrustRotationsReq {
                    trust_json: None,
                    rotations: vec![step12.clone()],
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        assert_eq!(
            apply_trust_rotations_db(
                &mut db,
                &root,
                ApplyTrustRotationsReq {
                    trust_json: None,
                    rotations: vec![step12.clone()],
                },
                None,
                NOW,
            )
            .status,
            503
        );
        // Tampered rotation signature rejected (403).
        let mut bad_rot_raw = rot12_raw.clone();
        bad_rot_raw[0] ^= 0x20;
        assert_eq!(
            apply_trust_rotations_db(
                &mut db,
                &root,
                ApplyTrustRotationsReq {
                    trust_json: None,
                    rotations: vec![TrustRotationStepReq {
                        payload_b64: None,
                        signature: None,
                        rotation_json: Some(String::from_utf8_lossy(&bad_rot_raw).into_owned()),
                        signature_json: Some(String::from_utf8(sig12_raw).unwrap()),
                    }],
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );

        // Apply valid epoch 1 -> 2 rotation!
        let rot_ok = apply_trust_rotations_db(
            &mut db,
            &root,
            ApplyTrustRotationsReq {
                trust_json: None,
                rotations: vec![step12.clone()],
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(rot_ok.status, 200, "{:?}", rot_ok.body);
        assert_eq!(rot_ok.body["trust_epoch"], json!(2));
        assert_eq!(rot_ok.body["min_delegation_revocation_seq"], json!(7));
        assert_eq!(rot_ok.body["anchor_trust_sha384"], json!(fx.trust_sha384));

        // Duplicate replay of epoch 2 returns 409; stale epoch-1 rollback via register_delegation returns 403!
        let rot_replay = apply_trust_rotations_db(
            &mut db,
            &root,
            ApplyTrustRotationsReq {
                trust_json: Some(fx.trust_json.clone()),
                rotations: vec![step12],
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(rot_replay.status, 409, "{:?}", rot_replay.body);

        // Existing `del-official-2026-01` (and `off-rot` claim) is IMMEDIATELY revoked by the rotation!
        assert!(!volume_allows_public_unencrypted(
            &db,
            "org-personal-0",
            Some("sr_personal-0_default_off-rot"),
            Some("sr:personal-0:default:off-rot"),
            0,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(!catalog_entry_allows_public_unencrypted_for_caller(
            &db,
            &root,
            "ddi:official_public:os-base:1.0.0",
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            "org-personal-0",
            Some("sr:personal-0:default:off-rot"),
            0,
            false,
            None,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        ));
        let listed_after_rot = list_delegations_db(&db, &alice, Some(&fx.trust_sha384), false, NOW);
        assert_eq!(listed_after_rot.status, 200);
        assert_eq!(listed_after_rot.body["trust_epoch"], json!(2));
        assert_eq!(listed_after_rot.body["min_delegation_revocation_seq"], json!(7));
        assert_eq!(
            listed_after_rot.body["pinned_trust_sha384"],
            json!(fx.trust_sha384)
        );
        assert_eq!(listed_after_rot.body["revoked_keys"], json!([]));
        assert_eq!(
            listed_after_rot.body["rotations"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            listed_after_rot.body["delegations"].as_array().unwrap().len(),
            0
        );
        // R2-H17: Unset env pin fails closed with HTTP 503 (never HTTP 200).
        let listed_unpinned = list_delegations_db(&db, &alice, None, false, NOW);
        assert_eq!(listed_unpinned.status, 503, "{:?}", listed_unpinned.body);

        // Stale epoch-1 `trust_json` without rotations is rejected (403 rollback protection).
        let del_seq6 = sign_delegation(
            &new_cold_root,
            ColdRootDelegationV4 {
                version: SCHEMA_VERSION_V4,
                delegation_id: "del-official-seq6".into(),
                scope: "official_public".into(),
                publisher: "root".into(),
                publisher_key_id: "pk:official:release-2".into(),
                key_epoch: 1,
                ml_dsa_87_pk_b64: fx.official_delegate.dsa_pk_b64.clone(),
                dsa_kid_hex: fx.official_delegate.dsa_kid.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.official_delegate.slh_pk_b64.clone(),
                slh_kid_hex: fx.official_delegate.slh_kid.clone(),
                not_before: NOW - 60,
                expires_at: NOW + 3600,
                revocation_seq: 6,
            },
        );
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    trust_json: Some(fx.trust_json.clone()),
                    rotations: Vec::new(),
                    delegation_json: None,
                    delegation: Some(del_seq6.clone()),
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        // Sequence 6 is also below rotated floor `min_delegation_revocation_seq = 7` -> 403!
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    trust_json: None,
                    rotations: Vec::new(),
                    delegation_json: None,
                    delegation: Some(del_seq6),
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );

        // Inline rotation (epoch 2 -> 3) inside `POST /api/cloud/trust/delegations` using raw JSON
        // pair `(rotation_json, signature_json)` + new delegation signed by rotated cold-root key!
        let new_cold_slh_pk = URL_SAFE_NO_PAD.decode(&new_cold_root.slh_pk_b64).unwrap();
        let mut new_cold_slh_sk = [0u8; 128];
        new_cold_slh_sk[0..32].copy_from_slice(&new_cold_root.bundle.slh_dsa_sk_seed);
        new_cold_slh_sk[32..64].copy_from_slice(&new_cold_root.bundle.slh_dsa_sk_prf);
        new_cold_slh_sk[64..128].copy_from_slice(&new_cold_slh_pk);
        let mut trust_e3 = trust_e2;
        trust_e3.epoch = 3;
        trust_e3.min_delegation_revocation_seq = 8;
        let trust_e3_json = serde_json::to_string(&trust_e3).unwrap();
        let (rot23_raw, sig23_raw) = os_image::sign_trust_rotation(
            trust_e2_json.as_bytes(),
            trust_e3_json.as_bytes(),
            &new_cold_root.bundle.ml_dsa_87_seed,
            &new_cold_slh_sk,
        )
        .unwrap();
        let del_seq8 = sign_delegation(
            &new_cold_root,
            ColdRootDelegationV4 {
                version: SCHEMA_VERSION_V4,
                delegation_id: "del-official-seq8".into(),
                scope: "official_public".into(),
                publisher: "root".into(),
                publisher_key_id: "pk:official:release-2".into(),
                key_epoch: 1,
                ml_dsa_87_pk_b64: fx.official_delegate.dsa_pk_b64.clone(),
                dsa_kid_hex: fx.official_delegate.dsa_kid.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.official_delegate.slh_pk_b64.clone(),
                slh_kid_hex: fx.official_delegate.slh_kid.clone(),
                not_before: NOW - 60,
                expires_at: NOW + 3600,
                revocation_seq: 8,
            },
        );
        let reg_e3 = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                trust_json: None,
                rotations: vec![TrustRotationStepReq {
                    payload_b64: None,
                    signature: None,
                    rotation_json: Some(String::from_utf8(rot23_raw).unwrap()),
                    signature_json: Some(String::from_utf8(sig23_raw).unwrap()),
                }],
                delegation_json: None,
                delegation: Some(del_seq8),
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(reg_e3.status, 201, "{:?}", reg_e3.body);
        assert_eq!(reg_e3.body["trust_epoch"], json!(3));
        assert_eq!(reg_e3.body["min_delegation_revocation_seq"], json!(8));
        assert!(
            resolve_verified_official_delegation(
                &db,
                Some(&fx.trust_sha384),
                Some("del-official-seq8"),
                "pk:official:release-2",
                1,
                NOW,
            )
            .is_ok()
        );
    }

    #[test]
    fn r3_worker_b4_h2_h3_h11_h17_security_closures() {
        let fx = fixtures();
        let (mut db, root, alice, bob) = setup_db();
        let good_sha = "a".repeat(64);
        let good_ref = format!("registry.internal/acme/app@sha256:{good_sha}");

        // R2-H17: Fresh DB with no `cold_root_trust_state` row MUST return HTTP 503 (not 200).
        assert_eq!(
            list_delegations_db(&db, &alice, Some(&fx.trust_sha384), false, NOW).status,
            503
        );
        assert_eq!(
            list_delegations_db(&db, &alice, None, false, NOW).status,
            503
        );
        assert_eq!(
            list_delegations_db(&db, &alice, Some("bad-pin"), false, NOW).status,
            503
        );

        // Pin `pk:acme:ci` (already registered by `setup_db`) in `org:acme`.
        assert_eq!(
            create_pin_db(
                &mut db,
                &alice,
                CreatePublisherPinReq {
                    scope_org_id: Some("org:acme".into()),
                    scope_org: None,
                    subject_org_id: "org:acme".into(),
                    publisher_key_id: "pk:acme:ci".into(),
                    label: "Acme pin".into(),
                    ml_dsa_87_pk_b64: fx.org_key.dsa_pk_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: fx.org_key.slh_pk_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                },
            )
            .status,
            201
        );

        // R2-H11: Tag-only `oci_ref` rejected with HTTP 400 on publish.
        let tag_req = sign_catalog_req(
            &fx.org_key,
            "org:acme",
            "org",
            DdiKind::Rootfs,
            "app-tag",
            "1.0.0",
            "pk:acme:ci",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_ENCRYPTED,
            None,
            None,
            Some("registry.internal/acme/app:1.0.0"),
            None,
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), tag_req, None, NOW).status,
            400
        );

        // R2-B4: Unsigned outer `oci_ref` (omitted from signed manifest_json) rejected with 400 on publish.
        let mut unsigned_outer = sign_catalog_req(
            &fx.org_key,
            "org:acme",
            "org",
            DdiKind::Rootfs,
            "app-unsigned",
            "1.0.0",
            "pk:acme:ci",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_ENCRYPTED,
            None,
            None,
            None,
            None,
        );
        unsigned_outer.oci_ref = Some(good_ref.clone());
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), unsigned_outer, None, NOW).status,
            400
        );

        // R2-B4: Tampered DB row adding outer `oci_ref` not present in signed manifest rejected (403).
        let no_oci_req = sign_catalog_req(
            &fx.org_key,
            "org:acme",
            "org",
            DdiKind::Rootfs,
            "app-vol",
            "1.0.0",
            "pk:acme:ci",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_ENCRYPTED,
            Some("org-acme"),
            Some("vol_acme_app"),
            None,
            None,
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), no_oci_req, None, NOW).status,
            201
        );
        db.run(
            "UPDATE catalog_ddis SET oci_ref = ? WHERE id = 'ddi:acme:app-vol:1.0.0'",
            vec![text(&good_ref)],
        );
        assert_eq!(
            verify_catalog_entry_for_claim(
                &db,
                &alice,
                "ddi:acme:app-vol:1.0.0",
                "org:acme",
                None,
                NOW,
            )
            .unwrap_err()
            .status,
            403
        );
        db.run(
            "UPDATE catalog_ddis SET oci_ref = NULL WHERE id = 'ddi:acme:app-vol:1.0.0'",
            vec![],
        );

        // R2-H2 (sysroot.roots.fork): Custom role with `sysroot.roots.create` + `registry.pull`
        // (NO `sysroot.roots.fork`) MUST be rejected (403) on same-tenant physical volume claim!
        let carol_uid = 505u32;
        test_sql::user(&mut db, carol_uid, "carol");
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:acme', ?, 'viewer', ?)",
            vec![int(carol_uid), int(NOW)],
        );
        let role_no_fork = os_cloud_iam::iam::custom_role_id_for("acme", "creator-nofork");
        db.run(
            "INSERT INTO iam_custom_roles VALUES(?, 'org:acme', 'creator-nofork', 'No fork', '', '[\"sysroot.roots.create\",\"registry.pull\"]', 0, 0)",
            vec![text(&role_no_fork)],
        );
        db.run(
            "INSERT INTO iam_bindings VALUES('b-nofork', 'org:acme', 'org:acme', ?, 'user:carol', NULL, 0, 0)",
            vec![text(&role_no_fork)],
        );
        let carol = caller(carol_uid, "carol", None);
        let deny_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &carol,
            "ddi:acme:app-vol:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "c-nofork".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(deny_claim.status, 403, "{:?}", deny_claim.body);
        // Grant `sysroot.roots.fork` -> same-tenant physical claim now succeeds (201).
        db.run(
            "UPDATE iam_custom_roles SET permissions_json = '[\"sysroot.roots.create\",\"sysroot.roots.fork\",\"registry.pull\"]' WHERE id = ?",
            vec![text(&role_no_fork)],
        );
        let ok_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &carol,
            "ddi:acme:app-vol:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "c-withfork".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(ok_claim.status, 201, "{:?}", ok_claim.body);
        // Mapped source sysroot with explicit `sysroot.roots.fork` deny policy -> 403!
        let src_sr_id = "sr:acme:default:src-mapped";
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, labels_json, created_by, created_at, generation, state) \
             VALUES(?, 'org:acme', 'ns:acme:default', 'src-mapped', 'Src Mapped', 'cowfs', 'org-acme', 'vol_acme_app', '{}', 501, 1, '0123456789abcdef0123456789abcdef', 'ready')",
            vec![text(src_sr_id)],
        );
        let deny_fork = json!([{"denied_principals":["user:carol"],"denied_permissions":["sysroot.roots.fork"]}]);
        db.run(
            "INSERT INTO iam_deny_policies VALUES('deny-src-fork', 'org:acme', ?, 'deny fork', ?, 0, 0)",
            vec![text(src_sr_id), text(&deny_fork.to_string())],
        );
        let deny_mapped = claim_catalog_ddi_with_backing_db(
            &mut db,
            &carol,
            "ddi:acme:app-vol:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "c-mapped-deny".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedVolume,
        );
        assert_eq!(deny_mapped.status, 403, "{:?}", deny_mapped.body);
        db.run("DELETE FROM iam_deny_policies WHERE id = 'deny-src-fork'", vec![]);
        db.run("DELETE FROM sysroots WHERE id = ?", vec![text(src_sr_id)]);

        // R2-H2: Digest-pinned catalog DDI + `TenantService::Registry` revocation & `scope.org_id` check!
        let digest_req = sign_catalog_req(
            &fx.org_key,
            "org:acme",
            "org",
            DdiKind::Rootfs,
            "app-dig",
            "1.0.0",
            "pk:acme:ci",
            1,
            ROOT_DIGEST_B,
            ENCRYPTION_ENCRYPTED,
            None,
            None,
            Some(&good_ref),
            None,
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, Some("acme"), digest_req, None, NOW).status,
            201
        );
        let enc_dig_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:acme:app-dig:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "dig1".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedDigestOci {
                image_ref: good_ref.clone(),
            },
        );
        // R3-B1: Encrypted org digest-only claim without volume_id fails closed with 409.
        assert_eq!(enc_dig_claim.status, 409, "{:?}", enc_dig_claim.body);
        assert_eq!(
            enc_dig_claim.body["error"],
            json!("encrypted_registry_only_claim_unsupported")
        );
        // Seed a legacy ready digest-only row to verify scoped R2-H2 / R3-H4 revocation checks.
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:acme:default:dig1', 'org:acme', 'ns:acme:default', 'dig1', 'dig1', 'oci', NULL, NULL, ?, '{}', ?, ?, 'ready', 'dig1-gen', 'ddi:acme:app-dig:1.0.0', ?, 1)",
            vec![text(&good_ref), int(alice.uid), int(NOW), text(ROOT_DIGEST_B)],
        );
        let mut reg_scope = RemoteScope::full();
        reg_scope.registry_push = false;
        reg_scope.registry_repos = vec!["registry.internal/acme/app".into()];
        reg_scope.sysroot_id = Some("sr:acme:default:dig1".into());
        assert!(
            authorize_tenant_at(
                &db,
                alice.uid,
                false,
                None,
                &mut reg_scope,
                None,
                Some("org-acme"),
                false,
                TenantService::Registry,
                NOW,
            )
            .is_some()
        );
        // Revoke catalog entry -> pinned `sysroot_id` claim pull is immediately denied!
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &alice, "ddi:acme:app-dig:1.0.0", NOW).status,
            200
        );
        let mut reg_scope_rev = RemoteScope::full();
        reg_scope_rev.registry_push = false;
        reg_scope_rev.registry_repos = vec!["registry.internal/acme/app".into()];
        reg_scope_rev.sysroot_id = Some("sr:acme:default:dig1".into());
        assert!(
            authorize_tenant_at(
                &db,
                alice.uid,
                false,
                None,
                &mut reg_scope_rev,
                None,
                Some("org-acme"),
                false,
                TenantService::Registry,
                NOW,
            )
            .is_none(),
            "revoked digest-only OCI claim must deny pinned TenantService::Registry pull"
        );
        // Unpinned multi-repo credential stays valid (exact digest check runs per read, R3-H4).
        let mut other_repo_scope = RemoteScope::full();
        other_repo_scope.registry_push = false;
        other_repo_scope.registry_repos = vec![
            "registry.internal/acme/app".into(),
            "registry.internal/acme/other".into(),
        ];
        assert!(
            authorize_tenant_at(
                &db,
                alice.uid,
                false,
                None,
                &mut other_repo_scope,
                None,
                Some("org-acme"),
                false,
                TenantService::Registry,
                NOW,
            )
            .is_some()
        );
        // Wildcard `verify_registry_pull_digest_claims_for_tenant` blocks ONLY the revoked digest,
        // NOT unrelated digests or unrelated repos in the same org.
        let (_, _, good_dig_hex) = split_digest_pinned_oci_ref(&good_ref).unwrap();
        let wild_scope = RemoteScope::full();
        assert!(!verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild_scope,
            Some("registry.internal/acme/app"),
            Some(&good_dig_hex),
            &[],
            alice.uid,
            false,
            None,
            None,
            None,
            NOW,
        ));
        assert!(verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild_scope,
            Some("registry.internal/acme/app"),
            Some(&"99".repeat(32)),
            &[],
            alice.uid,
            false,
            None,
            None,
            None,
            NOW,
        ));
        assert!(verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild_scope,
            Some("registry.internal/acme/other"),
            Some(&good_dig_hex),
            &[],
            alice.uid,
            false,
            None,
            None,
            None,
            NOW,
        ));

        // R2-H2: Private scope grant check enforces both `scope.org_id` pin AND `registry.pull` IAM.
        let alice_p_slug = personal_org_slug(alice.uid);
        let alice_p_org = personal_org_id(alice.uid);
        let alice_p_tenant = org_tenant_name(&alice_p_slug);
        assert_eq!(
            create_pin_db(
                &mut db,
                &alice,
                CreatePublisherPinReq {
                    scope_org_id: Some(alice_p_org.clone()),
                    scope_org: None,
                    subject_org_id: alice_p_org.clone(),
                    publisher_key_id: "pk:personal-501:me".into(),
                    label: "Alice personal pin".into(),
                    ml_dsa_87_pk_b64: fx.personal_key.dsa_pk_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: fx.personal_key.slh_pk_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                },
            )
            .status,
            201
        );
        let priv_req = sign_catalog_req(
            &fx.personal_key,
            &alice_p_org,
            "private",
            DdiKind::Rootfs,
            "priv-os",
            "1.0.0",
            "pk:personal-501:me",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_ENCRYPTED,
            Some(&alice_p_tenant),
            Some("vol_alice_priv"),
            None,
            None,
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, None, priv_req, None, NOW).status,
            201
        );
        let priv_cid = format!("ddi:{alice_p_slug}:priv-os:1.0.0");
        assert_eq!(
            claim_catalog_ddi_with_backing_db(
                &mut db,
                &alice,
                &priv_cid,
                ClaimCatalogDdiReq {
                    org: alice_p_slug.clone(),
                    namespace: "default".into(),
                    slug: "priv-sr".into(),
                    display_name: String::new(),
                    labels: BTreeMap::new(),
                    bootable: false,
                },
                None,
                NOW,
                OciClaimBacking::MaterializedVolume,
            )
            .status,
            201
        );
        let priv_sr_id = format!("sr:{alice_p_slug}:default:priv-sr");
        assert!(verify_volume_grant_catalog_claim_if_oci(
            &db,
            &alice_p_tenant,
            Some(&priv_sr_id),
            alice.uid,
            false,
            None,
            None,
            Some(&alice_p_org),
            None,
            NOW,
        ));
        // Wrong `scope.org_id` pin rejected.
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            &alice_p_tenant,
            Some(&priv_sr_id),
            alice.uid,
            false,
            None,
            None,
            Some("org:acme"),
            None,
            NOW,
        ));
        // Explicit IAM deny on `registry.pull` in personal workspace rejected.
        let deny_pull = json!([{"denied_principals":["user:alice"],"denied_permissions":["registry.pull"]}]);
        db.run(
            "INSERT INTO iam_deny_policies VALUES('deny-priv-pull', ?, ?, 'deny pull', ?, 0, 0)",
            vec![
                text(&alice_p_org),
                text(&alice_p_org),
                text(&deny_pull.to_string()),
            ],
        );
        assert!(!verify_volume_grant_catalog_claim_if_oci(
            &db,
            &alice_p_tenant,
            Some(&priv_sr_id),
            alice.uid,
            false,
            None,
            None,
            Some(&alice_p_org),
            None,
            NOW,
        ));

        // R2-H3: Restarting trust rotation from initial env pin with a diverging higher-epoch
        // branch that drops a revoked cold-root key MUST be rejected with HTTP 403!
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    trust_json: Some(fx.trust_json.clone()),
                    rotations: Vec::new(),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );
        let cold_slh_pk = URL_SAFE_NO_PAD.decode(&fx.cold_root.slh_pk_b64).unwrap();
        let mut cold_slh_sk = [0u8; 128];
        cold_slh_sk[0..32].copy_from_slice(&fx.cold_root.bundle.slh_dsa_sk_seed);
        cold_slh_sk[32..64].copy_from_slice(&fx.cold_root.bundle.slh_dsa_sk_prf);
        cold_slh_sk[64..128].copy_from_slice(&cold_slh_pk);
        let new_root = KeyFixture::from_tag(0x95);
        let new_slh_pk = URL_SAFE_NO_PAD.decode(&new_root.slh_pk_b64).unwrap();
        let mut new_slh_sk = [0u8; 128];
        new_slh_sk[0..32].copy_from_slice(&new_root.bundle.slh_dsa_sk_seed);
        new_slh_sk[32..64].copy_from_slice(&new_root.bundle.slh_dsa_sk_prf);
        new_slh_sk[64..128].copy_from_slice(&new_slh_pk);

        let base_trust: TrustBundleWire = os_image::parse(fx.trust_json.as_bytes()).unwrap();
        let mut t2 = base_trust.clone();
        t2.epoch = 2;
        t2.min_delegation_revocation_seq = 10;
        t2.root_mldsa_keys.insert(
            new_root.dsa_kid.clone(),
            TrustKeyEntryWire {
                alg: ALG_ML_DSA_87.into(),
                public_key: new_root.dsa_pk_b64.clone(),
            },
        );
        t2.root_slh_keys.insert(
            new_root.slh_kid.clone(),
            TrustKeyEntryWire {
                alg: ALG_SLH_DSA_SHA2_256S.into(),
                public_key: new_root.slh_pk_b64.clone(),
            },
        );
        t2.revoked.insert(fx.cold_root.dsa_kid.clone());
        let t2_json = serde_json::to_string(&t2).unwrap();
        let (r12_raw, s12_raw) = os_image::sign_trust_rotation(
            fx.trust_json.as_bytes(),
            t2_json.as_bytes(),
            &fx.cold_root.bundle.ml_dsa_87_seed,
            &cold_slh_sk,
        )
        .unwrap();
        let step12 = TrustRotationStepReq {
            payload_b64: None,
            signature: None,
            rotation_json: Some(String::from_utf8(r12_raw).unwrap()),
            signature_json: Some(String::from_utf8(s12_raw).unwrap()),
        };
        assert_eq!(
            apply_trust_rotations_db(
                &mut db,
                &root,
                ApplyTrustRotationsReq {
                    trust_json: None,
                    rotations: vec![step12.clone()],
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            200
        );

        // Diverging branch 1 -> 2' -> 3' from original env pin that omits revoking `fx.cold_root.dsa_kid`!
        let mut t2_fork = base_trust;
        t2_fork.epoch = 2;
        t2_fork.min_delegation_revocation_seq = 10;
        let t2_fork_json = serde_json::to_string(&t2_fork).unwrap();
        let (r12f, s12f) = os_image::sign_trust_rotation(
            fx.trust_json.as_bytes(),
            t2_fork_json.as_bytes(),
            &fx.cold_root.bundle.ml_dsa_87_seed,
            &cold_slh_sk,
        )
        .unwrap();
        let mut t3_fork = t2_fork;
        t3_fork.epoch = 3;
        t3_fork.min_delegation_revocation_seq = 11;
        let t3_fork_json = serde_json::to_string(&t3_fork).unwrap();
        let (r23f, s23f) = os_image::sign_trust_rotation(
            t2_fork_json.as_bytes(),
            t3_fork_json.as_bytes(),
            &fx.cold_root.bundle.ml_dsa_87_seed,
            &cold_slh_sk,
        )
        .unwrap();
        let fork_res = apply_trust_rotations_db(
            &mut db,
            &root,
            ApplyTrustRotationsReq {
                trust_json: Some(fx.trust_json.clone()),
                rotations: vec![
                    TrustRotationStepReq {
                        payload_b64: None,
                        signature: None,
                        rotation_json: Some(String::from_utf8(r12f).unwrap()),
                        signature_json: Some(String::from_utf8(s12f).unwrap()),
                    },
                    TrustRotationStepReq {
                        payload_b64: None,
                        signature: None,
                        rotation_json: Some(String::from_utf8(r23f).unwrap()),
                        signature_json: Some(String::from_utf8(s23f).unwrap()),
                    },
                ],
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(fork_res.status, 403, "{:?}", fork_res.body);
        // Persisted tip remains at epoch 2 with `fx.cold_root.dsa_kid` revoked.
        let st_after = list_delegations_db(&db, &bob, Some(&fx.trust_sha384), false, NOW);
        assert_eq!(st_after.status, 200);
        assert_eq!(st_after.body["trust_epoch"], json!(2));
        assert!(
            st_after.body["revoked_keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k == &fx.cold_root.dsa_kid)
        );

        // Full chain passing strictly through persisted tip `t2` -> `t3` succeeds with no duplicate step!
        let mut t3 = t2;
        t3.epoch = 3;
        t3.min_delegation_revocation_seq = 12;
        let t3_json = serde_json::to_string(&t3).unwrap();
        let t3_sha = sha384_hex(t3_json.as_bytes());
        let (r23, s23) = os_image::sign_trust_rotation(
            t2_json.as_bytes(),
            t3_json.as_bytes(),
            &new_root.bundle.ml_dsa_87_seed,
            &new_slh_sk,
        )
        .unwrap();
        let ok_chain = apply_trust_rotations_db(
            &mut db,
            &root,
            ApplyTrustRotationsReq {
                trust_json: Some(fx.trust_json.clone()),
                rotations: vec![
                    step12,
                    TrustRotationStepReq {
                        payload_b64: None,
                        signature: None,
                        rotation_json: Some(String::from_utf8(r23).unwrap()),
                        signature_json: Some(String::from_utf8(s23).unwrap()),
                    },
                ],
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(ok_chain.status, 200, "{:?}", ok_chain.body);
        let listed3 = list_delegations_db(&db, &bob, Some(&fx.trust_sha384), false, NOW);
        assert_eq!(listed3.status, 200);
        assert_eq!(listed3.body["trust_epoch"], json!(3));
        assert_eq!(listed3.body["trust_sha384"], json!(t3_sha));
        assert_eq!(listed3.body["rotations"].as_array().unwrap().len(), 2);

        // Promoting env pin to `t3_sha` and advancing `3 -> 4` promotes `anchor_trust_sha384`.
        let mut t4 = t3;
        t4.epoch = 4;
        let t4_json = serde_json::to_string(&t4).unwrap();
        let (r34, s34) = os_image::sign_trust_rotation(
            t3_json.as_bytes(),
            t4_json.as_bytes(),
            &new_root.bundle.ml_dsa_87_seed,
            &new_slh_sk,
        )
        .unwrap();
        assert_eq!(
            apply_trust_rotations_db(
                &mut db,
                &root,
                ApplyTrustRotationsReq {
                    trust_json: None,
                    rotations: vec![TrustRotationStepReq {
                        payload_b64: None,
                        signature: None,
                        rotation_json: Some(String::from_utf8(r34).unwrap()),
                        signature_json: Some(String::from_utf8(s34).unwrap()),
                    }],
                },
                Some(&t3_sha),
                NOW,
            )
            .status,
            200
        );
        let listed4 = list_delegations_db(&db, &bob, Some(&t3_sha), false, NOW);
        assert_eq!(listed4.status, 200);
        assert_eq!(listed4.body["anchor_trust_sha384"], json!(t3_sha));
        assert_eq!(listed4.body["pinned_trust_sha384"], json!(t3_sha));
        assert_eq!(listed4.body["rotations"].as_array().unwrap().len(), 1);

        // R2-H17: Wrong pin or tampered persisted `trust_json` fails closed with HTTP 503.
        assert_eq!(
            list_delegations_db(&db, &bob, Some(&"f".repeat(96)), false, NOW).status,
            503
        );
        db.run(
            "UPDATE cold_root_trust_state SET trust_json = '{}' WHERE id = 1",
            vec![],
        );
        assert_eq!(
            list_delegations_db(&db, &bob, Some(&t3_sha), false, NOW).status,
            503
        );
    }

    #[test]
    fn r4_b1_h4_h6_scoped_digest_claim_revocation_and_locator_rules() {
        let fx = fixtures();
        let (mut db, root, alice, _bob) = setup_db();
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );

        // R3-H6: Locator-less publish (neither volume_id nor oci_ref) is rejected with 400.
        let no_loc = sign_catalog_req(
            &fx.official_delegate,
            "root",
            "official_public",
            DdiKind::Rootfs,
            "os-noloc",
            "1.0.0",
            "pk:official:release",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_PUBLIC_UNENCRYPTED,
            None,
            None,
            None,
            Some("del-official-2026-01"),
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &root, None, no_loc, Some(&fx.trust_sha384), NOW)
                .status,
            400
        );

        // Publish two `official_public` digest-only DDIs in the SAME repository.
        let dig1 = "1a".repeat(32);
        let dig2 = "2b".repeat(32);
        let dig_ord = "3c".repeat(32);
        let ref1 = format!("official/base@sha256:{dig1}");
        let ref2 = format!("official/base@sha256:{dig2}");
        for (ver, r, rd) in [("1.0.0", &ref1, ROOT_DIGEST_A), ("2.0.0", &ref2, ROOT_DIGEST_B)] {
            let pub_req = sign_catalog_req(
                &fx.official_delegate,
                "root",
                "official_public",
                DdiKind::Rootfs,
                "os-base",
                ver,
                "pk:official:release",
                1,
                rd,
                ENCRYPTION_PUBLIC_UNENCRYPTED,
                None,
                None,
                Some(r),
                Some("del-official-2026-01"),
            );
            assert_eq!(
                publish_catalog_ddi_db(&mut db, &root, None, pub_req, Some(&fx.trust_sha384), NOW)
                    .status,
                201
            );
        }

        // R3-B1: Non-root Alice CAN claim `official_public` digest-only OCI entries (201).
        for (slug, ver, r) in [("v1", "1.0.0", &ref1), ("v2", "2.0.0", &ref2)] {
            let claimed = claim_catalog_ddi_with_backing_db(
                &mut db,
                &alice,
                &format!("ddi:official_public:os-base:{ver}"),
                ClaimCatalogDdiReq {
                    org: "acme".into(),
                    namespace: "default".into(),
                    slug: slug.into(),
                    display_name: String::new(),
                    labels: BTreeMap::new(),
                    bootable: true,
                },
                Some(&fx.trust_sha384),
                NOW,
                OciClaimBacking::MaterializedDigestOci {
                    image_ref: r.clone(),
                },
            );
            assert_eq!(claimed.status, 201, "{:?}", claimed.body);
        }

        // R3-B1: Private encrypted digest-only OCI claim fails closed with 409.
        let alice_p_slug = personal_org_slug(alice.uid);
        let alice_p_org = personal_org_id(alice.uid);
        let priv_ref = format!("{alice_p_slug}/priv@sha256:{}", "4d".repeat(32));
        let priv_pub = sign_catalog_req(
            &fx.personal_key,
            &alice_p_org,
            "private",
            DdiKind::Rootfs,
            "priv-dig",
            "1.0.0",
            "pk:personal-501:me",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_ENCRYPTED,
            None,
            None,
            Some(&priv_ref),
            None,
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &alice, None, priv_pub, None, NOW).status,
            201
        );
        assert_eq!(
            create_pin_db(
                &mut db,
                &alice,
                CreatePublisherPinReq {
                    scope_org_id: Some(alice_p_org.clone()),
                    scope_org: None,
                    subject_org_id: alice_p_org.clone(),
                    publisher_key_id: "pk:personal-501:me".into(),
                    label: "Self pin".into(),
                    ml_dsa_87_pk_b64: fx.personal_key.dsa_pk_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: fx.personal_key.slh_pk_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                },
            )
            .status,
            201
        );
        let priv_claim = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            &format!("ddi:{alice_p_slug}:priv-dig:1.0.0"),
            ClaimCatalogDdiReq {
                org: alice_p_slug.clone(),
                namespace: "default".into(),
                slug: "pdig".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            None,
            NOW,
            OciClaimBacking::MaterializedDigestOci {
                image_ref: priv_ref,
            },
        );
        assert_eq!(priv_claim.status, 409, "{:?}", priv_claim.body);
        assert_eq!(
            priv_claim.body["error"],
            json!("encrypted_registry_only_claim_unsupported")
        );

        // R3-H3: Simulate pre-upgrade `ready` claim (`oci_pin_verified = 0`) and verify backfill tracking.
        db.run(
            "UPDATE sysroots SET oci_pin_verified = 0 WHERE id = 'sr:acme:default:v2'",
            vec![],
        );
        let unpinned = list_unpinned_digest_claims_for_tenant(&db, "org-acme");
        assert_eq!(unpinned.len(), 1);
        assert_eq!(unpinned[0].sysroot_id, "sr:acme:default:v2");
        assert!(unpinned[0].allow_public_unencrypted);
        let wild = RemoteScope::full();
        let (ok_v2, bf_v2) = check_registry_pull_digest_claims_for_tenant_with_backfill(
            &db,
            "org-acme",
            &wild,
            Some("official/base"),
            Some(&dig2),
            &[],
            false,
            false,
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        );
        assert!(ok_v2);
        assert_eq!(bf_v2.len(), 1);
        mark_digest_claims_pinned_for_tenant(
            &mut db,
            "org-acme",
            &[(bf_v2[0].sysroot_id.clone(), bf_v2[0].generation.clone())],
        );
        assert!(list_unpinned_digest_claims_for_tenant(&db, "org-acme").is_empty());

        // R3-H4: Revoke ONLY v1 -> v2 sibling claim and ordinary digest `dig_ord` remain pullable!
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &root, "ddi:official_public:os-base:1.0.0", NOW).status,
            200
        );
        assert!(!verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild,
            Some("official/base"),
            Some(&dig1),
            &[],
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild,
            Some("official/base"),
            Some(&dig2),
            &[],
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild,
            Some("official/base"),
            Some(&dig_ord),
            &[],
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        ));
        // Exclusive shard/blob held only by revoked v1 is denied; shared blob with active v2 allowed.
        let v1_gen = db
            .rows::<serde_json::Value>(
                "SELECT generation FROM sysroots WHERE id = 'sr:acme:default:v1'",
                vec![],
            )[0]["generation"]
            .as_str()
            .unwrap()
            .to_owned();
        let v2_gen = db
            .rows::<serde_json::Value>(
                "SELECT generation FROM sysroots WHERE id = 'sr:acme:default:v2'",
                vec![],
            )[0]["generation"]
            .as_str()
            .unwrap()
            .to_owned();
        let h_v1 = crate::storage_do::ClaimPinHolder {
            repo: "official/base".into(),
            sysroot_id: "sr:acme:default:v1".into(),
            generation: v1_gen,
            readable: true,
        };
        let h_v2 = crate::storage_do::ClaimPinHolder {
            repo: "official/base".into(),
            sysroot_id: "sr:acme:default:v2".into(),
            generation: v2_gen,
            readable: true,
        };
        assert!(!verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild,
            Some("official/base"),
            None,
            std::slice::from_ref(&h_v1),
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        ));
        assert!(verify_registry_pull_digest_claims_for_tenant(
            &db,
            "org-acme",
            &wild,
            Some("official/base"),
            None,
            &[h_v1, h_v2],
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            NOW,
        ));
        // Pinned scope targeting v1 is denied; pinned scope targeting v2 stays allowed.
        let mut pin_v1 = RemoteScope::full();
        pin_v1.sysroot_id = Some("sr:acme:default:v1".into());
        pin_v1.registry_push = false;
        assert!(
            authorize_tenant_at(
                &db,
                alice.uid,
                false,
                None,
                &mut pin_v1,
                None,
                Some("org-acme"),
                false,
                TenantService::Registry,
                NOW,
            )
            .is_none()
        );
        let mut pin_v2 = RemoteScope::full();
        pin_v2.sysroot_id = Some("sr:acme:default:v2".into());
        pin_v2.registry_push = false;
        assert!(
            authorize_tenant_at(
                &db,
                alice.uid,
                false,
                None,
                &mut pin_v2,
                None,
                Some("org-acme"),
                false,
                TenantService::Registry,
                NOW,
            )
            .is_some()
        );
    }

    #[test]
    fn r4_h7_h8_anchor_promotion_preserves_delegation_and_pin_revert_fails_closed() {
        let fx = fixtures();
        let (mut db, root, alice, bob) = setup_db();
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );

        // Publish official_public v1 under delegation bound to anchor A (epoch 1).
        let ref1 = format!("official/os@sha256:{}", "aa".repeat(32));
        let pub1 = sign_catalog_req(
            &fx.official_delegate,
            "root",
            "official_public",
            DdiKind::Rootfs,
            "os-chain",
            "1.0.0",
            "pk:official:release",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_PUBLIC_UNENCRYPTED,
            None,
            None,
            Some(&ref1),
            Some("del-official-2026-01"),
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &root, None, pub1, Some(&fx.trust_sha384), NOW).status,
            201
        );

        let cold_slh_sk = {
            let b = &fx.cold_root.bundle;
            let pk = b.public_keys();
            let mut sk = [0u8; 128];
            sk[0..32].copy_from_slice(&b.slh_dsa_sk_seed);
            sk[32..64].copy_from_slice(&b.slh_dsa_sk_prf);
            sk[64..128].copy_from_slice(&pk.slh_dsa_sha2_256s_pk);
            sk
        };
        let revoked_dummy_kid = "de".repeat(48);

        // Rotate A (epoch 1) -> B (epoch 2), keeping `fx.cold_root` active while adding a revoked
        // key and revoked delegation entry without raising `min_delegation_revocation_seq` above 5.
        let mut trust_b: TrustBundleWire = serde_json::from_str(&fx.trust_json).unwrap();
        trust_b.epoch = 2;
        trust_b.revoked.insert(revoked_dummy_kid.clone());
        trust_b
            .revoked_delegations
            .insert("del-revoked-dummy".into());
        let trust_b_json = serde_json::to_string(&trust_b).unwrap();
        let trust_b_sha = sha384_hex(trust_b_json.as_bytes());
        let (rab, sab) = os_image::sign_trust_rotation(
            fx.trust_json.as_bytes(),
            trust_b_json.as_bytes(),
            &fx.cold_root.bundle.ml_dsa_87_seed,
            &cold_slh_sk,
        )
        .unwrap();
        assert_eq!(
            apply_trust_rotations_db(
                &mut db,
                &root,
                ApplyTrustRotationsReq {
                    trust_json: None,
                    rotations: vec![TrustRotationStepReq {
                        payload_b64: None,
                        signature: None,
                        rotation_json: Some(String::from_utf8(rab).unwrap()),
                        signature_json: Some(String::from_utf8(sab).unwrap()),
                    }],
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            200
        );

        // Promote OS_IMAGE_TRUST_SHA384 pin from A -> B and rotate B (epoch 2) -> C (epoch 3).
        let mut trust_c = trust_b.clone();
        trust_c.epoch = 3;
        let trust_c_json = serde_json::to_string(&trust_c).unwrap();
        let (rbc, sbc) = os_image::sign_trust_rotation(
            trust_b_json.as_bytes(),
            trust_c_json.as_bytes(),
            &fx.cold_root.bundle.ml_dsa_87_seed,
            &cold_slh_sk,
        )
        .unwrap();
        assert_eq!(
            apply_trust_rotations_db(
                &mut db,
                &root,
                ApplyTrustRotationsReq {
                    trust_json: None,
                    rotations: vec![TrustRotationStepReq {
                        payload_b64: None,
                        signature: None,
                        rotation_json: Some(String::from_utf8(rbc).unwrap()),
                        signature_json: Some(String::from_utf8(sbc).unwrap()),
                    }],
                },
                Some(&trust_b_sha),
                NOW,
            )
            .status,
            200
        );

        // R3-H7: Valid delegation originally registered under anchor A MUST stay active after A->B->C!
        let listed = list_delegations_db(&db, &bob, Some(&trust_b_sha), false, NOW);
        assert_eq!(listed.status, 200, "{:?}", listed.body);
        assert_eq!(listed.body["anchor_trust_sha384"], json!(trust_b_sha));
        assert_eq!(listed.body["trust_epoch"], json!(3));
        assert_eq!(listed.body["delegations"].as_array().unwrap().len(), 1);
        assert_eq!(
            listed.body["delegations"][0]["delegation_id"],
            json!("del-official-2026-01")
        );
        // Existing official catalog item v1 remains claimable under promoted pin B.
        let claim_v1 = claim_catalog_ddi_with_backing_db(
            &mut db,
            &alice,
            "ddi:official_public:os-chain:1.0.0",
            ClaimCatalogDdiReq {
                org: "acme".into(),
                namespace: "default".into(),
                slug: "chain1".into(),
                display_name: String::new(),
                labels: BTreeMap::new(),
                bootable: false,
            },
            Some(&trust_b_sha),
            NOW,
            OciClaimBacking::MaterializedDigestOci { image_ref: ref1 },
        );
        assert_eq!(claim_v1.status, 201, "{:?}", claim_v1.body);

        // Simulate a legacy row still holding `trust_sha384 = A` (without rebinding):
        // verified ancestor ancestry still accepts it AND identical re-registration cleanly
        // re-binds it with HTTP 200 (not 409), while a second duplicate returns 409.
        db.run(
            "UPDATE cold_root_delegations SET trust_sha384 = ? WHERE delegation_id = 'del-official-2026-01'",
            vec![text(&fx.trust_sha384)],
        );
        assert!(
            resolve_verified_official_delegation(
                &db,
                Some(&trust_b_sha),
                None,
                "pk:official:release",
                1,
                NOW,
            )
            .is_ok(),
            "ancestor-bound delegation must resolve after A->B->C promotion"
        );
        let rebind = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                trust_json: None,
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
                rotations: Vec::new(),
            },
            Some(&trust_b_sha),
            NOW,
        );
        assert_eq!(rebind.status, 200, "{:?}", rebind.body);
        assert_eq!(rebind.body["rebound"], json!(true));
        let dup = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                trust_json: None,
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
                rotations: Vec::new(),
            },
            Some(&trust_b_sha),
            NOW,
        );
        assert_eq!(dup.status, 409);

        // Unrelated trust anchor X (never in A->B->C ancestry) is still rejected with 403.
        db.run(
            "UPDATE cold_root_delegations SET trust_sha384 = ? WHERE delegation_id = 'del-official-2026-01'",
            vec![text(&"cc".repeat(48))],
        );
        assert_eq!(
            resolve_verified_official_delegation(
                &db,
                Some(&trust_b_sha),
                Some("del-official-2026-01"),
                "pk:official:release",
                1,
                NOW,
            )
            .unwrap_err()
            .status,
            403
        );
        db.run(
            "UPDATE cold_root_delegations SET trust_sha384 = ? WHERE delegation_id = 'del-official-2026-01'",
            vec![text(&trust_b_sha)],
        );

        // R3-H8: Reverting OS_IMAGE_TRUST_SHA384 pin back to A MUST fail closed with 403 and
        // MUST NOT overwrite epoch 3 or drop revoked keys!
        let revert_reg = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                trust_json: Some(fx.trust_json.clone()),
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
                rotations: Vec::new(),
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(revert_reg.status, 403, "{:?}", revert_reg.body);
        let st_still_c = load_trust_state(&db).unwrap();
        assert_eq!(st_still_c.trust_epoch, 3);
        assert_eq!(st_still_c.anchor_trust_sha384, trust_b_sha);

        // Even if `cold_root_trust_state` row 1 is manually cleared, `cold_root_trust_floor`
        // STILL blocks rolling back to A (epoch 1 < floor epoch 3 & dropped revoked key)!
        db.run("DELETE FROM cold_root_trust_state", vec![]);
        let floor_block = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                trust_json: Some(fx.trust_json.clone()),
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
                rotations: Vec::new(),
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(floor_block.status, 403, "{:?}", floor_block.body);
        let floor = load_trust_floor(&db).unwrap();
        assert_eq!(floor.max_seen_epoch, 3);
        assert_eq!(floor.max_min_delegation_revocation_seq, 5);
        assert!(floor.revoked_keys_json.contains(&revoked_dummy_kid));
        assert!(floor.revoked_delegations_json.contains("del-revoked-dummy"));
    }

    #[test]
    fn r5_h2_h3_h4_h6_h7_h9_h10_m4_closure_suite() {
        let fx = fixtures();
        let (mut db, root, alice, _bob) = setup_db();

        // 1. R4-H2: Trust without release keys fails closed with 409 `catalog_signature_referrer_required`.
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );
        let no_rel_err = active_release_trust_json_for_verify(&db, Some(&fx.trust_sha384), true)
            .unwrap_err();
        assert_eq!(no_rel_err.status, 409);
        assert_eq!(
            no_rel_err.body["error"],
            json!("catalog_signature_referrer_required")
        );

        // Register a trust bundle carrying dedicated non-revoked release ML-DSA-87 + SLH-DSA keys.
        let release_key = KeyFixture::from_tag(0x91);
        let mut trust_with_rel = parse_trust_bundle_wire(&fx.trust_json).unwrap();
        trust_with_rel.release_keys.insert(
            release_key.dsa_kid.clone(),
            TrustKeyEntryWire {
                alg: ALG_ML_DSA_87.to_owned(),
                public_key: release_key.dsa_pk_b64.clone(),
            },
        );
        trust_with_rel.release_slh_keys.insert(
            release_key.slh_kid.clone(),
            TrustKeyEntryWire {
                alg: ALG_SLH_DSA_SHA2_256S.to_owned(),
                public_key: release_key.slh_pk_b64.clone(),
            },
        );
        let rel_trust_json = serde_json::to_string(&trust_with_rel).unwrap();
        let rel_trust_sha = sha384_hex(rel_trust_json.as_bytes());
        let (mut rel_db, rel_root, _, _) = setup_db();
        let rel_reg = register_delegation_db(
            &mut rel_db,
            &rel_root,
            RegisterDelegationReq {
                rotations: Vec::new(),
                trust_json: Some(rel_trust_json),
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
            },
            Some(&rel_trust_sha),
            NOW,
        );
        assert_eq!(rel_reg.status, 201, "{:?}", rel_reg.body);
        let exported = active_release_trust_json_for_verify(&rel_db, Some(&rel_trust_sha), true)
            .expect("release trust exported");
        let parsed_trust = os_image::Trust::parse(exported.as_bytes()).expect("valid os_image::Trust");
        let top_bytes = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}"#;
        let top_hex = cowtree::oci_sha256(top_bytes).to_hex();
        let make_ref_and_sig = |signer: &KeyFixture, payload: &[u8], subj_hex: &str, at: &str| {
            let (ml_sig, slh_sig) =
                signer.sign_dual(os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4, payload);
            let dual = DualSignatureV4 {
                version: SCHEMA_VERSION_V4,
                domain: os_image::SIGNING_DOMAIN_OCI_ARTIFACT_V4.to_owned(),
                mldsa: DetachedSigV4 {
                    format: DETACHED_FORMAT.to_owned(),
                    version: SCHEMA_VERSION_V4,
                    alg: ALG_ML_DSA_87.to_owned(),
                    key: signer.dsa_kid.clone(),
                    signature: ml_sig,
                },
                slh: DetachedSigV4 {
                    format: DETACHED_FORMAT.to_owned(),
                    version: SCHEMA_VERSION_V4,
                    alg: ALG_SLH_DSA_SHA2_256S.to_owned(),
                    key: signer.slh_kid.clone(),
                    signature: slh_sig,
                },
            };
            let sig_bytes = serde_json::to_vec(&dual).unwrap();
            let sig_hex = cowtree::oci_sha256(&sig_bytes).to_hex();
            let ref_manifest = os_oci::OciImageManifest {
                schema_version: 2,
                media_type: Some(os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into()),
                artifact_type: Some(at.to_owned()),
                config: os_oci::OciDescriptor {
                    media_type: "application/vnd.oci.empty.v1+json".into(),
                    digest: format!("sha256:{}", cowtree::oci_sha256(b"{}").to_hex()),
                    size: 2,
                    urls: None,
                    annotations: None,
                    data: None,
                    artifact_type: None,
                    platform: None,
                },
                layers: vec![os_oci::OciDescriptor {
                    media_type: os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4.into(),
                    digest: format!("sha256:{sig_hex}"),
                    size: sig_bytes.len() as u64,
                    urls: None,
                    annotations: None,
                    data: None,
                    artifact_type: None,
                    platform: None,
                }],
                subject: Some(os_oci::OciDescriptor {
                    media_type: os_oci::OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
                    digest: format!("sha256:{subj_hex}"),
                    size: top_bytes.len() as u64,
                    urls: None,
                    annotations: None,
                    data: None,
                    artifact_type: None,
                    platform: None,
                }),
                annotations: None,
            };
            let ref_bytes = serde_json::to_vec(&ref_manifest).unwrap();
            let ref_hex = cowtree::oci_sha256(&ref_bytes).to_hex();
            (ref_hex, ref_bytes, sig_hex, sig_bytes)
        };
        let (good_rh, good_rb, good_sh, good_sb) = make_ref_and_sig(
            &release_key,
            top_bytes,
            &top_hex,
            os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4,
        );
        let good_blobs: std::collections::HashSet<String> = [good_sh.clone()].into();
        let verified = crate::storage_do::verify_oci_release_signature_referrer_bytes(
            &parsed_trust,
            &top_hex,
            top_bytes,
            &good_rh,
            &good_rb,
            &good_blobs,
            |h| Ok((h == good_sh).then(|| good_sb.clone())),
        )
        .unwrap();
        assert_eq!(
            verified,
            Some((good_sh.clone(), release_key.dsa_kid.clone(), release_key.slh_kid.clone()))
        );
        // Tampered manifest bytes rejected.
        assert!(
            crate::storage_do::verify_oci_release_signature_referrer_bytes(
                &parsed_trust,
                &top_hex,
                b"tampered",
                &good_rh,
                &good_rb,
                &good_blobs,
                |h| Ok((h == good_sh).then(|| good_sb.clone())),
            )
            .unwrap()
            .is_none()
        );
        // Unsealed signature blob not in `allowed_blobs` rejected.
        assert!(
            crate::storage_do::verify_oci_release_signature_referrer_bytes(
                &parsed_trust,
                &top_hex,
                top_bytes,
                &good_rh,
                &good_rb,
                &std::collections::HashSet::new(),
                |_| Ok(Some(good_sb.clone())),
            )
            .unwrap()
            .is_none()
        );
        // Wrong subject digest rejected.
        let (ws_rh, ws_rb, ws_sh, ws_sb) = make_ref_and_sig(
            &release_key,
            top_bytes,
            &"00".repeat(32),
            os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4,
        );
        assert!(
            crate::storage_do::verify_oci_release_signature_referrer_bytes(
                &parsed_trust,
                &top_hex,
                top_bytes,
                &ws_rh,
                &ws_rb,
                &[ws_sh.clone()].into(),
                |_| Ok(Some(ws_sb.clone())),
            )
            .unwrap()
            .is_none()
        );
        // Catalog-only delegation key MUST NOT verify `os.oci.artifact.v4` referrers.
        let (del_rh, del_rb, del_sh, del_sb) = make_ref_and_sig(
            &fx.official_delegate,
            top_bytes,
            &top_hex,
            os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4,
        );
        assert!(
            crate::storage_do::verify_oci_release_signature_referrer_bytes(
                &parsed_trust,
                &top_hex,
                top_bytes,
                &del_rh,
                &del_rb,
                &[del_sh.clone()].into(),
                |_| Ok(Some(del_sb.clone())),
            )
            .unwrap()
            .is_none()
        );
        assert!(release_signer_pair_active_in_trust(
            &rel_db,
            Some(&rel_trust_sha),
            true,
            &release_key.dsa_kid,
            &release_key.slh_kid,
        ));
        // Revoking the release key rejects both post-await active check and referrer verify.
        rel_db.run(
            "UPDATE cold_root_trust_floor SET revoked_keys_json = ? WHERE id = 1",
            vec![text(&serde_json::to_string(&vec![&release_key.dsa_kid]).unwrap())],
        );
        assert!(!release_signer_pair_active_in_trust(
            &rel_db,
            Some(&rel_trust_sha),
            true,
            &release_key.dsa_kid,
            &release_key.slh_kid,
        ));

        // 2. R4-H4 + R4-H6 + R4-H7: Shared digest sibling isolation, claim-scoped blob check,
        // and cross-repo / cross-generation holder isolation.
        let shared_dig = "55".repeat(32);
        let shared_ref = format!("official/shared@sha256:{shared_dig}");
        let other_repo_ref = format!("official/other@sha256:{}", "66".repeat(32));
        for (ver, r) in [("1.0.0", &shared_ref), ("1.1.0", &shared_ref), ("2.0.0", &other_repo_ref)] {
            let req = sign_catalog_req(
                &fx.official_delegate,
                "root",
                "official_public",
                DdiKind::Rootfs,
                "shared-img",
                ver,
                "pk:official:release",
                1,
                ROOT_DIGEST_A,
                ENCRYPTION_PUBLIC_UNENCRYPTED,
                None,
                None,
                Some(r),
                Some("del-official-2026-01"),
            );
            assert_eq!(
                publish_catalog_ddi_db(&mut db, &root, None, req, Some(&fx.trust_sha384), NOW).status,
                201
            );
        }
        for (id, slug, iref, cid, gen_id) in [
            ("sr:acme:default:sa", "sa", &shared_ref, "ddi:official_public:shared-img:1.0.0", "gen-a"),
            ("sr:acme:default:sb", "sb", &shared_ref, "ddi:official_public:shared-img:1.1.0", "gen-b"),
            ("sr:acme:default:sc", "sc", &other_repo_ref, "ddi:official_public:shared-img:2.0.0", "gen-c"),
        ] {
            db.run(
                "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
                 VALUES(?, 'org:acme', 'ns:acme:default', ?, ?, 'oci', NULL, NULL, ?, '{}', 501, ?, 'ready', ?, ?, ?, 1)",
                vec![text(id), text(slug), text(slug), text(iref), int(NOW), text(gen_id), text(cid), text(ROOT_DIGEST_A)],
            );
        }
        // Revoke `1.0.0` (sa), keep `1.1.0` (sb) active -> unpinned pull of shared_dig MUST succeed!
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &root, "ddi:official_public:shared-img:1.0.0", NOW).status,
            200
        );
        let wild = RemoteScope::full();
        assert!(
            check_registry_pull_digest_claims_for_tenant_with_backfill(
                &db, "org-acme", &wild, Some("official/shared"), Some(&shared_dig),
                &[], false, false, alice.uid, false, None, None, Some(&fx.trust_sha384), NOW
            ).0,
            "R4-H4: healthy sibling sb must not be vetoed by revoked sa sharing same digest"
        );
        // R4-H6: Claim-scoped bearer pinned to active `sb` CANNOT read unrelated blob (`holders = []`)
        // or blob only held by another claim/generation, even when `used_by_unpinned = true`!
        let mut pin_sb = RemoteScope::full();
        pin_sb.sysroot_id = Some("sr:acme:default:sb".into());
        assert!(
            !check_registry_pull_digest_claims_for_tenant_with_backfill(
                &db, "org-acme", &pin_sb, Some("official/shared"), None,
                &[], true, true, alice.uid, false, None, None, Some(&fx.trust_sha384), NOW
            ).0,
            "R4-H6: claim-scoped bearer must fail closed on empty blob holders"
        );
        let stale_gen_holder = crate::storage_do::ClaimPinHolder {
            repo: "official/shared".into(),
            sysroot_id: "sr:acme:default:sb".into(),
            generation: "gen-old".into(),
            readable: true,
        };
        assert!(
            !check_registry_pull_digest_claims_for_tenant_with_backfill(
                &db, "org-acme", &pin_sb, Some("official/shared"), None,
                &[stale_gen_holder], true, false, alice.uid, false, None, None, Some(&fx.trust_sha384), NOW
            ).0,
            "R4-H7: stale generation holder must not authorize recreated sysroot generation"
        );
        let valid_sb_holder = crate::storage_do::ClaimPinHolder {
            repo: "official/shared".into(),
            sysroot_id: "sr:acme:default:sb".into(),
            generation: "gen-b".into(),
            readable: true,
        };
        assert!(
            check_registry_pull_digest_claims_for_tenant_with_backfill(
                &db, "org-acme", &pin_sb, Some("official/shared"), None,
                &[valid_sb_holder], true, false, alice.uid, false, None, None, Some(&fx.trust_sha384), NOW
            ).0
        );
        // Now revoke `1.1.0` (sb) too: standalone pull denied, unpinned index child allowed!
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &root, "ddi:official_public:shared-img:1.1.0", NOW).status,
            200
        );
        assert!(
            !check_registry_pull_digest_claims_for_tenant_with_backfill(
                &db, "org-acme", &wild, Some("official/shared"), Some(&shared_dig),
                &[], false, false, alice.uid, false, None, None, Some(&fx.trust_sha384), NOW
            ).0
        );
        assert!(
            check_registry_pull_digest_claims_for_tenant_with_backfill(
                &db, "org-acme", &wild, Some("official/shared"), Some(&shared_dig),
                &[], false, true, alice.uid, false, None, None, Some(&fx.trust_sha384), NOW
            ).0,
            "R4-H4: child manifest reachable from ordinary unpinned index must pass for unpinned caller"
        );
        // R4-H7: Active holder in `official/other` MUST NOT authorize revoked blob in `official/shared`.
        let revoked_shared_h = crate::storage_do::ClaimPinHolder {
            repo: "official/shared".into(),
            sysroot_id: "sr:acme:default:sa".into(),
            generation: "gen-a".into(),
            readable: true,
        };
        let active_other_repo_h = crate::storage_do::ClaimPinHolder {
            repo: "official/other".into(),
            sysroot_id: "sr:acme:default:sc".into(),
            generation: "gen-c".into(),
            readable: true,
        };
        assert!(
            !check_registry_pull_digest_claims_for_tenant_with_backfill(
                &db, "org-acme", &wild, Some("official/shared"), None,
                &[revoked_shared_h, active_other_repo_h], true, false, alice.uid, false, None, None, Some(&fx.trust_sha384), NOW
            ).0,
            "R4-H7: cross-repo active holder must not authorize revoked blob in target repo"
        );

        // 3. R4-H3 + R4-H9: Bounded resumable backfill pagination + restore reconcile + unresolved reset.
        let (p1, more1, cur1) =
            list_digest_claims_for_backfill_batch(&db, "org-acme", None, 2, true);
        assert_eq!(p1.len(), 2);
        assert!(more1);
        assert!(p1.iter().all(|c| c.already_verified));
        let (p2, more2, _cur2) =
            list_digest_claims_for_backfill_batch(&db, "org-acme", cur1.as_deref(), 2, true);
        assert_eq!(p2.len(), 1);
        assert!(!more2);
        mark_digest_claims_unresolved_for_tenant(
            &mut db,
            "org-acme",
            &[("sr:acme:default:sc".into(), "gen-c".into(), "graph_limit_exceeded".into())],
        );
        let unres_row = &db.rows::<Value>(
            "SELECT oci_pin_verified, oci_pin_error FROM sysroots WHERE id = 'sr:acme:default:sc'",
            vec![],
        )[0];
        assert_eq!(unres_row["oci_pin_verified"], json!(0));
        assert_eq!(unres_row["oci_pin_error"], json!("graph_limit_exceeded"));

        let dummy_stage_req = |vol: &str,
                               tenant: Option<&str>,
                               del_id: &str,
                               root_hex: &str,
                               revision: u64,
                               expires_at_ms: u64|
         -> StageOfficialVolumeReq {
            StageOfficialVolumeReq {
                volume_id: vol.into(),
                tenant: tenant.map(str::to_owned),
                delegation_id: del_id.into(),
                publisher_key_id: None,
                key_epoch: None,
                expected_root_sha384: root_hex.into(),
                revision,
                expires_at_ms,
                mldsa_sig_b64: String::new(),
                slh_sig_b64: String::new(),
            }
        };
        let stage_exp_ms = (NOW + 300) * 1000;
        // 4. R4-H10 + R5-H8: Official public volume staging requires signed coordinates, mandatory
        // root, monotonic revision, bounded expires_at_ms, and persists binding past expiry/consume.
        let fresh_vol = "official-fresh-vol-1";
        let valid_stage = {
            let tx_bytes = official_stage_v4_transcript(
                "org-personal-0",
                fresh_vol,
                ROOT_DIGEST_A,
                "del-official-2026-01",
                1,
                stage_exp_ms,
            );
            let (ml_sig, slh_sig) = fx
                .official_delegate
                .sign_dual(SIGNING_DOMAIN_OFFICIAL_STAGE_V4, &tx_bytes);
            StageOfficialVolumeReq {
                volume_id: fresh_vol.into(),
                tenant: Some("org-personal-0".into()),
                delegation_id: "del-official-2026-01".into(),
                publisher_key_id: None,
                key_epoch: None,
                expected_root_sha384: ROOT_DIGEST_A.into(),
                revision: 1,
                expires_at_ms: stage_exp_ms,
                mldsa_sig_b64: ml_sig,
                slh_sig_b64: slh_sig,
            }
        };
        assert!(!volume_allows_public_unencrypted(
            &db, "org-personal-0", Some(fresh_vol), None, 0, None, false, Some(&fx.trust_sha384), NOW
        ));
        // Non-root caller rejected with 403.
        assert_eq!(
            stage_official_volume_db(
                &mut db,
                &alice,
                valid_stage.clone(),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403
        );
        // R5-L1: `:`, `.`, `..` rejected on both staging and verify-backing preflight.
        for bad_vid in ["bad:colon", ".", ".."] {
            assert_eq!(
                stage_official_volume_db(
                    &mut db,
                    &root,
                    dummy_stage_req(
                        bad_vid,
                        None,
                        "del-official-2026-01",
                        ROOT_DIGEST_A,
                        1,
                        stage_exp_ms,
                    ),
                    Some(&fx.trust_sha384),
                    NOW,
                )
                .status,
                400,
                "R5-L1: staging must reject invalid volume_id {bad_vid:?}"
            );
            assert_eq!(
                prepare_verify_backing_preflight_db(
                    &db,
                    &alice,
                    VerifyCatalogBackingReq {
                        visibility: Some("org".into()),
                        scope: None,
                        org_id: Some("org:acme".into()),
                        org: None,
                        tenant: None,
                        volume_id: Some(bad_vid.into()),
                        oci_ref: None,
                        expected_root_sha384: ROOT_DIGEST_A.into(),
                        zk_encrypted: Some(true),
                    },
                )
                .unwrap_err()
                .status,
                400,
                "R5-L1: verify-backing must reject invalid volume_id {bad_vid:?}"
            );
        }
        // Reserved `sr_*` prefix rejected with 409 `catalog_backing_volume_aliased`.
        let sr_alias = stage_official_volume_db(
            &mut db,
            &root,
            dummy_stage_req(
                "sr_personal_0_default_x",
                None,
                "del-official-2026-01",
                ROOT_DIGEST_A,
                1,
                stage_exp_ms,
            ),
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(sr_alias.status, 409);
        assert_eq!(sr_alias.body["error"], json!("catalog_backing_volume_aliased"));
        // Unsigned / blank root / wrong TTL / tampered coordinate / revision 0 all rejected!
        let mut unsigned = valid_stage.clone();
        unsigned.mldsa_sig_b64.clear();
        assert_eq!(
            stage_official_volume_db(&mut db, &root, unsigned, Some(&fx.trust_sha384), NOW).status,
            403
        );
        let mut tampered_root = valid_stage.clone();
        tampered_root.expected_root_sha384 = "99".repeat(48);
        assert_eq!(
            stage_official_volume_db(&mut db, &root, tampered_root, Some(&fx.trust_sha384), NOW)
                .status,
            403,
            "R5-H8: tampered expected_root_sha384 must fail dual-sig verification"
        );
        let mut tampered_rev = valid_stage.clone();
        tampered_rev.revision = 2;
        assert_eq!(
            stage_official_volume_db(&mut db, &root, tampered_rev, Some(&fx.trust_sha384), NOW)
                .status,
            403,
            "R5-H8: tampered revision must fail dual-sig verification"
        );
        let mut tampered_exp = valid_stage.clone();
        tampered_exp.expires_at_ms = (NOW + 301) * 1000;
        assert_eq!(
            stage_official_volume_db(&mut db, &root, tampered_exp, Some(&fx.trust_sha384), NOW)
                .status,
            403,
            "R5-H8: tampered expires_at_ms must fail dual-sig verification"
        );
        assert_eq!(
            stage_official_volume_db(
                &mut db,
                &root,
                dummy_stage_req(
                    fresh_vol,
                    Some("org-personal-0"),
                    "del-official-2026-01",
                    "",
                    1,
                    stage_exp_ms,
                ),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            400,
            "R5-H8: blank expected_root_sha384 must be rejected"
        );
        assert_eq!(
            stage_official_volume_db(
                &mut db,
                &root,
                dummy_stage_req(
                    fresh_vol,
                    Some("org-personal-0"),
                    "del-official-2026-01",
                    ROOT_DIGEST_A,
                    0,
                    stage_exp_ms,
                ),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            400,
            "R5-H8: revision 0 must be rejected"
        );
        assert_eq!(
            stage_official_volume_db(
                &mut db,
                &root,
                dummy_stage_req(
                    fresh_vol,
                    Some("org-personal-0"),
                    "del-official-2026-01",
                    ROOT_DIGEST_A,
                    1,
                    (NOW + 30) * 1000,
                ),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            400,
            "R5-H8: expires_at_ms < 60s must be rejected"
        );
        // Duplicate JSON keys / unknown fields rejected by `os_image::parse`.
        assert!(os_image::parse::<StageOfficialVolumeReq>(
            br#"{"volume_id":"a","volume_id":"b"}"#
        ).is_err());
        assert!(os_image::parse::<StageOfficialVolumeReq>(
            br#"{"volume_id":"a","extra":1}"#
        ).is_err());
        assert!(os_image::parse::<VerifyCatalogBackingReq>(
            br#"{"scope":"org","expected_root_sha384":"aa","extra":1}"#
        ).is_err());
        // Valid dual-signed root staging succeeds and unlocks `volume_allows_public_unencrypted` until expiry.
        let staged_ok = stage_official_volume_db(
            &mut db,
            &root,
            valid_stage.clone(),
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(staged_ok.status, 200, "{:?}", staged_ok.body);
        assert_eq!(staged_ok.body["revision"], json!(1));
        assert_eq!(staged_ok.body["expires_at_ms"], json!(stage_exp_ms));
        // Replaying the exact same revision returns 409 `catalog_staging_revision_replay`.
        let replay = stage_official_volume_db(
            &mut db,
            &root,
            valid_stage.clone(),
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(replay.status, 409);
        assert_eq!(replay.body["error"], json!("catalog_staging_revision_replay"));
        assert!(volume_allows_public_unencrypted(
            &db, "org-personal-0", Some(fresh_vol), None, 0, None, false, Some(&fx.trust_sha384), NOW
        ));
        assert!(!volume_allows_public_unencrypted(
            &db, "org-personal-0", Some(fresh_vol), None, 0, None, false, Some(&fx.trust_sha384), NOW + 301
        ));
        // Publishing with mismatched root returns 409 `catalog_root_digest_mismatch` BOTH while
        // active AND after the staging row expires (`R5-H8`)!
        let wrong_root = "99".repeat(48);
        let bad_pub = sign_catalog_req(
            &fx.official_delegate,
            "root",
            "official_public",
            DdiKind::Rootfs,
            "staged-os",
            "1.0.0",
            "pk:official:release",
            1,
            &wrong_root,
            ENCRYPTION_PUBLIC_UNENCRYPTED,
            Some("org-personal-0"),
            Some(fresh_vol),
            None,
            Some("del-official-2026-01"),
        );
        let bad_res = publish_catalog_ddi_db(&mut db, &root, None, bad_pub.clone(), Some(&fx.trust_sha384), NOW);
        assert_eq!(bad_res.status, 409);
        assert_eq!(bad_res.body["error"], json!("catalog_root_digest_mismatch"));
        let bad_res_expired = publish_catalog_ddi_db(
            &mut db,
            &root,
            None,
            bad_pub,
            Some(&fx.trust_sha384),
            NOW + 600,
        );
        assert_eq!(bad_res_expired.status, 409);
        assert_eq!(
            bad_res_expired.body["error"],
            json!("catalog_root_digest_mismatch"),
            "R5-H8: expired unconsumed staging row must still reject mismatched root on publish"
        );
        // Publishing with matching root succeeds (201) and marks the staging row consumed while
        // retaining `revision` against replay (`R5-H8`)!
        let good_pub = sign_catalog_req(
            &fx.official_delegate,
            "root",
            "official_public",
            DdiKind::Rootfs,
            "staged-os",
            "1.0.0",
            "pk:official:release",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_PUBLIC_UNENCRYPTED,
            Some("org-personal-0"),
            Some(fresh_vol),
            None,
            Some("del-official-2026-01"),
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &root, None, good_pub, Some(&fx.trust_sha384), NOW).status,
            201
        );
        assert!(
            db.rows::<Value>(
                "SELECT 1 FROM catalog_official_staging WHERE volume_id = ? AND consumed_at_ms IS NULL",
                vec![text(fresh_vol)],
            )
            .is_empty(),
            "successful publish must mark staging row consumed"
        );
        let post_consume_replay = stage_official_volume_db(
            &mut db,
            &root,
            valid_stage,
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(
            post_consume_replay.status, 409,
            "R5-H8: consumed staging revision must remain blocked against replay"
        );
        assert_eq!(
            post_consume_replay.body["error"],
            json!("catalog_staging_revision_replay")
        );

        // 5. R4-H10 (`verify-backing`) + R4-M4 (`scope.allows_registry(repo, true)`).
        let (vb_req, enc_mode, want_zk) = prepare_verify_backing_preflight_db(
            &db,
            &alice,
            VerifyCatalogBackingReq {
                visibility: Some("org".into()),
                scope: None,
                org_id: Some("org:acme".into()),
                org: None,
                tenant: None,
                volume_id: Some("sr_acme_default_unlabelled".into()),
                oci_ref: None,
                expected_root_sha384: ROOT_DIGEST_A.into(),
                zk_encrypted: Some(true),
            },
        )
        .expect("ordinary unlabelled org volume preflight passes auth");
        assert_eq!(vb_req.tenant, "org-acme");
        assert_eq!(enc_mode, "encrypted");
        assert!(want_zk);

        let enc_err = prepare_verify_backing_preflight_db(
            &db,
            &alice,
            VerifyCatalogBackingReq {
                visibility: None,
                scope: Some("org".into()),
                org_id: None,
                org: Some("acme".into()),
                tenant: None,
                volume_id: Some("sr_acme_default_unlabelled".into()),
                oci_ref: None,
                expected_root_sha384: ROOT_DIGEST_A.into(),
                zk_encrypted: Some(false),
            },
        )
        .unwrap_err();
        assert_eq!(enc_err.status, 409);
        assert_eq!(enc_err.body["error"], json!("catalog_backing_encryption_mismatch"));

        let narrow_repo_root = ApiCaller {
            uid: 0,
            username: "root".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(RemoteScope {
                registry_push: true,
                registry_repos: vec!["official/allowed".into()],
                ..Default::default()
            }),
            cred: None,
        };
        assert!(
            prepare_verify_backing_preflight_db(
                &db,
                &narrow_repo_root,
                VerifyCatalogBackingReq {
                    visibility: Some("official_public".into()),
                    scope: None,
                    org_id: None,
                    org: None,
                    tenant: None,
                    volume_id: None,
                    oci_ref: Some(format!("official/allowed@sha256:{}", "77".repeat(32))),
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    zk_encrypted: Some(false),
                },
            )
            .is_ok(),
            "allowed official_public repo must pass preflight auth"
        );
        let pinned_org_root = ApiCaller {
            uid: 0,
            username: "root".into(),
            sa_principal: None,
            session_key: None,
            scope: Some(RemoteScope {
                org_id: Some("org:acme".into()),
                registry_push: true,
                volumes: true,
                ..Default::default()
            }),
            cred: None,
        };
        assert_eq!(
            stage_official_volume_db(
                &mut db,
                &pinned_org_root,
                dummy_stage_req(
                    "official-org-pinned-denied",
                    None,
                    "del-official-2026-01",
                    ROOT_DIGEST_A,
                    1,
                    stage_exp_ms,
                ),
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            403,
            "org-pinned root credential must not stage official_public volumes"
        );
        assert_eq!(
            prepare_verify_backing_preflight_db(
                &db,
                &narrow_repo_root,
                VerifyCatalogBackingReq {
                    visibility: Some("official_public".into()),
                    scope: None,
                    org_id: None,
                    org: None,
                    tenant: None,
                    volume_id: None,
                    oci_ref: Some(format!("official/denied@sha256:{}", "77".repeat(32))),
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    zk_encrypted: Some(false),
                },
            )
            .unwrap_err()
            .status,
            403
        );
        let denied_repo_pub = sign_catalog_req(
            &fx.official_delegate,
            "root",
            "official_public",
            DdiKind::Rootfs,
            "denied-repo",
            "1.0.0",
            "pk:official:release",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_PUBLIC_UNENCRYPTED,
            None,
            None,
            Some(&format!("official/denied@sha256:{}", "77".repeat(32))),
            Some("del-official-2026-01"),
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &narrow_repo_root, None, denied_repo_pub, Some(&fx.trust_sha384), NOW).status,
            403,
            "R4-M4: publish must enforce scope.allows_registry(repo, true)"
        );

        // 6. Phase 3 R6 (R5-H3 + R5-M1 + R5-M2 + R5-M6 + R5-M8):
        // Stale-only / deleted / non-ready / wrong-repo holder tuples MUST fail closed
        // (`(false, _)`) when `!used_by_unpinned` even though `saw_ready_holder` would be false!
        let unpinned_pull = RemoteScope {
            org_id: Some("org:acme".into()),
            registry_pull: true,
            ..Default::default()
        };
        let stale_holders = vec![
            crate::storage_do::ClaimPinHolder {
                repo: "acme/app".into(),
                sysroot_id: "sr:acme:default:sa".into(),
                generation: "stale-retired-gen".into(),
                readable: true,
            },
            crate::storage_do::ClaimPinHolder {
                repo: "acme/app".into(),
                sysroot_id: "sr:acme:default:deleted".into(),
                generation: "gen-gone".into(),
                readable: true,
            },
        ];
        let (stale_allowed, _) = check_registry_pull_digest_claims_with_backfill(
            &db,
            "org:acme",
            &unpinned_pull,
            Some("acme/app"),
            None,
            &stale_holders,
            true,
            false,
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            true,
            NOW,
        );
        assert!(
            !stale_allowed,
            "R5-H3: stale-only holder tuples must return allowed=false when !used_by_unpinned"
        );
        let (stale_shared_ok, _) = check_registry_pull_digest_claims_with_backfill(
            &db,
            "org:acme",
            &unpinned_pull,
            Some("acme/app"),
            None,
            &stale_holders,
            true,
            true,
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            true,
            NOW,
        );
        assert!(
            stale_shared_ok,
            "R5-H3: independently unpinned reachable object remains allowed"
        );
        // Empty holders with `require_pinned_membership == true` (mid-migration / unresolved repo):
        // fails closed in a repo with ready claims, succeeds in an unrelated repo with zero claims!
        let (empty_in_claimed_repo, _) = check_registry_pull_digest_claims_with_backfill(
            &db,
            "org:acme",
            &unpinned_pull,
            Some("official/shared"),
            None,
            &[],
            true,
            false,
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            true,
            NOW,
        );
        assert!(
            !empty_in_claimed_repo,
            "R5-H3: empty holders mid-migration must fail closed when repo has ready claims"
        );
        let (empty_in_other_repo, _) = check_registry_pull_digest_claims_with_backfill(
            &db,
            "org:acme",
            &unpinned_pull,
            Some("acme/totally-unrelated"),
            None,
            &[],
            true,
            false,
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            true,
            NOW,
        );
        assert!(
            empty_in_other_repo,
            "R5-H3: empty holders mid-migration must still allow unrelated repo with zero claims"
        );
        // R5-M1: `confirm_orphan_digest_claim_generations_for_tenant` separates live vs retired/gone.
        let orphans = confirm_orphan_digest_claim_generations_for_tenant(
            &db,
            "org-acme",
            &[
                ("sr:acme:default:sc".into(), "gen-c".into()),
                ("sr:acme:default:sc".into(), "gen-retired".into()),
                ("sr:acme:default:nonexistent".into(), "g0".into()),
            ],
        );
        assert_eq!(
            orphans,
            vec![
                ("sr:acme:default:sc".to_owned(), "gen-retired".to_owned()),
                ("sr:acme:default:nonexistent".to_owned(), "g0".to_owned()),
            ]
        );
        // R5-M6: Narrow volume_ids scope denied on verify-backing when volume is outside allowlist.
        let narrow_vol_alice = ApiCaller {
            uid: alice.uid,
            username: alice.username.clone(),
            sa_principal: None,
            session_key: None,
            scope: Some(RemoteScope {
                org_id: Some("org:acme".into()),
                registry_push: true,
                volumes: true,
                volume_ids: vec!["vol-allowed".into()],
                ..Default::default()
            }),
            cred: None,
        };
        assert_eq!(
            prepare_verify_backing_preflight_db(
                &db,
                &narrow_vol_alice,
                VerifyCatalogBackingReq {
                    visibility: Some("org".into()),
                    scope: None,
                    org_id: Some("org:acme".into()),
                    org: None,
                    tenant: None,
                    volume_id: Some("vol-secret".into()),
                    oci_ref: None,
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    zk_encrypted: Some(true),
                },
            )
            .unwrap_err()
            .status,
            403,
            "R5-M6: verify-backing must reject volume_id outside caller volume_ids scope"
        );
    }

    pub(crate) fn seed_verified_official_oci_ddi(
        db: &mut Db,
        slug: &str,
        oci_ref: &str,
        root_hex: &str,
    ) -> (String, String, u64) {
        let fx = fixtures();
        crate::test_sql::user(db, 0, "root");
        let root_sess_key = seed_root_sudo_session(db);
        let root = caller(0, "root", Some(&root_sess_key));
        let _ = register_delegation_db(
            db,
            &root,
            RegisterDelegationReq {
                rotations: Vec::new(),
                trust_json: Some(fx.trust_json.clone()),
                delegation_json: Some(fx.valid_del_json.clone()),
                delegation: None,
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        let req = sign_catalog_req(
            &fx.official_delegate,
            "root",
            "official_public",
            DdiKind::Rootfs,
            slug,
            "1.0.0",
            "pk:official:release",
            1,
            root_hex,
            ENCRYPTION_PUBLIC_UNENCRYPTED,
            None,
            None,
            Some(oci_ref),
            Some("del-official-2026-01"),
        );
        let res = publish_catalog_ddi_db(db, &root, None, req, Some(&fx.trust_sha384), NOW);
        assert_eq!(res.status, 201, "seed official OCI DDI failed: {:?}", res.body);
        (
            format!("ddi:official_public:{slug}:1.0.0"),
            fx.trust_sha384.clone(),
            NOW,
        )
    }

    #[test]
    fn r7_worker_r6_h1_h2_h3_h5_h7_m9_m11_closures() {
        let fx = fixtures();
        let (mut db, root, alice, _bob) = setup_db();
        assert_eq!(
            register_delegation_db(
                &mut db,
                &root,
                RegisterDelegationReq {
                    rotations: Vec::new(),
                    trust_json: Some(fx.trust_json.clone()),
                    delegation_json: Some(fx.valid_del_json.clone()),
                    delegation: None,
                },
                Some(&fx.trust_sha384),
                NOW,
            )
            .status,
            201
        );

        // 1. R6-H7 + R6-H5: Pre-R6 unsigned `catalog_official_staging` row (`sig_version = 0`)
        // is NEVER grandfathered by `volume_allows_public_unencrypted` / `volume_public_unencrypted_policy`!
        let leg_vol = "official-r7-legacy";
        let now_ms = NOW * 1000;
        db.run(
            "INSERT INTO catalog_official_staging(tenant, volume_id, publisher_uid, delegation_id, expected_root_sha384, revision, sig_version, created_at_ms, expires_at_ms) \
             VALUES('org-personal-0', ?, 0, 'del-official-2026-01', ?, 1, 0, ?, ?)",
            vec![
                text(leg_vol),
                text(ROOT_DIGEST_A),
                int(now_ms),
                int(now_ms + 600_000),
            ],
        );
        assert!(
            !volume_allows_public_unencrypted(
                &db,
                "org-personal-0",
                Some(leg_vol),
                None,
                0,
                None,
                false,
                Some(&fx.trust_sha384),
                NOW,
            ),
            "R6-H7: unsigned sig_version=0 staging row must be rejected"
        );
        // R6-M9: Revision > i64::MAX (and 0) rejected with 400 BEFORE SQLite saturation!
        for bad_rev in [0u64, (i64::MAX as u64) + 1, u64::MAX] {
            let bad = stage_official_volume_db(
                &mut db,
                &root,
                StageOfficialVolumeReq {
                    volume_id: leg_vol.into(),
                    tenant: Some("org-personal-0".into()),
                    delegation_id: "del-official-2026-01".into(),
                    publisher_key_id: None,
                    key_epoch: None,
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    revision: bad_rev,
                    expires_at_ms: now_ms + 300_000,
                    mldsa_sig_b64: String::new(),
                    slh_sig_b64: String::new(),
                },
                Some(&fx.trust_sha384),
                NOW,
            );
            assert_eq!(bad.status, 400, "R6-M9: revision {bad_rev} must fail with 400");
        }
        // Dual-signed v4 staging sets `sig_version = 4` and returns exact signed root + revision!
        let exp_ms = now_ms + 300_000;
        let transcript = official_stage_v4_transcript(
            "org-personal-0",
            leg_vol,
            ROOT_DIGEST_A,
            "del-official-2026-01",
            2,
            exp_ms,
        );
        let (ml_sig, slh_sig) = fx
            .official_delegate
            .sign_dual(SIGNING_DOMAIN_OFFICIAL_STAGE_V4, &transcript);
        let st_ok = stage_official_volume_db(
            &mut db,
            &root,
            StageOfficialVolumeReq {
                volume_id: leg_vol.into(),
                tenant: Some("org-personal-0".into()),
                delegation_id: "del-official-2026-01".into(),
                publisher_key_id: None,
                key_epoch: None,
                expected_root_sha384: ROOT_DIGEST_A.into(),
                revision: 2,
                expires_at_ms: exp_ms,
                mldsa_sig_b64: ml_sig,
                slh_sig_b64: slh_sig,
            },
            Some(&fx.trust_sha384),
            NOW,
        );
        assert_eq!(st_ok.status, 200, "v4 staging failed: {:?}", st_ok.body);
        let pol = volume_public_unencrypted_policy(
            &db,
            "org-personal-0",
            Some(leg_vol),
            None,
            0,
            None,
            false,
            Some(&fx.trust_sha384),
            NOW,
        )
        .expect("R6-H5/H7: dual-signed sig_version=4 staging must yield policy");
        assert_eq!(pol.expected_root_sha384, ROOT_DIGEST_A);
        assert_eq!(pol.staging_revision, Some(2));

        // 2. R6-H2: `list_digest_claims_for_backfill_batch` emits explicit `invalid_reason`
        // entries instead of silently dropping NULL/malformed `expected_root_sha384` or `image_ref`!
        let d_ok = "d1".repeat(32);
        let d_null = "d2".repeat(32);
        let d_bad_root = "d3".repeat(32);
        let ref_ok = format!("official/r7@sha256:{d_ok}");
        let ref_null = format!("official/r7@sha256:{d_null}");
        let ref_bad_root = format!("official/r7@sha256:{d_bad_root}");
        let ddi_req = sign_catalog_req(
            &fx.official_delegate,
            "root",
            "official_public",
            DdiKind::Rootfs,
            "r7-img",
            "1.0.0",
            "pk:official:release",
            1,
            ROOT_DIGEST_A,
            ENCRYPTION_PUBLIC_UNENCRYPTED,
            None,
            None,
            Some(&ref_ok),
            Some("del-official-2026-01"),
        );
        assert_eq!(
            publish_catalog_ddi_db(&mut db, &root, None, ddi_req, Some(&fx.trust_sha384), NOW)
                .status,
            201
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:acme:default:r7a', 'org:acme', 'ns:acme:default', 'r7a', 'r7a', 'oci', NULL, NULL, ?, '{}', 501, ?, 'ready', 'ga', 'ddi:official_public:r7-img:1.0.0', ?, 1)",
            vec![text(&ref_ok), int(NOW), text(ROOT_DIGEST_A)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:acme:default:r7b', 'org:acme', 'ns:acme:default', 'r7b', 'r7b', 'oci', NULL, NULL, ?, '{}', 501, ?, 'ready', 'gb', 'ddi:official_public:r7-img:1.0.0', NULL, 1)",
            vec![text(&ref_null), int(NOW)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:acme:default:r7c', 'org:acme', 'ns:acme:default', 'r7c', 'r7c', 'oci', NULL, NULL, ?, '{}', 501, ?, 'ready', 'gc', 'ddi:official_public:r7-img:1.0.0', 'not-96-hex', 1)",
            vec![text(&ref_bad_root), int(NOW)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:acme:default:r7d', 'org:acme', 'ns:acme:default', 'r7d', 'r7d', 'oci', NULL, NULL, 'malformed:tag', '{}', 501, ?, 'ready', 'gd', NULL, ?, 1)",
            vec![int(NOW), text(ROOT_DIGEST_A)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, image_ref, labels_json, created_by, created_at, state, generation, catalog_id, expected_root_sha384, oci_pin_verified) \
             VALUES('sr:acme:default:r7e', 'org:acme', 'ns:acme:default', 'r7e', 'r7e', 'oci', NULL, NULL, NULL, '{}', 501, ?, 'ready', 'ge', NULL, ?, 1)",
            vec![int(NOW), text(ROOT_DIGEST_A)],
        );
        let (all_batch, more, _) =
            list_digest_claims_for_backfill_batch(&db, "org-acme", None, 16, true);
        assert!(!more);
        assert_eq!(all_batch.len(), 5, "R6-H2: zero ready digest claims may be dropped");
        let by_id = |id: &str| all_batch.iter().find(|c| c.sysroot_id == id).unwrap();
        assert_eq!(by_id("sr:acme:default:r7a").invalid_reason, None);
        assert_eq!(
            by_id("sr:acme:default:r7b").invalid_reason.as_deref(),
            Some("invalid_expected_root")
        );
        assert_eq!(by_id("sr:acme:default:r7b").repo, "official/r7");
        assert_eq!(by_id("sr:acme:default:r7b").digest, d_null);
        assert_eq!(
            by_id("sr:acme:default:r7c").invalid_reason.as_deref(),
            Some("invalid_expected_root")
        );
        assert_eq!(
            by_id("sr:acme:default:r7d").invalid_reason.as_deref(),
            Some("invalid_image_ref")
        );
        assert_eq!(
            by_id("sr:acme:default:r7e").invalid_reason.as_deref(),
            Some("invalid_image_ref")
        );

        // 3. R6-H1 + R6-H3: During incomplete scan (`require_pinned_membership = true`), exact
        // root reads without a `readable: true` holder fail closed and request re-verification;
        // retention-only (`readable: false`) active holder NEVER authorizes unpinned blob read!
        let scoped_r7a = RemoteScope {
            org_id: Some("org:acme".into()),
            sysroot_id: Some("sr:acme:default:r7a".into()),
            registry_pull: true,
            registry_repos: vec!["official/r7".into()],
            ..Default::default()
        };
        let (allow_exact_unver, bf_exact) = check_registry_pull_digest_claims_with_backfill(
            &db,
            "org:acme",
            &scoped_r7a,
            Some("official/r7"),
            Some(&d_ok),
            &[],
            true,
            false,
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            true,
            NOW,
        );
        assert!(!allow_exact_unver, "R6-H1: exact root read must fail closed during incomplete scan without readable pin");
        assert_eq!(bf_exact.len(), 1);
        assert_eq!(bf_exact[0].sysroot_id, "sr:acme:default:r7a");

        let unpinned_pull = RemoteScope {
            org_id: Some("org:acme".into()),
            registry_pull: true,
            ..Default::default()
        };
        let retention_only_active = crate::storage_do::ClaimPinHolder {
            repo: "official/r7".into(),
            sysroot_id: "sr:acme:default:r7a".into(),
            generation: "ga".into(),
            readable: false,
        };
        let (allow_ret_only, bf_ret) = check_registry_pull_digest_claims_with_backfill(
            &db,
            "org:acme",
            &unpinned_pull,
            Some("official/r7"),
            None,
            &[retention_only_active],
            true,
            false,
            alice.uid,
            false,
            None,
            None,
            Some(&fx.trust_sha384),
            true,
            NOW,
        );
        assert!(!allow_ret_only, "R6-H3: GC retention-only holder must NOT grant unpinned read");
        assert!(bf_ret.is_empty(), "already-verified claim with late referrer must not trigger loop repair");
        let readable_active = crate::storage_do::ClaimPinHolder {
            repo: "official/r7".into(),
            sysroot_id: "sr:acme:default:r7a".into(),
            generation: "ga".into(),
            readable: true,
        };
        assert!(
            check_registry_pull_digest_claims_with_backfill(
                &db,
                "org:acme",
                &unpinned_pull,
                Some("official/r7"),
                None,
                &[readable_active],
                true,
                false,
                alice.uid,
                false,
                None,
                None,
                Some(&fx.trust_sha384),
                true,
                NOW,
            )
            .0
        );

        // 4. R6-M11: Registry-push-only credential (`volumes: false, volume_ids: []`) MUST be
        // rejected (403) on `verify-backing` with `volume_id: Some(...)` even with org IAM!
        let reg_only_alice = ApiCaller {
            uid: alice.uid,
            username: alice.username.clone(),
            sa_principal: None,
            session_key: None,
            scope: Some(RemoteScope {
                org_id: Some("org:acme".into()),
                registry_push: true,
                volumes: false,
                volume_ids: Vec::new(),
                ..Default::default()
            }),
            cred: None,
        };
        assert!(!reg_only_alice.has_narrow_resource_pin());
        assert_eq!(
            prepare_verify_backing_preflight_db(
                &db,
                &reg_only_alice,
                VerifyCatalogBackingReq {
                    visibility: Some("org".into()),
                    scope: None,
                    org_id: Some("org:acme".into()),
                    org: None,
                    tenant: None,
                    volume_id: Some("vol-probe".into()),
                    oci_ref: None,
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    zk_encrypted: Some(true),
                },
            )
            .unwrap_err()
            .status,
            403,
            "R6-M11: registry-push-only cred with volumes=false must fail verify-backing on volume_id"
        );

        // 5. #1249/#1250: Interactive desktop session with explicit `volume_ids` + `volumes: true`
        // + `cloud_fs: true` + `registry_push: true` passes read-only `verify-backing` strictly for
        // an allowed `volume_id`, while rejecting unlisted sibling volumes and `oci_ref`-only calls.
        let desktop_vol_alice = ApiCaller {
            uid: alice.uid,
            username: alice.username.clone(),
            sa_principal: None,
            session_key: None,
            scope: Some(RemoteScope {
                cloud_fs: true,
                registry_push: true,
                volumes: true,
                volume_ids: vec!["vol-allowed".into()],
                ..Default::default()
            }),
            cred: None,
        };
        assert!(
            prepare_verify_backing_preflight_db(
                &db,
                &desktop_vol_alice,
                VerifyCatalogBackingReq {
                    visibility: Some("org".into()),
                    scope: None,
                    org_id: Some("org:acme".into()),
                    org: None,
                    tenant: None,
                    volume_id: Some("vol-allowed".into()),
                    oci_ref: None,
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    zk_encrypted: Some(true),
                },
            )
            .is_ok(),
            "#1250: explicit volume_ids desktop token must pass verify-backing for listed volume_id"
        );
        assert_eq!(
            prepare_verify_backing_preflight_db(
                &db,
                &desktop_vol_alice,
                VerifyCatalogBackingReq {
                    visibility: Some("org".into()),
                    scope: None,
                    org_id: Some("org:acme".into()),
                    org: None,
                    tenant: None,
                    volume_id: Some("vol-unlisted".into()),
                    oci_ref: None,
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    zk_encrypted: Some(true),
                },
            )
            .unwrap_err()
            .status,
            403
        );
        assert_eq!(
            prepare_verify_backing_preflight_db(
                &db,
                &desktop_vol_alice,
                VerifyCatalogBackingReq {
                    visibility: Some("org".into()),
                    scope: None,
                    org_id: Some("org:acme".into()),
                    org: None,
                    tenant: None,
                    volume_id: None,
                    oci_ref: Some(format!("acme/app@sha256:{}", "11".repeat(32))),
                    expected_root_sha384: ROOT_DIGEST_A.into(),
                    zk_encrypted: Some(true),
                },
            )
            .unwrap_err()
            .status,
            403
        );

        // R8-H1 (#1249/#1250): Verify HTTP pre-body auth gate predicate admits unpinned cookies,
        // stripped `CloudControl` tokens, and explicit positive `volume_ids` desktop `Volumes`
        // tokens (so `prepare_verify_backing_preflight_db` can enforce exact `body.volume_id`),
        // while rejecting `pinned_ns`, `pinned_sr`, `volume_pin_restricted`, malformed
        // `!volumes && !volume_ids.is_empty()`, `forced_ro`, machine, and guest callers pre-body.
        assert!(caller_allows_verify_backing_pre_body(&alice));
        assert!(caller_allows_verify_backing_pre_body(&desktop_vol_alice));
        let make_browser_cred = |scope: &RemoteScope, volume_pin_restricted: bool| {
            let placement = serde_json::json!({
                "kind": "browser",
                "instance_id": "inst-test",
                "cgroup": "/user.slice",
                "scope": scope,
                "volume_pin_restricted": volume_pin_restricted,
                "pin_provenance_v2": true,
            })
            .to_string();
            serde_json::from_value::<crate::creds::Credential>(serde_json::json!({
                "token": "tok-hash",
                "ns": "session.test",
                "pid": 0,
                "uid": alice.uid,
                "gid": alice.uid,
                "groups": "",
                "umask": 18,
                "started": 1,
                "generation": null,
                "cloud_access": 2,
                "placement": placement,
                "owner": "session.test",
            }))
            .expect("valid browser credential json")
        };
        let mut probe = desktop_vol_alice;
        let base_scope = probe.scope.clone().unwrap();
        probe.cred = Some(make_browser_cred(&base_scope, false));
        assert!(!probe.is_volume_pin_restricted());
        assert!(caller_allows_verify_backing_pre_body(&probe));
        probe.cred = Some(make_browser_cred(&base_scope, true));
        assert!(probe.is_volume_pin_restricted());
        assert!(!caller_allows_verify_backing_pre_body(&probe));
        probe.cred = None;

        probe.scope.as_mut().unwrap().namespace_id = Some("ns:acme:default".into());
        assert!(!caller_allows_verify_backing_pre_body(&probe));
        probe.scope.as_mut().unwrap().namespace_id = None;

        probe.scope.as_mut().unwrap().sysroot_id = Some("sr:acme:default:src".into());
        assert!(!caller_allows_verify_backing_pre_body(&probe));
        probe.scope.as_mut().unwrap().sysroot_id = None;

        probe.scope.as_mut().unwrap().volumes = false;
        assert!(!caller_allows_verify_backing_pre_body(&probe));
        probe.scope.as_mut().unwrap().volume_ids.clear();
        assert!(
            caller_allows_verify_backing_pre_body(&probe),
            "unpinned CloudControl token (volumes=false, volume_ids=[]) passes pre-body gate"
        );
        probe.scope = Some(base_scope);

        probe.scope.as_mut().unwrap().sysroot_ro = true;
        assert!(!caller_allows_verify_backing_pre_body(&probe));
        probe.scope.as_mut().unwrap().sysroot_ro = false;
        assert!(caller_allows_verify_backing_pre_body(&probe));

        // R9-R1: Exercise real `resolve_api_caller_checked` SQLite resolution feeding
        // `caller_allows_verify_backing_pre_body` (full Worker HTTP dispatch of `handle_top_route`
        // requires WASM-only `worker::{Request,Env,State}` and is tested end-to-end against the
        // compiled Worker bundle in `tests/cloudfs-authority.mjs` + live `phase3-catalog-and-boot`).
        let sess_key = auth::token_hash("r9-r1-verify-backing-sess");
        let sess_ns = format!("session.{sess_key}");
        let now_ts = auth::now();
        let exp_ts = now_ts + 3600;
        db.run(
            "INSERT INTO sessions(key, uid, expires, sudo_until) VALUES(?, ?, ?, 0)",
            vec![text(&sess_key), int(alice.uid as i64), int(exp_ts)],
        );
        let mut insert_and_check = |raw_tok: &str, scope: &RemoteScope, volume_pin_restricted: bool| {
            let placement = serde_json::json!({
                "kind": "browser",
                "instance_id": "inst-r9r1",
                "cgroup": "/user.slice",
                "scope": scope,
                "volume_pin_restricted": volume_pin_restricted,
                "pin_provenance_v2": true,
            })
            .to_string();
            db.run(
                "INSERT INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, cloud_access) \
                 VALUES(?, ?, 0, ?, ?, '[]', 18, ?, ?, ?, ?, 1)",
                vec![
                    text(&auth::token_hash(raw_tok)),
                    text(&sess_ns),
                    int(alice.uid as i64),
                    int(alice.uid as i64),
                    int(now_ts),
                    text(&sess_ns),
                    int(exp_ts),
                    text(&placement),
                ],
            );
            let resolved = resolve_api_caller_checked(
                &db,
                Some(raw_tok),
                Some("inst-r9r1"),
                None,
                None,
                None,
            )
            .expect("credential resolves cleanly")
            .expect("resolved ApiCaller");
            caller_allows_verify_backing_pre_body(&resolved)
        };
        let explicit_scope = probe.scope.clone().unwrap();
        assert!(insert_and_check("r9r1-explicit-vol", &explicit_scope, false));
        assert!(!insert_and_check("r9r1-restricted-vol", &explicit_scope, true));
        let mut ns_scope = explicit_scope.clone();
        ns_scope.namespace_id = Some("ns:acme:default".into());
        assert!(!insert_and_check("r9r1-ns-pin", &ns_scope, false));
        let mut sr_scope = explicit_scope.clone();
        sr_scope.sysroot_id = Some("sr:acme:default:src".into());
        assert!(!insert_and_check("r9r1-sr-pin", &sr_scope, false));
        let mut inactive_scope = explicit_scope;
        inactive_scope.volumes = false;
        assert!(!insert_and_check("r9r1-inactive-vol", &inactive_scope, false));
    }

    #[test]
    fn phase5_offline_metadata_ttl_parsing_release_seq_and_feed_envelope() {
        // 1. Strict `OFFLINE_METADATA_TTL_SECS` parsing (`60..=2_592_000`, default 86400, fail-closed None).
        assert_eq!(parse_offline_metadata_ttl_secs(None), Some(86_400));
        assert_eq!(parse_offline_metadata_ttl_secs(Some("60")), Some(60));
        assert_eq!(parse_offline_metadata_ttl_secs(Some("86400")), Some(86_400));
        assert_eq!(
            parse_offline_metadata_ttl_secs(Some("2592000")),
            Some(2_592_000)
        );
        assert_eq!(parse_offline_metadata_ttl_secs(Some(" 3600 ")), Some(3600));
        for bad in [
            "",
            "   ",
            "0",
            "59",
            "2592001",
            "-60",
            "abc",
            "86400s",
            "99999999999999999999999999999",
        ] {
            assert_eq!(
                parse_offline_metadata_ttl_secs(Some(bad)),
                None,
                "expected fail-closed None for OFFLINE_METADATA_TTL_SECS={bad:?}"
            );
        }

        // 2. Fresh DB without cold-root trust returns feed with zero floor and null trust_sha384;
        //    invalid TTL (`None`) fails closed with HTTP 503 on both catalog endpoints!
        let (mut db, root, alice, _bob) = setup_db();
        let fresh_feed = list_catalog_db_with_feed(
            &db,
            &alice,
            None,
            None,
            None,
            false,
            None,
            Some(3600),
            NOW,
        );
        assert_eq!(fresh_feed.status, 200);
        assert_eq!(fresh_feed.body["items"], json!([]));
        assert_eq!(
            fresh_feed.body["feed"],
            json!({
                "schema_version": 1,
                "generated_at": NOW,
                "expires_at": NOW + 3600,
                "metadata_ttl_secs": 3600,
                "min_release_seq": 0,
                "trust_epoch": 0,
                "trust_sha384": Value::Null,
            })
        );
        assert_eq!(
            list_catalog_db_with_feed(&db, &alice, None, None, None, false, None, None, NOW).status,
            503
        );
        assert_eq!(
            list_org_catalog_db_with_feed(&db, &alice, "acme", None, false, None, None, NOW)
                .status,
            503
        );

        // 3. Register trust with `min_release_seq = 5` and test `official_public` anti-rollback!
        let fx = fixtures();
        let mut trust_seq5: TrustBundleWire = os_image::parse(fx.trust_json.as_bytes()).unwrap();
        trust_seq5.min_release_seq = 5;
        let trust_seq5_json = serde_json::to_string(&trust_seq5).unwrap();
        let trust_seq5_sha = sha384_hex(trust_seq5_json.as_bytes());
        let del_seq5 = sign_delegation(
            &fx.cold_root,
            ColdRootDelegationV4 {
                version: SCHEMA_VERSION_V4,
                delegation_id: "del-p5-seq5".into(),
                scope: "official_public".into(),
                publisher: "root".into(),
                publisher_key_id: "pk:official:p5".into(),
                key_epoch: 1,
                ml_dsa_87_pk_b64: fx.official_delegate.dsa_pk_b64.clone(),
                dsa_kid_hex: fx.official_delegate.dsa_kid.clone(),
                slh_dsa_sha2_256s_pk_b64: fx.official_delegate.slh_pk_b64.clone(),
                slh_kid_hex: fx.official_delegate.slh_kid.clone(),
                not_before: NOW - 60,
                expires_at: NOW + 3600,
                revocation_seq: 5,
            },
        );
        let reg = register_delegation_db(
            &mut db,
            &root,
            RegisterDelegationReq {
                trust_json: Some(trust_seq5_json),
                rotations: vec![],
                delegation_json: Some(serde_json::to_string(&del_seq5).unwrap()),
                delegation: None,
            },
            Some(&trust_seq5_sha),
            NOW,
        );
        assert_eq!(reg.status, 201, "{:?}", reg.body);

        let make_official_req = |ver: &str, release_seq: Option<u64>| {
            let manifest = CatalogDdiManifestV4 {
                schema_version: SCHEMA_VERSION_V4,
                publisher: "root".into(),
                scope: "official_public".into(),
                kind: DdiKind::Sysext,
                slug: "p5-ext".into(),
                version: ver.into(),
                publisher_key_id: "pk:official:p5".into(),
                key_epoch: 1,
                root_digest_sha384: ROOT_DIGEST_A.into(),
                encryption_mode: Some(ENCRYPTION_PUBLIC_UNENCRYPTED.into()),
                oci_ref: Some(format!("registry.internal/official/p5-ext@sha256:{}", "3".repeat(64))),
                volume_id: None,
                tenant: None,
                description: Some("Phase 5 test ext".into()),
                architecture: Some("wasm32-wasix".into()),
                size_bytes: Some(2048),
                created_at: Some(NOW),
                release_seq,
            };
            let manifest_json = serde_json::to_string(&manifest).unwrap();
            let transcript = catalog_ddi_v4_transcript(&manifest, manifest_json.as_bytes());
            let (ml_sig, slh_sig) =
                fx.official_delegate
                    .sign_dual(SIGNING_DOMAIN_CATALOG_DDI_V4, &transcript);
            PublishCatalogDdiReq {
                publisher: "root".into(),
                scope: "official_public".into(),
                kind: "sysext".into(),
                slug: "p5-ext".into(),
                version: ver.into(),
                publisher_key_id: "pk:official:p5".into(),
                key_epoch: 1,
                root_digest_sha384: ROOT_DIGEST_A.into(),
                manifest_json,
                mldsa_sig_b64: ml_sig,
                slh_sig_b64: slh_sig,
                org: None,
                tenant: None,
                volume_id: None,
                oci_ref: Some(format!("registry.internal/official/p5-ext@sha256:{}", "3".repeat(64))),
                delegation_id: Some("del-p5-seq5".into()),
                encryption_mode: Some(ENCRYPTION_PUBLIC_UNENCRYPTED.into()),
            }
        };

        // Missing `release_seq` when `min_release_seq = 5` -> 403!
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root,
                None,
                make_official_req("1.0.0", None),
                Some(&trust_seq5_sha),
                NOW,
            )
            .status,
            403
        );
        // Downgrade `release_seq = 4 < 5` -> 403!
        assert_eq!(
            publish_catalog_ddi_db(
                &mut db,
                &root,
                None,
                make_official_req("1.0.1", Some(4)),
                Some(&trust_seq5_sha),
                NOW,
            )
            .status,
            403
        );
        // Valid `release_seq = 5 >= 5` -> 201 and hydrated!
        let ok_pub = publish_catalog_ddi_db(
            &mut db,
            &root,
            None,
            make_official_req("1.1.0", Some(5)),
            Some(&trust_seq5_sha),
            NOW,
        );
        assert_eq!(ok_pub.status, 201, "{:?}", ok_pub.body);
        assert_eq!(ok_pub.body["item"]["release_seq"], json!(5));

        // 4. `GET /api/cloud/catalog` returns both `"items"` (with `release_seq: 5`) AND `"feed"`!
        let listed = list_catalog_db_with_feed(
            &db,
            &alice,
            Some("official_public"),
            None,
            None,
            false,
            Some(&trust_seq5_sha),
            Some(7200),
            NOW + 10,
        );
        assert_eq!(listed.status, 200, "{:?}", listed.body);
        let items = listed.body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["release_seq"], json!(5));
        assert_eq!(
            listed.body["feed"],
            json!({
                "schema_version": 1,
                "generated_at": NOW + 10,
                "expires_at": NOW + 7210,
                "metadata_ttl_secs": 7200,
                "min_release_seq": 5,
                "trust_epoch": 1,
                "trust_sha384": trust_seq5_sha,
            })
        );

        // Org catalog endpoint ALSO returns `"items"` + `"feed"` (including empty lists)!
        let org_listed = list_org_catalog_db_with_feed(
            &db,
            &alice,
            "acme",
            None,
            false,
            Some(&trust_seq5_sha),
            Some(1200),
            NOW + 20,
        );
        assert_eq!(org_listed.status, 200, "{:?}", org_listed.body);
        assert_eq!(org_listed.body["items"], json!([]));
        assert_eq!(org_listed.body["feed"]["schema_version"], json!(1));
        assert_eq!(org_listed.body["feed"]["metadata_ttl_secs"], json!(1200));
        assert_eq!(org_listed.body["feed"]["generated_at"], json!(NOW + 20));
        assert_eq!(org_listed.body["feed"]["expires_at"], json!(NOW + 1220));
        assert_eq!(org_listed.body["feed"]["min_release_seq"], json!(5));
        assert_eq!(org_listed.body["feed"]["trust_epoch"], json!(1));
        assert_eq!(org_listed.body["feed"]["trust_sha384"], json!(trust_seq5_sha));
    }

    #[test]
    fn m7_m13_break_glass_disabled_blocks_official_public_and_revoke_enforces_scope_pins() {
        let mut db = Db::test_authority();
        let now = 1_750_000_000u64;
        crate::test_sql::user(&mut db, 0, "root");
        crate::test_sql::user(&mut db, 7101, "owner_m7");
        db.run(
            "INSERT OR IGNORE INTO orgs(id, slug, display_name, created_at) VALUES('org:acme', 'acme', 'Acme', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES('org:acme', 7101, 'owner', ?)",
            vec![int(now)],
        );

        let root_caller = ApiCaller {
            uid: 0,
            username: "root".into(),
            sa_principal: None,
            scope: None,
            cred: None,
            session_key: None,
        };
        assert!(can_publish_official_public(&db, &root_caller));
        crate::tenancy::set_break_glass_disabled(&mut db, true);
        assert!(
            !can_publish_official_public(&db, &root_caller),
            "break_glass_disabled must block root official_public publish/revoke"
        );
        assert!(
            volume_public_unencrypted_policy(
                &db,
                "official-public",
                Some("vol-pub"),
                None,
                0,
                None,
                false,
                None,
                now,
            )
            .is_none(),
            "break_glass_disabled must block volume_public_unencrypted_policy"
        );
        crate::tenancy::set_break_glass_disabled(&mut db, false);

        // Seed an OCI-backed org catalog entry (`acme/production`) and a volume-backed org catalog entry (`vol-prod`).
        let digest = "a".repeat(96);
        let oci_ref = format!("acme/production@sha256:{}", "b".repeat(64));
        let oci_cat_id = "ddi:acme:prod-ext:1.0.0";
        let vol_cat_id = "ddi:acme:vol-ext:1.0.0";
        db.run(
            "INSERT INTO catalog_ddis(\
                id, slug, version, kind, scope, publisher_org_id, publisher_key_id, key_epoch, \
                tenant, volume_id, oci_ref, root_digest_sha384, manifest_json, manifest_sha384, \
                mldsa_sig_b64, slh_sig_b64, delegation_id, delegation_json, encryption_mode, \
                created_by, created_at, revoked_at, release_seq\
             ) VALUES(\
                ?, 'prod-ext', '1.0.0', 'sysext', 'org', 'org:acme', 'pk-1', 1, \
                NULL, NULL, ?, ?, '{}', ?, \
                'AA', 'AA', NULL, NULL, 'encrypted', \
                7101, ?, NULL, 1\
             )",
            vec![
                text(oci_cat_id),
                text(&oci_ref),
                text(&digest),
                text(&digest),
                int(now),
            ],
        );
        db.run(
            "INSERT INTO catalog_ddis(\
                id, slug, version, kind, scope, publisher_org_id, publisher_key_id, key_epoch, \
                tenant, volume_id, oci_ref, root_digest_sha384, manifest_json, manifest_sha384, \
                mldsa_sig_b64, slh_sig_b64, delegation_id, delegation_json, encryption_mode, \
                created_by, created_at, revoked_at, release_seq\
             ) VALUES(\
                ?, 'vol-ext', '1.0.0', 'sysext', 'org', 'org:acme', 'pk-1', 1, \
                'org-acme', 'vol-prod', NULL, ?, '{}', ?, \
                'AA', 'AA', NULL, NULL, 'encrypted', \
                7101, ?, NULL, 1\
             )",
            vec![text(vol_cat_id), text(&digest), text(&digest), int(now)],
        );

        // Token scoped only to `acme/staging` MUST be denied 403 revoking `acme/production`!
        let wrong_repo_caller = ApiCaller {
            uid: 7101,
            username: "owner_m7".into(),
            sa_principal: None,
            scope: Some(abi::auth_v2::RemoteScope {
                registry_pull: true,
                registry_push: true,
                registry_repos: vec!["acme/staging".into()],
                ..Default::default()
            }),
            cred: None,
            session_key: None,
        };
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &wrong_repo_caller, oci_cat_id, now).status,
            403,
            "registry_repos pin must block revoking another repo's OCI catalog DDI"
        );
        // Matching `acme/production` repo pin succeeds!
        let right_repo_caller = ApiCaller {
            uid: 7101,
            username: "owner_m7".into(),
            sa_principal: None,
            scope: Some(abi::auth_v2::RemoteScope {
                registry_pull: true,
                registry_push: true,
                registry_repos: vec!["acme/production".into()],
                ..Default::default()
            }),
            cred: None,
            session_key: None,
        };
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &right_repo_caller, oci_cat_id, now).status,
            200,
            "matching registry_repos pin should permit revoking the pinned OCI catalog DDI"
        );

        // Token with `volumes: false` or `volumes_ro: true` MUST be denied 403 revoking volume-backed catalog DDI!
        let ro_vol_caller = ApiCaller {
            uid: 7101,
            username: "owner_m7".into(),
            sa_principal: None,
            scope: Some(abi::auth_v2::RemoteScope {
                registry_pull: true,
                registry_push: true,
                volumes: true,
                volumes_ro: true,
                ..Default::default()
            }),
            cred: None,
            session_key: None,
        };
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &ro_vol_caller, vol_cat_id, now).status,
            403,
            "volumes_ro=true must block revoking volume-backed catalog DDI"
        );
        let no_vol_caller = ApiCaller {
            uid: 7101,
            username: "owner_m7".into(),
            sa_principal: None,
            scope: Some(abi::auth_v2::RemoteScope {
                registry_pull: true,
                registry_push: true,
                volumes: false,
                ..Default::default()
            }),
            cred: None,
            session_key: None,
        };
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &no_vol_caller, vol_cat_id, now).status,
            403,
            "volumes=false must block revoking volume-backed catalog DDI"
        );
        // Matching rw volume scope succeeds!
        let rw_vol_caller = ApiCaller {
            uid: 7101,
            username: "owner_m7".into(),
            sa_principal: None,
            scope: Some(abi::auth_v2::RemoteScope {
                registry_pull: true,
                registry_push: true,
                volumes: true,
                volumes_ro: false,
                ..Default::default()
            }),
            cred: None,
            session_key: None,
        };
        assert_eq!(
            revoke_catalog_ddi_db(&mut db, &rw_vol_caller, vol_cat_id, now).status,
            200,
            "volumes=true, volumes_ro=false should permit revoking volume-backed catalog DDI"
        );

        // M13: `decode_b64url_exact_vec` rejects oversized input immediately without decoding.
        let huge = "A".repeat(1024 * 1024);
        assert!(decode_b64url_exact_vec(&huge, 32, "test_key").is_err());
    }
}
