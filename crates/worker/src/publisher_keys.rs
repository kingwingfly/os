//! Dual-algorithm (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) Publisher Keypairs (`wrapped` ZK owner
//! custody and `offline_ci` pubkey-only custody) plus independent `pinned_publisher_keys` trust
//! store (Phase 2, `#133`, frozen contract `#994` §3 & §4).
//!
//! Server-side storage is strictly zero-knowledge: the Worker never sees or handles publisher
//! private key seeds (`128 B`). For `wrapped` keys, it verifies every `PublisherKeyWrapV1`
//! canonical signature against the caller's active `ML-DSA-87` verifying key using
//! `pqc_verify::verify_ml_dsa_87` with FIPS 204 context `os.pub-key-wrap-sig.v1`, enforces uniform
//! `bundle_commit_b64` across all wraps in a batch, and verifies every `recipient_kem_kid_hex`
//! belongs to an active, unlocked org `owner`.
use crate::{
    api::{self, Reply},
    auth,
    db::{Db, int, text},
    tenancy::{
        ApiCaller, active_owner_uids, get_org_view_by_id, get_org_view_by_slug, member_role,
        resolve_api_caller_checked, user_active_pqc_key,
    },
};
use abi::sysroot::{OrgRole, valid_slug};
use os_cloud_iam::tenancy::personal_org_id;
use os_core::permissions::{Store, is_guest_id};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use worker::*;

pub(crate) const PUBLISHER_WRAP_VERSION: u8 = 1;
pub(crate) const PUBLISHER_WRAP_ALG: &str = "ML-KEM-1024+HKDF-SHA384+AES-256-GCM";
pub(crate) const PUBLISHER_WRAP_SIG_ALG: &str = "ML-DSA-87";
pub(crate) const PUBLISHER_WRAP_SIG_DOMAIN: &str = "os.pub-key-wrap-sig.v1";
pub(crate) const PUBLISHER_BUNDLE_PLAINTEXT_LEN: usize = 128;
pub(crate) const PUBLISHER_WRAPPED_BUNDLE_LEN: usize =
    PUBLISHER_BUNDLE_PLAINTEXT_LEN + pqc_auth::AES_GCM_TAG_LEN;
pub(crate) const KID_HEX_LEN: usize = 96;
pub(crate) const MAX_PUBLISHER_KEY_ID_LEN: usize = 128;
pub(crate) const MAX_PIN_LABEL_LEN: usize = 128;
pub(crate) const MAX_PUBLISHER_WRAP_RECIPIENTS: usize = 256;
pub(crate) const MAX_PUBLISHER_REWRAP_TOTAL_WRAPS: usize = 512;
pub(crate) const MAX_PUBLISHER_KEY_REQ_BYTES: usize = 4 * 1024 * 1024;
pub(crate) const MAX_PUBLISHER_PIN_REQ_BYTES: usize = 64 * 1024;

/// Idempotent SQLite tables for dual publisher keys, owner wraps, and independent trust pins
/// (preserves `SCHEMA_VERSION = "11"`).
/// `publisher_keys` scopes `id` uniqueness to `owner_id` (`PRIMARY KEY(owner_id, id)`) so one
/// organization can never squat on another organization's custom or canonical publisher key ID.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS publisher_keys(\
        id TEXT NOT NULL, \
        owner_kind TEXT NOT NULL, \
        owner_id TEXT NOT NULL, \
        slug TEXT NOT NULL, \
        custody_mode TEXT NOT NULL, \
        ml_dsa_87_pk_b64 TEXT NOT NULL, \
        dsa_kid_hex TEXT NOT NULL UNIQUE, \
        slh_dsa_sha2_256s_pk_b64 TEXT NOT NULL, \
        slh_kid_hex TEXT NOT NULL UNIQUE, \
        key_version INTEGER NOT NULL DEFAULT 1, \
        status TEXT NOT NULL DEFAULT 'active', \
        rotation_required INTEGER NOT NULL DEFAULT 0, \
        created_by INTEGER NOT NULL, \
        created_at INTEGER NOT NULL, \
        revoked_at INTEGER, \
        PRIMARY KEY(owner_id, id), \
        UNIQUE(owner_id, slug)\
    )",
    "CREATE INDEX IF NOT EXISTS publisher_keys_owner ON publisher_keys(owner_id, status)",
    "CREATE TABLE IF NOT EXISTS publisher_key_wraps(\
        owner_id TEXT NOT NULL, \
        publisher_key_id TEXT NOT NULL, \
        key_version INTEGER NOT NULL, \
        recipient_uid INTEGER NOT NULL, \
        recipient_kem_kid_hex TEXT NOT NULL, \
        granter_dsa_kid_hex TEXT NOT NULL, \
        wrap_json TEXT NOT NULL, \
        created_at INTEGER NOT NULL, \
        PRIMARY KEY(owner_id, publisher_key_id, key_version, recipient_kem_kid_hex)\
    )",
    "CREATE INDEX IF NOT EXISTS publisher_key_wraps_recipient ON publisher_key_wraps(recipient_uid)",
    "CREATE TABLE IF NOT EXISTS pinned_publisher_keys(\
        id TEXT PRIMARY KEY, \
        scope_org_id TEXT NOT NULL, \
        subject_org_id TEXT NOT NULL, \
        publisher_key_id TEXT NOT NULL, \
        label TEXT NOT NULL DEFAULT '', \
        ml_dsa_87_pk_b64 TEXT NOT NULL, \
        dsa_kid_hex TEXT NOT NULL, \
        slh_dsa_sha2_256s_pk_b64 TEXT NOT NULL, \
        slh_kid_hex TEXT NOT NULL, \
        pinned_by INTEGER NOT NULL, \
        pinned_at INTEGER NOT NULL, \
        revoked_at INTEGER, \
        UNIQUE(scope_org_id, publisher_key_id)\
    )",
    "CREATE INDEX IF NOT EXISTS pinned_publisher_keys_scope ON pinned_publisher_keys(scope_org_id)",
];

pub fn schema(sql: &SqlStorage) -> Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    crate::db::ensure_column(
        sql,
        "publisher_keys",
        "rotation_required",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    crate::db::ensure_column(
        sql,
        "pinned_publisher_keys",
        "label",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    // Upgrade legacy v11 tables where `publisher_keys` had global `id PRIMARY KEY` or
    // `publisher_key_wraps` lacked `owner_id`.
    #[derive(Deserialize)]
    struct TableColInfo {
        name: String,
        pk: u8,
    }
    let pk_cols: Vec<TableColInfo> = sql.exec("PRAGMA table_info(publisher_keys)", None)?.to_array()?;
    if pk_cols.iter().any(|c| c.name == "owner_id" && c.pk == 0) {
        sql.exec(
            "CREATE TABLE IF NOT EXISTS publisher_keys_v2(\
                id TEXT NOT NULL, \
                owner_kind TEXT NOT NULL, \
                owner_id TEXT NOT NULL, \
                slug TEXT NOT NULL, \
                custody_mode TEXT NOT NULL, \
                ml_dsa_87_pk_b64 TEXT NOT NULL, \
                dsa_kid_hex TEXT NOT NULL UNIQUE, \
                slh_dsa_sha2_256s_pk_b64 TEXT NOT NULL, \
                slh_kid_hex TEXT NOT NULL UNIQUE, \
                key_version INTEGER NOT NULL DEFAULT 1, \
                status TEXT NOT NULL DEFAULT 'active', \
                rotation_required INTEGER NOT NULL DEFAULT 0, \
                created_by INTEGER NOT NULL, \
                created_at INTEGER NOT NULL, \
                revoked_at INTEGER, \
                PRIMARY KEY(owner_id, id), \
                UNIQUE(owner_id, slug)\
            )",
            None,
        )?;
        sql.exec(
            "INSERT OR IGNORE INTO publisher_keys_v2(\
                id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                created_by, created_at, revoked_at\
             ) SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                created_by, created_at, revoked_at FROM publisher_keys",
            None,
        )?;
        sql.exec("DROP TABLE publisher_keys", None)?;
        sql.exec("ALTER TABLE publisher_keys_v2 RENAME TO publisher_keys", None)?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS publisher_keys_owner ON publisher_keys(owner_id, status)",
            None,
        )?;
    }
    let wrap_cols: Vec<TableColInfo> = sql
        .exec("PRAGMA table_info(publisher_key_wraps)", None)?
        .to_array()?;
    if !wrap_cols.iter().any(|c| c.name == "owner_id") {
        sql.exec(
            "CREATE TABLE IF NOT EXISTS publisher_key_wraps_v2(\
                owner_id TEXT NOT NULL, \
                publisher_key_id TEXT NOT NULL, \
                key_version INTEGER NOT NULL, \
                recipient_uid INTEGER NOT NULL, \
                recipient_kem_kid_hex TEXT NOT NULL, \
                granter_dsa_kid_hex TEXT NOT NULL, \
                wrap_json TEXT NOT NULL, \
                created_at INTEGER NOT NULL, \
                PRIMARY KEY(owner_id, publisher_key_id, key_version, recipient_kem_kid_hex)\
            )",
            None,
        )?;
        sql.exec(
            "INSERT OR IGNORE INTO publisher_key_wraps_v2(\
                owner_id, publisher_key_id, key_version, recipient_uid, recipient_kem_kid_hex, \
                granter_dsa_kid_hex, wrap_json, created_at\
             ) SELECT COALESCE((SELECT k.owner_id FROM publisher_keys k WHERE k.id = w.publisher_key_id LIMIT 1), ''), \
                w.publisher_key_id, w.key_version, w.recipient_uid, w.recipient_kem_kid_hex, \
                w.granter_dsa_kid_hex, w.wrap_json, w.created_at FROM publisher_key_wraps w",
            None,
        )?;
        sql.exec("DROP TABLE publisher_key_wraps", None)?;
        sql.exec(
            "ALTER TABLE publisher_key_wraps_v2 RENAME TO publisher_key_wraps",
            None,
        )?;
        sql.exec(
            "CREATE INDEX IF NOT EXISTS publisher_key_wraps_recipient ON publisher_key_wraps(recipient_uid)",
            None,
        )?;
    }
    Ok(())
}

/// Signed, key-committed `ML-KEM-1024` + `ML-DSA-87` wrap of a 128-byte dual publisher seed bundle
/// (`#994` §3, matching `crates/pqc-auth/src/publisher_key.rs` byte-for-byte).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublisherKeyWrapV1 {
    pub version: u8,
    pub alg: String,
    pub sig_alg: String,
    pub publisher_key_id: String,
    pub owner_id: String,
    pub key_version: u32,
    pub dsa_kid_hex: String,
    pub slh_kid_hex: String,
    pub recipient_kem_kid_hex: String,
    pub granter_dsa_kid_hex: String,
    pub kem_ct_b64: String,
    pub nonce_b64: String,
    pub wrapped_bundle_b64: String,
    pub bundle_commit_b64: String,
    pub sig_b64: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatePublisherKeyReq {
    #[serde(default, alias = "id")]
    pub publisher_key_id: Option<String>,
    pub slug: String,
    pub custody_mode: String,
    pub ml_dsa_87_pk_b64: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    #[serde(default)]
    pub dsa_kid_hex: Option<String>,
    #[serde(default)]
    pub slh_kid_hex: Option<String>,
    #[serde(default)]
    pub key_version: Option<u32>,
    #[serde(default)]
    pub wraps: Vec<PublisherKeyWrapV1>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RotatePublisherKeyReq {
    #[serde(default)]
    pub key_version: Option<u32>,
    #[serde(default)]
    pub ml_dsa_87_pk_b64: Option<String>,
    #[serde(default)]
    pub slh_dsa_sha2_256s_pk_b64: Option<String>,
    #[serde(default)]
    pub dsa_kid_hex: Option<String>,
    #[serde(default)]
    pub slh_kid_hex: Option<String>,
    #[serde(default)]
    pub wraps: Vec<PublisherKeyWrapV1>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PublisherKeyRewrapItem {
    #[serde(default)]
    pub owner_id: Option<String>,
    pub publisher_key_id: String,
    pub key_version: u32,
    pub new_key_version: u32,
    pub wraps: Vec<PublisherKeyWrapV1>,
}

pub(crate) struct PreparedPublisherKeyRewrap {
    pub owner_id: String,
    pub publisher_key_id: String,
    pub expected_key_version: u32,
    pub new_key_version: u32,
    pub wraps: Vec<(u32, String, String, String)>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatePublisherPinReq {
    #[serde(default)]
    pub scope_org_id: Option<String>,
    #[serde(default)]
    pub scope_org: Option<String>,
    pub subject_org_id: String,
    pub publisher_key_id: String,
    #[serde(default)]
    pub label: String,
    pub ml_dsa_87_pk_b64: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    #[serde(default)]
    pub dsa_kid_hex: Option<String>,
    #[serde(default)]
    pub slh_kid_hex: Option<String>,
}

#[derive(Deserialize)]
struct PubKeyRow {
    id: String,
    owner_kind: String,
    owner_id: String,
    slug: String,
    custody_mode: String,
    ml_dsa_87_pk_b64: String,
    dsa_kid_hex: String,
    slh_dsa_sha2_256s_pk_b64: String,
    slh_kid_hex: String,
    key_version: u32,
    status: String,
    rotation_required: u8,
    created_by: u32,
    created_at: u64,
    revoked_at: Option<u64>,
}

#[derive(Deserialize)]
struct WrapRow {
    recipient_uid: u32,
    recipient_kem_kid_hex: String,
    granter_dsa_kid_hex: String,
    wrap_json: String,
}

#[derive(Deserialize)]
struct PinRow {
    id: String,
    scope_org_id: String,
    subject_org_id: String,
    publisher_key_id: String,
    label: String,
    ml_dsa_87_pk_b64: String,
    dsa_kid_hex: String,
    slh_dsa_sha2_256s_pk_b64: String,
    slh_kid_hex: String,
    pinned_by: u32,
    pinned_at: u64,
    revoked_at: Option<u64>,
}

fn is_lower_hex_96(s: &str) -> bool {
    s.len() == KID_HEX_LEN
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_publisher_key_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_PUBLISHER_KEY_ID_LEN
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')
        })
}

fn valid_org_id_ref(raw: &str) -> bool {
    raw.strip_prefix("org:").is_some_and(valid_slug)
}

fn clean_pin_label(raw: &str) -> std::result::Result<String, Reply> {
    let trimmed = raw.trim();
    if trimmed.len() > MAX_PIN_LABEL_LEN || trimmed.chars().any(|c| c.is_control()) {
        return Err(Reply::error(
            "Pin label must be at most 128 printable characters",
            400,
        ));
    }
    Ok(trimmed.to_owned())
}

fn actor_principal(caller: &ApiCaller) -> String {
    caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username))
}

fn new_pin_id() -> String {
    let tok = auth::random_token();
    format!("pin_{}", &tok[..tok.len().min(24)])
}

/// Validate dual `ML-DSA-87` (2592 B) and `SLH-DSA-SHA2-256s` (64 B) canonical unpadded base64url
/// public keys and derive their length-prefixed SHA-384 KIDs via `pqc_verify::key_id_hex`.
pub(crate) fn validate_dual_pubkeys(
    ml_dsa_87_pk_b64: &str,
    slh_dsa_sha2_256s_pk_b64: &str,
    claimed_dsa_kid: Option<&str>,
    claimed_slh_kid: Option<&str>,
) -> std::result::Result<(String, String), String> {
    let dsa_pk = auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN }>(
        ml_dsa_87_pk_b64,
        "ml_dsa_87_pk_b64",
    )?;
    let slh_pk = auth::decode_b64url_exact::<{ pqc_verify::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN }>(
        slh_dsa_sha2_256s_pk_b64,
        "slh_dsa_sha2_256s_pk_b64",
    )?;
    let dsa_kid_hex = pqc_verify::key_id_hex("ml-dsa-87", &dsa_pk);
    let slh_kid_hex = pqc_verify::key_id_hex("slh-dsa-sha2-256s", &slh_pk);
    if let Some(claimed) = claimed_dsa_kid
        && claimed != dsa_kid_hex
    {
        return Err("dsa_kid_hex does not match derived pqc_verify::key_id_hex(\"ml-dsa-87\", pk)".into());
    }
    if let Some(claimed) = claimed_slh_kid
        && claimed != slh_kid_hex
    {
        return Err("slh_kid_hex does not match derived pqc_verify::key_id_hex(\"slh-dsa-sha2-256s\", pk)".into());
    }
    Ok((dsa_kid_hex, slh_kid_hex))
}

/// Build the canonical `PublisherKeyWrapV1` signing transcript (`#994` §3).
#[allow(clippy::too_many_arguments)]
pub(crate) fn canonical_wrap_signing_message(
    wrap: &PublisherKeyWrapV1,
    kem_ct_bytes: &[u8],
    nonce_bytes: &[u8],
    wrapped_bundle_bytes: &[u8],
    bundle_commit_bytes: &[u8],
) -> Vec<u8> {
    pqc_common::encode_fields(&[
        PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        b"1",
        wrap.alg.as_bytes(),
        wrap.sig_alg.as_bytes(),
        wrap.publisher_key_id.as_bytes(),
        wrap.owner_id.as_bytes(),
        &wrap.key_version.to_be_bytes(),
        wrap.dsa_kid_hex.as_bytes(),
        wrap.slh_kid_hex.as_bytes(),
        wrap.recipient_kem_kid_hex.as_bytes(),
        wrap.granter_dsa_kid_hex.as_bytes(),
        kem_ct_bytes,
        nonce_bytes,
        wrapped_bundle_bytes,
        bundle_commit_bytes,
    ])
}

/// Verify a single `PublisherKeyWrapV1` structure, canonical field bindings, exact decoded lengths,
/// granter KID parity (`pqc_verify::key_id_hex("ml-dsa-87", caller_dsa_vk)`), and FIPS 204
/// `ML-DSA-87` signature with context `"os.pub-key-wrap-sig.v1"`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_publisher_key_wrap_v1(
    wrap: &PublisherKeyWrapV1,
    expected_publisher_key_id: &str,
    expected_owner_id: &str,
    expected_key_version: u32,
    expected_dsa_kid_hex: &str,
    expected_slh_kid_hex: &str,
    caller_dsa_vk: &[u8],
    expected_granter_dsa_kid_hex: &str,
) -> std::result::Result<(), String> {
    if wrap.version != PUBLISHER_WRAP_VERSION {
        return Err(format!(
            "unsupported PublisherKeyWrapV1 version {}: expected {PUBLISHER_WRAP_VERSION}",
            wrap.version
        ));
    }
    if wrap.alg != PUBLISHER_WRAP_ALG {
        return Err("unsupported PublisherKeyWrapV1 alg".into());
    }
    if wrap.sig_alg != PUBLISHER_WRAP_SIG_ALG {
        return Err("unsupported PublisherKeyWrapV1 sig_alg".into());
    }
    if expected_key_version == 0 || wrap.key_version != expected_key_version {
        return Err(format!(
            "PublisherKeyWrapV1 key_version mismatch: expected {expected_key_version}, got {}",
            wrap.key_version
        ));
    }
    if wrap.publisher_key_id != expected_publisher_key_id {
        return Err("PublisherKeyWrapV1 publisher_key_id mismatch".into());
    }
    if wrap.owner_id != expected_owner_id {
        return Err("PublisherKeyWrapV1 owner_id mismatch".into());
    }
    if !is_lower_hex_96(&wrap.dsa_kid_hex) || wrap.dsa_kid_hex != expected_dsa_kid_hex {
        return Err("PublisherKeyWrapV1 dsa_kid_hex mismatch".into());
    }
    if !is_lower_hex_96(&wrap.slh_kid_hex) || wrap.slh_kid_hex != expected_slh_kid_hex {
        return Err("PublisherKeyWrapV1 slh_kid_hex mismatch".into());
    }
    if !is_lower_hex_96(&wrap.recipient_kem_kid_hex) {
        return Err("invalid PublisherKeyWrapV1 recipient_kem_kid_hex".into());
    }
    if !is_lower_hex_96(&wrap.granter_dsa_kid_hex)
        || wrap.granter_dsa_kid_hex != expected_granter_dsa_kid_hex
    {
        return Err("PublisherKeyWrapV1 granter_dsa_kid_hex does not match caller active ML-DSA-87 key".into());
    }
    let kem_ct = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_CIPHERTEXT_LEN }>(
        &wrap.kem_ct_b64,
        "kem_ct_b64",
    )?;
    let nonce = auth::decode_b64url_exact::<{ pqc_auth::AES_GCM_NONCE_LEN }>(
        &wrap.nonce_b64,
        "nonce_b64",
    )?;
    let wrapped_bundle = auth::decode_b64url_exact::<PUBLISHER_WRAPPED_BUNDLE_LEN>(
        &wrap.wrapped_bundle_b64,
        "wrapped_bundle_b64",
    )?;
    let bundle_commit = auth::decode_b64url_exact::<{ pqc_auth::SHA384_LEN }>(
        &wrap.bundle_commit_b64,
        "bundle_commit_b64",
    )?;
    let sig = auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_SIGNATURE_LEN }>(
        &wrap.sig_b64,
        "sig_b64",
    )?;
    let msg = canonical_wrap_signing_message(
        wrap,
        &kem_ct,
        &nonce,
        &wrapped_bundle,
        &bundle_commit,
    );
    if !pqc_verify::verify_ml_dsa_87(PUBLISHER_WRAP_SIG_DOMAIN, &msg, caller_dsa_vk, &sig) {
        return Err("invalid ML-DSA-87 signature on PublisherKeyWrapV1".into());
    }
    Ok(())
}

/// Active unlocked org owners with enrolled non-keyless PQC keys: `kem_kid_hex -> uid`.
fn active_owner_kem_map(db: &Db, org_id: &str) -> HashMap<String, u32> {
    let mut map = HashMap::new();
    for uid in active_owner_uids(db, org_id) {
        if let Some(k) = user_active_pqc_key(db, uid) {
            map.insert(k.kem_kid_hex, uid);
        }
    }
    map
}

fn active_owner_recipients_json(db: &Db, org_id: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for uid in active_owner_uids(db, org_id) {
        if let Some(k) = user_active_pqc_key(db, uid) {
            out.push(json!({
                "uid": uid,
                "username": db.username(uid),
                "kem_kid_hex": k.kem_kid_hex,
                "kem_pk_b64": k.ml_kem_1024_pk_b64,
                "ml_kem_1024_pk_b64": k.ml_kem_1024_pk_b64,
                "ml_dsa_87_pk_b64": k.ml_dsa_87_pk_b64,
            }));
        }
    }
    out
}

fn push_granter_pk(
    map: &mut std::collections::BTreeMap<String, String>,
    dsa_pk_b64: &str,
) {
    if let Ok(vk) = auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN }>(
        dsa_pk_b64,
        "ml_dsa_87_pk_b64",
    ) {
        let kid = pqc_verify::key_id_hex("ml-dsa-87", &vk);
        map.entry(kid).or_insert_with(|| dsa_pk_b64.to_owned());
    }
}

fn has_sqlite_table(db: &Db, table: &str) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1",
        vec![text(table)],
    )
    .is_empty()
}

/// Collect authoritative ML-DSA-87 granter verifying keys for an org's publisher key wraps,
/// keyed by canonical `pqc_verify::key_id_hex("ml-dsa-87", vk)`. Covers active owners, archived
/// prior keys of owners, `volume_granter_key_history` for `org-<slug>`, and any wrap granter KID
/// belonging to a departed owner still recorded in `user_pqc_keys` / `user_pqc_prior_keys`.
fn list_org_granters_json(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    needed_granter_kids: &HashSet<String>,
) -> Vec<Value> {
    #[derive(Deserialize)]
    struct PkRow {
        ml_dsa_87_pk_b64: String,
    }
    let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let owner_uids = active_owner_uids(db, org_id);
    for uid in &owner_uids {
        if let Some(k) = user_active_pqc_key(db, *uid) {
            push_granter_pk(&mut map, &k.ml_dsa_87_pk_b64);
        }
        for prior in crate::store::list_user_pqc_prior_keys(db, *uid) {
            push_granter_pk(&mut map, &prior.ml_dsa_87_pk_b64);
        }
    }
    if has_sqlite_table(db, "volume_granter_key_history") {
        let tenant = os_cloud_iam::tenancy::org_tenant_name(org_slug);
        let hist = db.rows::<PkRow>(
            "SELECT ml_dsa_87_pk_b64 FROM volume_granter_key_history WHERE tenant = ?",
            vec![text(&tenant)],
        );
        for row in hist {
            push_granter_pk(&mut map, &row.ml_dsa_87_pk_b64);
        }
    }
    let missing: HashSet<&str> = needed_granter_kids
        .iter()
        .map(String::as_str)
        .filter(|k| !map.contains_key(*k))
        .collect();
    if !missing.is_empty() {
        if has_sqlite_table(db, "user_pqc_keys") {
            let rows = db.rows::<PkRow>(
                "SELECT ml_dsa_87_pk_b64 FROM user_pqc_keys WHERE ml_dsa_87_pk_b64 IS NOT NULL",
                vec![],
            );
            for row in rows {
                if let Ok(vk) = auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN }>(
                    &row.ml_dsa_87_pk_b64,
                    "ml_dsa_87_pk_b64",
                ) {
                    let kid = pqc_verify::key_id_hex("ml-dsa-87", &vk);
                    if missing.contains(kid.as_str()) {
                        map.entry(kid).or_insert(row.ml_dsa_87_pk_b64);
                    }
                }
            }
        }
        if has_sqlite_table(db, "user_pqc_prior_keys") {
            let rows = db.rows::<PkRow>(
                "SELECT ml_dsa_87_pk_b64 FROM user_pqc_prior_keys",
                vec![],
            );
            for row in rows {
                if let Ok(vk) = auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN }>(
                    &row.ml_dsa_87_pk_b64,
                    "ml_dsa_87_pk_b64",
                ) {
                    let kid = pqc_verify::key_id_hex("ml-dsa-87", &vk);
                    if missing.contains(kid.as_str()) {
                        map.entry(kid).or_insert(row.ml_dsa_87_pk_b64);
                    }
                }
            }
        }
    }
    map.into_iter()
        .map(|(dsa_kid_hex, ml_dsa_87_pk_b64)| {
            json!({
                "dsa_kid_hex": dsa_kid_hex,
                "ml_dsa_87_pk_b64": ml_dsa_87_pk_b64,
            })
        })
        .collect()
}

fn caller_active_dsa_vk(db: &Db, caller_uid: u32) -> std::result::Result<(Vec<u8>, String), Reply> {
    let Some(k) = user_active_pqc_key(db, caller_uid) else {
        return Err(Reply::error(
            "Caller must have active enrolled PQC vault keys to upload wrapped publisher keys",
            409,
        ));
    };
    let Ok(vk) = auth::decode_b64url_exact::<{ pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN }>(
        &k.ml_dsa_87_pk_b64,
        "ml_dsa_87_pk_b64",
    ) else {
        return Err(Reply::error("Stored caller ML-DSA-87 key is corrupt", 500));
    };
    let kid = pqc_verify::key_id_hex("ml-dsa-87", &vk);
    Ok((vk.to_vec(), kid))
}

#[allow(clippy::too_many_arguments)]
fn verify_wrap_batch(
    db: &Db,
    org_id: &str,
    caller_uid: u32,
    publisher_key_id: &str,
    key_version: u32,
    dsa_kid_hex: &str,
    slh_kid_hex: &str,
    wraps: &[PublisherKeyWrapV1],
) -> std::result::Result<Vec<(u32, String, String, String)>, Reply> {
    if wraps.is_empty() {
        return Err(Reply::error(
            "wrapped custody_mode requires at least one PublisherKeyWrapV1 for active org owners",
            400,
        ));
    }
    if wraps.len() > MAX_PUBLISHER_WRAP_RECIPIENTS {
        return Err(Reply::error(
            "Too many PublisherKeyWrapV1 entries (maximum 256 recipients)",
            400,
        ));
    }
    let (caller_vk, expected_granter_kid) = caller_active_dsa_vk(db, caller_uid)?;
    let owner_kems = active_owner_kem_map(db, org_id);
    if owner_kems.is_empty() {
        return Err(Reply::error(
            "Organization has no active unlocked PQC-enrolled owners",
            409,
        ));
    }
    let mut seen_recipients = HashSet::new();
    let mut expected_commit: Option<&str> = None;
    let mut verified = Vec::with_capacity(wraps.len());

    for wrap in wraps {
        if let Err(why) = verify_publisher_key_wrap_v1(
            wrap,
            publisher_key_id,
            org_id,
            key_version,
            dsa_kid_hex,
            slh_kid_hex,
            &caller_vk,
            &expected_granter_kid,
        ) {
            return Err(Reply::error(&why, 400));
        }
        let Some(&recipient_uid) = owner_kems.get(&wrap.recipient_kem_kid_hex) else {
            return Err(Reply::error(
                "PublisherKeyWrapV1 recipient_kem_kid_hex does not belong to an active unlocked org owner",
                403,
            ));
        };
        if !seen_recipients.insert(wrap.recipient_kem_kid_hex.clone()) {
            return Err(Reply::error(
                "Duplicate recipient_kem_kid_hex in PublisherKeyWrapV1 batch",
                400,
            ));
        }
        match expected_commit {
            None => expected_commit = Some(wrap.bundle_commit_b64.as_str()),
            Some(c) if c != wrap.bundle_commit_b64 => {
                return Err(Reply::error(
                    "Inconsistent bundle_commit_b64 across PublisherKeyWrapV1 batch",
                    400,
                ));
            }
            Some(_) => {}
        }
        let wrap_json = serde_json::to_string(wrap)
            .map_err(|_| Reply::error("Failed to serialize PublisherKeyWrapV1", 500))?;
        verified.push((
            recipient_uid,
            wrap.recipient_kem_kid_hex.clone(),
            wrap.granter_dsa_kid_hex.clone(),
            wrap_json,
        ));
    }
    if seen_recipients.len() != owner_kems.len() {
        return Err(Reply::error(
            "PublisherKeyWrapV1 batch must cover every active unlocked PQC-enrolled org owner",
            409,
        ));
    }
    Ok(verified)
}

/// List active `wrapped` publisher keys where `uid` is currently an active owner and holds a wrap
/// matching `kem_kid_hex` (either current active key or an archived prior key for recovery).
/// Enforces live session org SSO (`org_login_allowed`), `org_members.role == 'owner'`, and live
/// IAM `org.owners.manage` (including explicit denies) via `require_org_owner` (H6).
pub(crate) fn list_rotation_publisher_keys(
    db: &Db,
    uid: u32,
    kem_kid_hex: &str,
    session_key: Option<&str>,
) -> Vec<Value> {
    if !has_sqlite_table(db, "publisher_keys") || !has_sqlite_table(db, "publisher_key_wraps") {
        return Vec::new();
    }
    #[derive(Deserialize)]
    struct RotPubRow {
        id: String,
        owner_id: String,
        slug: String,
        key_version: u32,
        dsa_kid_hex: String,
        slh_kid_hex: String,
        rotation_required: u8,
        granter_dsa_kid_hex: String,
        wrap_json: String,
    }
    let rows = db.rows::<RotPubRow>(
        "SELECT k.id, k.owner_id, k.slug, k.key_version, k.dsa_kid_hex, k.slh_kid_hex, \
                k.rotation_required, w.granter_dsa_kid_hex, w.wrap_json \
         FROM publisher_keys k \
         JOIN publisher_key_wraps w \
           ON w.owner_id = k.owner_id \
          AND w.publisher_key_id = k.id \
          AND w.key_version = k.key_version \
         WHERE k.status = 'active' \
           AND k.custody_mode = 'wrapped' \
           AND w.recipient_uid = ? \
           AND w.recipient_kem_kid_hex = ? \
         ORDER BY k.owner_id, k.slug",
        vec![int(uid), text(kem_kid_hex)],
    );
    let session_caller = ApiCaller {
        uid,
        username: db.username(uid),
        sa_principal: None,
        session_key: session_key.map(str::to_owned),
        scope: None,
        cred: None,
    };
    let mut out = Vec::new();
    for row in rows {
        if !active_owner_uids(db, &row.owner_id).contains(&uid) {
            continue;
        }
        let Some(org_view) = get_org_view_by_id(db, &row.owner_id) else {
            continue;
        };
        if require_org_owner(db, &session_caller, &org_view.org.id, &org_view.org.slug).is_err() {
            continue;
        }
        let Ok(my_wrap) = serde_json::from_str::<Value>(&row.wrap_json) else {
            continue;
        };
        let mut needed_granters = HashSet::new();
        needed_granters.insert(row.granter_dsa_kid_hex);
        out.push(json!({
            "id": row.id,
            "owner_id": row.owner_id,
            "slug": row.slug,
            "key_version": row.key_version,
            "dsa_kid_hex": row.dsa_kid_hex,
            "slh_kid_hex": row.slh_kid_hex,
            "rotation_required": row.rotation_required != 0,
            "my_wrap": my_wrap,
            "owners": active_owner_recipients_json(db, &org_view.org.id),
            "granters": list_org_granters_json(db, &org_view.org.id, &org_view.org.slug, &needed_granters),
        }));
    }
    out
}

/// Raw current-version wrap dependency IDs for `uid` targeting `old_kem_kid_hex` across ALL
/// non-revoked `wrapped` publisher keys (H5).
///
/// Intentionally does NOT filter through `active_owner_uids`, org SSO policy, or IAM denies, so a
/// temporarily locked owner or `uid == 0` lacking an org OIDC binding in Org B never loses the
/// sole archived decrypting key for an active wrap. Also fails closed (retains the key!) whenever
/// an active wrap row for `uid` contains malformed JSON.
pub(crate) fn list_pending_publisher_key_wrap_ids(
    db: &Db,
    uid: u32,
    old_kem_kid_hex: &str,
) -> Vec<String> {
    if !has_sqlite_table(db, "publisher_keys") || !has_sqlite_table(db, "publisher_key_wraps") {
        return Vec::new();
    }
    #[derive(Deserialize)]
    struct PendingWrapRow {
        id: String,
        recipient_kem_kid_hex: String,
        wrap_json: String,
    }
    let rows = db.rows::<PendingWrapRow>(
        "SELECT k.id, w.recipient_kem_kid_hex, w.wrap_json \
         FROM publisher_keys k \
         JOIN publisher_key_wraps w \
           ON w.owner_id = k.owner_id \
          AND w.publisher_key_id = k.id \
          AND w.key_version = k.key_version \
         WHERE k.status != 'revoked' \
           AND k.custody_mode = 'wrapped' \
           AND w.recipient_uid = ? \
         ORDER BY k.owner_id, k.slug, k.id",
        vec![int(uid)],
    );
    let mut ids = Vec::new();
    for r in rows {
        let matches_old_kid = r.recipient_kem_kid_hex == old_kem_kid_hex;
        let malformed_wrap = serde_json::from_str::<Value>(&r.wrap_json).is_err();
        if matches_old_kid || malformed_wrap {
            ids.push(r.id);
        }
    }
    ids
}

/// True when `uid` has ANY non-revoked `wrapped` publisher key whose current-version wrap still
/// depends on `old_kem_kid_hex` or has malformed wrap JSON (prevents auto-pruning prior key, H5).
pub(crate) fn has_pending_publisher_key_wraps(db: &Db, uid: u32, old_kem_kid_hex: &str) -> bool {
    !list_pending_publisher_key_wrap_ids(db, uid, old_kem_kid_hex).is_empty()
}

/// Validate `publisher_key_rewraps` submitted alongside `POST /api/cloud-auth/rotate-identity` or
/// `POST /api/cloud-auth/rotation-handoffs` BEFORE committing any key mutation.
///
/// - Accepts `PublisherKeyWrapV1` signatures from any key in `allowed_granter_vks` (keyed by
///   `pqc_verify::key_id_hex("ml-dsa-87", vk)` — outgoing or incoming key during identity rotation,
///   or current/archived prior key during post-rotation recovery), uniform within each item.
/// - Requires `wraps` to cover the exact full set of active unlocked PQC-enrolled org owners with
///   caller's KEM key set to `new_kem_kid` (rejecting rotated-out `old_kem_kids` when distinct).
/// - Pure key-preserving re-wrap: `dsa_kid_hex` and `slh_kid_hex` must match existing active keys,
///   and `apply_publisher_key_rewraps` strictly preserves `rotation_required` unchanged!
pub(crate) fn validate_publisher_key_rewraps(
    db: &Db,
    caller_uid: u32,
    session_key: Option<&str>,
    old_kem_kids: &[String],
    new_kem_kid: &str,
    allowed_granter_vks: &[(String, [u8; pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN])],
    items: &[PublisherKeyRewrapItem],
) -> std::result::Result<Vec<PreparedPublisherKeyRewrap>, Reply> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if items.len() > MAX_PUBLISHER_WRAP_RECIPIENTS {
        return Err(Reply::error(
            "Too many publisher_key_rewraps entries (maximum 256 per request)",
            400,
        ));
    }
    let total_wraps = items.iter().try_fold(0usize, |acc, item| {
        acc.checked_add(item.wraps.len())
            .filter(|&sum| sum <= MAX_PUBLISHER_REWRAP_TOTAL_WRAPS)
    });
    if total_wraps.is_none() {
        return Err(Reply::error(
            "Too many total wraps across publisher_key_rewraps (maximum 512 per request)",
            400,
        ));
    }
    if !has_sqlite_table(db, "publisher_keys") || !has_sqlite_table(db, "publisher_key_wraps") {
        return Err(Reply::error("Publisher key not found", 404));
    }
    let session_caller = ApiCaller {
        uid: caller_uid,
        username: db.username(caller_uid),
        sa_principal: None,
        session_key: session_key.map(str::to_owned),
        scope: None,
        cred: None,
    };
    let old_set: HashSet<&str> = old_kem_kids.iter().map(String::as_str).collect();
    let mut seen_keys: HashSet<(String, String)> = HashSet::with_capacity(items.len());
    let mut prepared = Vec::with_capacity(items.len());

    for item in items {
        if !valid_publisher_key_id(&item.publisher_key_id) {
            return Err(Reply::error("Invalid publisher_key_id in publisher_key_rewraps", 400));
        }
        if item.wraps.is_empty() {
            return Err(Reply::error(
                "publisher_key_rewraps item requires at least one PublisherKeyWrapV1",
                400,
            ));
        }
        if item.wraps.len() > MAX_PUBLISHER_WRAP_RECIPIENTS {
            return Err(Reply::error(
                "Too many wraps in publisher_key_rewraps item (maximum 256)",
                400,
            ));
        }
        let owner_id = match item.owner_id.as_deref() {
            Some(raw) => {
                let oid = raw.trim();
                if oid.is_empty() || !valid_org_id_ref(oid) {
                    return Err(Reply::error("Invalid owner_id in publisher_key_rewraps", 400));
                }
                oid.to_owned()
            }
            None => {
                let derived = item.wraps[0].owner_id.trim();
                if !valid_org_id_ref(derived) {
                    return Err(Reply::error("Invalid owner_id in publisher_key_rewraps wrap", 400));
                }
                derived.to_owned()
            }
        };
        if !seen_keys.insert((owner_id.clone(), item.publisher_key_id.clone())) {
            return Err(Reply::error(
                "Duplicate publisher_key_id in publisher_key_rewraps",
                400,
            ));
        }
        let Some(existing) = db
            .rows::<PubKeyRow>(
                "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                        slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                        created_by, created_at, revoked_at \
                 FROM publisher_keys WHERE owner_id = ? AND id = ? LIMIT 1",
                vec![text(&owner_id), text(&item.publisher_key_id)],
            )
            .pop()
        else {
            return Err(Reply::error("Publisher key not found for identity rotation rewrap", 404));
        };
        if existing.status != "active" {
            return Err(Reply::error("Cannot rewrap a revoked publisher key", 409));
        }
        if existing.custody_mode != "wrapped" {
            return Err(Reply::error(
                "publisher_key_rewraps only applies to wrapped custody_mode publisher keys",
                400,
            ));
        }
        if crate::tenancy::is_org_deleting(db, &existing.owner_id) {
            return Err(Reply::error("Organization is being deleted", 409));
        }
        let Some(org_view) = get_org_view_by_id(db, &existing.owner_id) else {
            return Err(Reply::error("Organization not found", 404));
        };
        if !active_owner_uids(db, &existing.owner_id).contains(&caller_uid) {
            return Err(Reply::error(
                "Caller is not an active unlocked owner of publisher key organization",
                403,
            ));
        }
        require_org_owner(db, &session_caller, &org_view.org.id, &org_view.org.slug)?;
        let Some(expected_next_ver) = existing.key_version.checked_add(1) else {
            return Err(Reply::error("Publisher key version overflow", 409));
        };
        if item.key_version != existing.key_version || item.new_key_version != expected_next_ver {
            return Err(Reply::error(
                &format!(
                    "publisher_key_rewraps version mismatch: expected key_version={} and new_key_version={expected_next_ver}",
                    existing.key_version
                ),
                409,
            ));
        }
        let caller_wraps = db.rows::<WrapRow>(
            "SELECT recipient_uid, recipient_kem_kid_hex, granter_dsa_kid_hex, wrap_json \
             FROM publisher_key_wraps \
             WHERE owner_id = ? AND publisher_key_id = ? AND key_version = ? AND recipient_uid = ?",
            vec![
                text(&existing.owner_id),
                text(&existing.id),
                int(existing.key_version),
                int(caller_uid),
            ],
        );
        let holds_old_wrap = caller_wraps
            .iter()
            .any(|w| old_set.contains(w.recipient_kem_kid_hex.as_str()));
        if !holds_old_wrap {
            return Err(Reply::error(
                "Caller does not hold an active outgoing publisher key wrap for identity rotation rewrap",
                403,
            ));
        }
        let mut expected_owner_kems = active_owner_kem_map(db, &existing.owner_id);
        expected_owner_kems.retain(|_, &mut u| u != caller_uid);
        expected_owner_kems.insert(new_kem_kid.to_owned(), caller_uid);

        let mut seen_recipients = HashSet::with_capacity(item.wraps.len());
        let mut expected_commit: Option<&str> = None;
        let mut expected_granter: Option<&str> = None;
        let mut verified = Vec::with_capacity(item.wraps.len());
        for wrap in &item.wraps {
            if old_set.contains(wrap.recipient_kem_kid_hex.as_str())
                && wrap.recipient_kem_kid_hex != new_kem_kid
            {
                return Err(Reply::error(
                    "publisher_key_rewraps must not target rotated-out ML-KEM key",
                    400,
                ));
            }
            match expected_granter {
                None => expected_granter = Some(wrap.granter_dsa_kid_hex.as_str()),
                Some(g) if g != wrap.granter_dsa_kid_hex => {
                    return Err(Reply::error(
                        "Mixed granter_dsa_kid_hex in publisher_key_rewraps batch",
                        400,
                    ));
                }
                Some(_) => {}
            }
            let Some((granter_kid, granter_vk)) = allowed_granter_vks
                .iter()
                .find(|(kid, _)| kid == &wrap.granter_dsa_kid_hex)
            else {
                return Err(Reply::error(
                    "Unauthorized granter_dsa_kid_hex in publisher_key_rewraps",
                    403,
                ));
            };
            if let Err(why) = verify_publisher_key_wrap_v1(
                wrap,
                &existing.id,
                &existing.owner_id,
                expected_next_ver,
                &existing.dsa_kid_hex,
                &existing.slh_kid_hex,
                granter_vk,
                granter_kid,
            ) {
                return Err(Reply::error(&why, 400));
            }
            let Some(&recipient_uid) = expected_owner_kems.get(&wrap.recipient_kem_kid_hex) else {
                return Err(Reply::error(
                    "publisher_key_rewraps recipient_kem_kid_hex does not belong to an active unlocked org owner",
                    403,
                ));
            };
            if !seen_recipients.insert(wrap.recipient_kem_kid_hex.clone()) {
                return Err(Reply::error(
                    "Duplicate recipient_kem_kid_hex in publisher_key_rewraps batch",
                    400,
                ));
            }
            match expected_commit {
                None => expected_commit = Some(wrap.bundle_commit_b64.as_str()),
                Some(c) if c != wrap.bundle_commit_b64 => {
                    return Err(Reply::error(
                        "Inconsistent bundle_commit_b64 in publisher_key_rewraps batch",
                        400,
                    ));
                }
                Some(_) => {}
            }
            let wrap_json = serde_json::to_string(wrap)
                .map_err(|_| Reply::error("Failed to serialize PublisherKeyWrapV1", 500))?;
            verified.push((
                recipient_uid,
                wrap.recipient_kem_kid_hex.clone(),
                wrap.granter_dsa_kid_hex.clone(),
                wrap_json,
            ));
        }
        if !seen_recipients.contains(new_kem_kid) {
            return Err(Reply::error(
                "publisher_key_rewraps must include a wrap targeting caller's replacement ML-KEM key",
                400,
            ));
        }
        if seen_recipients.len() != expected_owner_kems.len() {
            return Err(Reply::error(
                "publisher_key_rewraps must cover every active unlocked PQC-enrolled org owner",
                409,
            ));
        }
        prepared.push(PreparedPublisherKeyRewrap {
            owner_id: existing.owner_id,
            publisher_key_id: existing.id,
            expected_key_version: existing.key_version,
            new_key_version: expected_next_ver,
            wraps: verified,
        });
    }
    Ok(prepared)
}

/// Atomically install pre-validated identity-rotation publisher key re-wraps WITHOUT clearing
/// `rotation_required` (preserving `1` if already flagged by an owner removal).
pub(crate) fn apply_publisher_key_rewraps(
    db: &mut Db,
    caller_uid: u32,
    caller_username: &str,
    prepared: Vec<PreparedPublisherKeyRewrap>,
) -> usize {
    let now = auth::now();
    let actor = format!("user:{caller_username}");
    let mut count = 0usize;
    for item in prepared {
        db.run(
            "UPDATE publisher_keys SET key_version = ? \
             WHERE owner_id = ? AND id = ? AND status = 'active' AND key_version = ?",
            vec![
                int(item.new_key_version),
                text(&item.owner_id),
                text(&item.publisher_key_id),
                int(item.expected_key_version),
            ],
        );
        let updated = !db
            .rows::<Value>(
                "SELECT 1 FROM publisher_keys WHERE owner_id = ? AND id = ? AND status = 'active' AND key_version = ? LIMIT 1",
                vec![
                    text(&item.owner_id),
                    text(&item.publisher_key_id),
                    int(item.new_key_version),
                ],
            )
            .is_empty();
        if !updated {
            continue;
        }
        db.run(
            "DELETE FROM publisher_key_wraps WHERE owner_id = ? AND publisher_key_id = ?",
            vec![text(&item.owner_id), text(&item.publisher_key_id)],
        );
        for (recipient_uid, recipient_kem_kid_hex, granter_dsa_kid_hex, wrap_json) in item.wraps {
            db.run(
                "INSERT INTO publisher_key_wraps(\
                    owner_id, publisher_key_id, key_version, recipient_uid, recipient_kem_kid_hex, \
                    granter_dsa_kid_hex, wrap_json, created_at\
                 ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                vec![
                    text(&item.owner_id),
                    text(&item.publisher_key_id),
                    int(item.new_key_version),
                    int(recipient_uid),
                    text(&recipient_kem_kid_hex),
                    text(&granter_dsa_kid_hex),
                    text(&wrap_json),
                    int(now),
                ],
            );
        }
        crate::identity::record_audit(
            db,
            &item.owner_id,
            caller_uid,
            &actor,
            "publisher_key.rewrap_identity_rotation",
            &item.publisher_key_id,
            "allow",
            &format!("version={}", item.new_key_version),
        );
        count += 1;
    }
    count
}

/// Flag all active `wrapped` publisher keys belonging to `org_id` with `rotation_required = 1`.
/// Called whenever an org `owner` is removed, demoted, leaves, or transfers ownership away.
pub(crate) fn flag_org_wrapped_keys_rotation_required(db: &mut Db, org_id: &str) {
    db.run(
        "UPDATE publisher_keys SET rotation_required = 1 \
         WHERE owner_id = ? AND status = 'active' AND custody_mode = 'wrapped'",
        vec![text(org_id)],
    );
}

/// Authoritative stored dual-algorithm (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) publisher key record
/// resolved strictly within its owning organization/workspace (`owner_id`).
#[derive(Clone, Debug)]
pub(crate) struct StoredPublisherKey {
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub slh_dsa_sha2_256s_pk_b64: String,
    pub slh_kid_hex: String,
    pub key_version: u32,
    pub status: String,
    pub rotation_required: bool,
    pub revoked_at: Option<u64>,
}

/// Look up an organization/personal workspace's authoritative publisher key strictly scoped to
/// `(owner_id, publisher_key_id)` (never globally by `id`).
pub(crate) fn lookup_publisher_key(
    db: &Db,
    owner_id: &str,
    publisher_key_id: &str,
) -> Option<StoredPublisherKey> {
    if !has_sqlite_table(db, "publisher_keys") {
        return None;
    }
    db.rows::<PubKeyRow>(
        "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                created_by, created_at, revoked_at \
         FROM publisher_keys WHERE owner_id = ? AND id = ? LIMIT 1",
        vec![text(owner_id), text(publisher_key_id)],
    )
    .pop()
    .map(|r| StoredPublisherKey {
        ml_dsa_87_pk_b64: r.ml_dsa_87_pk_b64,
        dsa_kid_hex: r.dsa_kid_hex,
        slh_dsa_sha2_256s_pk_b64: r.slh_dsa_sha2_256s_pk_b64,
        slh_kid_hex: r.slh_kid_hex,
        key_version: r.key_version,
        status: r.status,
        rotation_required: r.rotation_required != 0,
        revoked_at: r.revoked_at,
    })
}

fn hydrate_pub_key(
    db: &Db,
    row: PubKeyRow,
    caller: &ApiCaller,
    is_owner: bool,
    granter_kids_out: Option<&mut HashSet<String>>,
) -> Value {
    let wraps = db.rows::<WrapRow>(
        "SELECT recipient_uid, recipient_kem_kid_hex, granter_dsa_kid_hex, wrap_json \
         FROM publisher_key_wraps WHERE owner_id = ? AND publisher_key_id = ? AND key_version = ? \
         ORDER BY recipient_uid",
        vec![text(&row.owner_id), text(&row.id), int(row.key_version)],
    );
    if let Some(out) = granter_kids_out {
        for w in &wraps {
            out.insert(w.granter_dsa_kid_hex.clone());
        }
    }
    let wrap_count = wraps.len();
    let recipient_uids: Vec<u32> = wraps.iter().map(|w| w.recipient_uid).collect();
    let (my_wrap, my_wrap_stale): (Option<Value>, bool) =
        if is_owner && caller.sa_principal.is_none() && !caller.machine_credential() {
            let caller_kem = user_active_pqc_key(db, caller.uid).map(|k| k.kem_kid_hex);
            let exact = wraps.iter().find(|w| {
                w.recipient_uid == caller.uid
                    && caller_kem.as_deref() == Some(w.recipient_kem_kid_hex.as_str())
            });
            if let Some(w) = exact {
                (serde_json::from_str::<Value>(&w.wrap_json).ok(), false)
            } else {
                // Never silently return an undecryptable wrap from a rotated-out KEM key.
                let has_stale = wraps.iter().any(|w| w.recipient_uid == caller.uid);
                (None, has_stale)
            }
        } else {
            (None, false)
        };
    let mut obj = json!({
        "id": row.id,
        "owner_kind": row.owner_kind,
        "owner_id": row.owner_id,
        "slug": row.slug,
        "custody_mode": row.custody_mode,
        "ml_dsa_87_pk_b64": row.ml_dsa_87_pk_b64,
        "dsa_kid_hex": row.dsa_kid_hex,
        "slh_dsa_sha2_256s_pk_b64": row.slh_dsa_sha2_256s_pk_b64,
        "slh_kid_hex": row.slh_kid_hex,
        "key_version": row.key_version,
        "status": row.status,
        "rotation_required": row.rotation_required != 0,
        "wrap_count": wrap_count,
        "recipient_uids": recipient_uids,
        "created_by": row.created_by,
        "created_by_username": db.username(row.created_by),
        "created_at": row.created_at,
        "revoked_at": row.revoked_at,
    });
    if let Some(m) = obj.as_object_mut() {
        if let Some(w) = my_wrap {
            m.insert("my_wrap".into(), w);
        }
        if my_wrap_stale {
            m.insert("my_wrap_stale".into(), json!(true));
        }
    }
    obj
}

fn hydrate_pin(db: &Db, row: PinRow) -> Value {
    json!({
        "id": row.id,
        "scope_org_id": row.scope_org_id,
        "subject_org_id": row.subject_org_id,
        "publisher_key_id": row.publisher_key_id,
        "label": row.label,
        "ml_dsa_87_pk_b64": row.ml_dsa_87_pk_b64,
        "dsa_kid_hex": row.dsa_kid_hex,
        "slh_dsa_sha2_256s_pk_b64": row.slh_dsa_sha2_256s_pk_b64,
        "slh_kid_hex": row.slh_kid_hex,
        "pinned_by": row.pinned_by,
        "pinned_by_username": db.username(row.pinned_by),
        "pinned_at": row.pinned_at,
        "revoked_at": row.revoked_at,
    })
}

fn require_org_owner(db: &Db, caller: &ApiCaller, org_id: &str, org_slug: &str) -> std::result::Result<(), Reply> {
    if caller.sa_principal.is_some() || caller.machine_credential() || is_guest_id(caller.uid) {
        return Err(Reply::error(
            "Only signed-in human organization owners may manage publisher keys",
            403,
        ));
    }
    if !caller.allows_org(db, org_id) || caller.forced_ro() || caller.has_narrow_resource_pin() {
        return Err(Reply::error("Permission denied", 403));
    }
    if member_role(db, org_id, caller.uid) != Some(OrgRole::Owner) {
        return Err(Reply::error("Requires organization Owner role", 403));
    }
    if crate::iam::require_iam(
        db,
        org_id,
        org_slug,
        org_id,
        caller,
        "org.owners.manage",
        false,
    )
    .is_err()
    {
        return Err(Reply::error("Requires organization Owner role", 403));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Direct DB handlers: Publisher Keys
// ---------------------------------------------------------------------------

pub(crate) fn list_publisher_keys_db(db: &Db, caller: &ApiCaller, org_slug: &str) -> Reply {
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if !caller.allows_org(db, &org.org.id)
        || crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.get",
            false,
        )
        .is_err()
    {
        return Reply::error("Not permitted to view organization publisher keys", 403);
    }
    let is_owner = caller.sa_principal.is_none()
        && !caller.machine_credential()
        && !is_guest_id(caller.uid)
        && !caller.has_narrow_resource_pin()
        && member_role(db, &org.org.id, caller.uid) == Some(OrgRole::Owner)
        && crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.owners.manage",
            false,
        )
        .is_ok();
    let rows = db.rows::<PubKeyRow>(
        "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                created_by, created_at, revoked_at \
         FROM publisher_keys WHERE owner_id = ? ORDER BY created_at DESC, slug",
        vec![text(&org.org.id)],
    );
    let mut needed_granters = HashSet::new();
    let keys: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            hydrate_pub_key(
                db,
                r,
                caller,
                is_owner,
                is_owner.then_some(&mut needed_granters),
            )
        })
        .collect();
    if is_owner {
        Reply::ok(json!({
            "publisher_keys": keys,
            "owners": active_owner_recipients_json(db, &org.org.id),
            "granters": list_org_granters_json(db, &org.org.id, &org.org.slug, &needed_granters),
        }))
    } else {
        Reply::ok(json!({ "publisher_keys": keys }))
    }
}

pub(crate) fn create_publisher_key_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    body: CreatePublisherKeyReq,
) -> Reply {
    if !valid_slug(&body.slug) {
        return Reply::error(
            "Invalid publisher key slug (lowercase alphanumeric and hyphens, 1-32 chars)",
            400,
        );
    }
    if !matches!(body.custody_mode.as_str(), "wrapped" | "offline_ci") {
        return Reply::error("custody_mode must be 'wrapped' or 'offline_ci'", 400);
    }
    let key_version = body.key_version.unwrap_or(1);
    if key_version != 1 {
        return Reply::error("Initial publisher key key_version must be 1", 400);
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if let Err(r) = require_org_owner(db, caller, &org.org.id, &org.org.slug) {
        return r;
    }
    if crate::tenancy::is_org_deleting(db, &org.org.id) {
        return Reply::error("Organization is being deleted", 409);
    }
    let key_id = body
        .publisher_key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("pk:{}:{}", org.org.slug, body.slug));
    if !valid_publisher_key_id(&key_id) {
        return Reply::error("Invalid publisher_key_id", 400);
    }
    if key_id.starts_with("pk:") {
        let expected_prefix = format!("pk:{}:", org.org.slug);
        if !key_id
            .strip_prefix(&expected_prefix)
            .is_some_and(|rest| !rest.is_empty())
        {
            return Reply::error(
                "Canonical 'pk:<org>:<key>' publisher_key_id must belong to the authenticated organization",
                403,
            );
        }
    }
    let (dsa_kid_hex, slh_kid_hex) = match validate_dual_pubkeys(
        &body.ml_dsa_87_pk_b64,
        &body.slh_dsa_sha2_256s_pk_b64,
        body.dsa_kid_hex.as_deref(),
        body.slh_kid_hex.as_deref(),
    ) {
        Ok(kids) => kids,
        Err(why) => return Reply::error(&why, 400),
    };
    let clash = !db
        .rows::<Value>(
            "SELECT 1 FROM publisher_keys \
             WHERE (owner_id = ? AND (id = ? OR slug = ?)) OR dsa_kid_hex = ? OR slh_kid_hex = ?",
            vec![
                text(&org.org.id),
                text(&key_id),
                text(&body.slug),
                text(&dsa_kid_hex),
                text(&slh_kid_hex),
            ],
        )
        .is_empty();
    if clash {
        return Reply::error(
            "Publisher key id, slug, or public key is already registered",
            409,
        );
    }
    let verified_wraps = if body.custody_mode == "wrapped" {
        match verify_wrap_batch(
            db,
            &org.org.id,
            caller.uid,
            &key_id,
            key_version,
            &dsa_kid_hex,
            &slh_kid_hex,
            &body.wraps,
        ) {
            Ok(w) => w,
            Err(r) => return r,
        }
    } else {
        if !body.wraps.is_empty() {
            return Reply::error(
                "offline_ci publisher keys must store public keys only (0 wraps)",
                400,
            );
        }
        Vec::new()
    };
    let owner_kind = if org.is_personal { "personal" } else { "org" };
    let now = auth::now();
    db.run(
        "INSERT INTO publisher_keys(\
            id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
            slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
            created_by, created_at, revoked_at\
         ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, ?, NULL)",
        vec![
            text(&key_id),
            text(owner_kind),
            text(&org.org.id),
            text(&body.slug),
            text(&body.custody_mode),
            text(&body.ml_dsa_87_pk_b64),
            text(&dsa_kid_hex),
            text(&body.slh_dsa_sha2_256s_pk_b64),
            text(&slh_kid_hex),
            int(key_version),
            int(caller.uid),
            int(now),
        ],
    );
    for (recipient_uid, recipient_kem_kid_hex, granter_dsa_kid_hex, wrap_json) in verified_wraps {
        db.run(
            "INSERT INTO publisher_key_wraps(\
                owner_id, publisher_key_id, key_version, recipient_uid, recipient_kem_kid_hex, \
                granter_dsa_kid_hex, wrap_json, created_at\
             ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                text(&org.org.id),
                text(&key_id),
                int(key_version),
                int(recipient_uid),
                text(&recipient_kem_kid_hex),
                text(&granter_dsa_kid_hex),
                text(&wrap_json),
                int(now),
            ],
        );
    }
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "publisher_key.create",
        &key_id,
        "allow",
        &format!("slug={} custody={}", body.slug, body.custody_mode),
    );
    let row = db
        .rows::<PubKeyRow>(
            "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                    slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                    created_by, created_at, revoked_at \
             FROM publisher_keys WHERE owner_id = ? AND id = ?",
            vec![text(&org.org.id), text(&key_id)],
        )
        .pop();
    let Some(row) = row else {
        return Reply::error("Failed to persist publisher key", 500);
    };
    let mut reply = Reply::ok(json!({ "publisher_key": hydrate_pub_key(db, row, caller, true, None) }));
    reply.status = 201;
    reply
}

pub(crate) fn rotate_publisher_key_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    key_id: &str,
    body: RotatePublisherKeyReq,
) -> Reply {
    if !valid_publisher_key_id(key_id) {
        return Reply::error("Invalid publisher key id", 400);
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if let Err(r) = require_org_owner(db, caller, &org.org.id, &org.org.slug) {
        return r;
    }
    if crate::tenancy::is_org_deleting(db, &org.org.id) {
        return Reply::error("Organization is being deleted", 409);
    }
    let Some(existing) = db
        .rows::<PubKeyRow>(
            "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                    slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                    created_by, created_at, revoked_at \
             FROM publisher_keys WHERE id = ? AND owner_id = ?",
            vec![text(key_id), text(&org.org.id)],
        )
        .pop()
    else {
        return Reply::error("Publisher key not found", 404);
    };
    if existing.status != "active" {
        return Reply::error("Cannot rotate a revoked publisher key", 409);
    }
    let Some(next_version) = existing.key_version.checked_add(1) else {
        return Reply::error("Publisher key version overflow", 409);
    };
    if existing.custody_mode == "offline_ci" && body.key_version.is_none() {
        return Reply::error(
            &format!("offline_ci rotation requires explicit monotonic key_version ({next_version})"),
            400,
        );
    }
    if let Some(asked_ver) = body.key_version
        && asked_ver != next_version
    {
        return Reply::error(
            &format!("key_version must equal next version ({next_version})"),
            409,
        );
    }
    let (next_dsa_pk_b64, next_slh_pk_b64, next_dsa_kid, next_slh_kid, replaced_both_pubkeys) =
        match (&body.ml_dsa_87_pk_b64, &body.slh_dsa_sha2_256s_pk_b64) {
            (Some(dsa_b64), Some(slh_b64)) => {
                let (dsa_kid, slh_kid) = match validate_dual_pubkeys(
                    dsa_b64,
                    slh_b64,
                    body.dsa_kid_hex.as_deref(),
                    body.slh_kid_hex.as_deref(),
                ) {
                    Ok(kids) => kids,
                    Err(why) => return Reply::error(&why, 400),
                };
                let dsa_changed = dsa_kid != existing.dsa_kid_hex;
                let slh_changed = slh_kid != existing.slh_kid_hex;
                if dsa_changed != slh_changed {
                    return Reply::error(
                        "Rotation must replace both ml_dsa_87_pk_b64 and slh_dsa_sha2_256s_pk_b64 together",
                        400,
                    );
                }
                let both_changed = dsa_changed && slh_changed;
                if both_changed {
                    let clash = !db
                        .rows::<Value>(
                            "SELECT 1 FROM publisher_keys \
                             WHERE NOT (owner_id = ? AND id = ?) AND (dsa_kid_hex = ? OR slh_kid_hex = ?)",
                            vec![text(&org.org.id), text(key_id), text(&dsa_kid), text(&slh_kid)],
                        )
                        .is_empty();
                    if clash {
                        return Reply::error(
                            "Replacement publisher public key is already registered",
                            409,
                        );
                    }
                }
                (dsa_b64.clone(), slh_b64.clone(), dsa_kid, slh_kid, both_changed)
            }
            (None, None) => {
                if existing.custody_mode == "offline_ci" {
                    return Reply::error(
                        "Rotating an offline_ci publisher key requires new ml_dsa_87_pk_b64 and slh_dsa_sha2_256s_pk_b64",
                        400,
                    );
                }
                if let Some(claimed) = body.dsa_kid_hex.as_deref()
                    && claimed != existing.dsa_kid_hex
                {
                    return Reply::error("dsa_kid_hex does not match current publisher key", 400);
                }
                if let Some(claimed) = body.slh_kid_hex.as_deref()
                    && claimed != existing.slh_kid_hex
                {
                    return Reply::error("slh_kid_hex does not match current publisher key", 400);
                }
                (
                    existing.ml_dsa_87_pk_b64.clone(),
                    existing.slh_dsa_sha2_256s_pk_b64.clone(),
                    existing.dsa_kid_hex.clone(),
                    existing.slh_kid_hex.clone(),
                    false,
                )
            }
            _ => {
                return Reply::error(
                    "Both ml_dsa_87_pk_b64 and slh_dsa_sha2_256s_pk_b64 must be supplied together",
                    400,
                );
            }
        };

    let verified_wraps = if existing.custody_mode == "wrapped" {
        if existing.rotation_required != 0 && !replaced_both_pubkeys {
            return Reply::error(
                "rotation_required is active: wrapped publisher key rotation must supply fresh ml_dsa_87_pk_b64 and slh_dsa_sha2_256s_pk_b64 (both algorithms must change)",
                409,
            );
        }
        match verify_wrap_batch(
            db,
            &org.org.id,
            caller.uid,
            key_id,
            next_version,
            &next_dsa_kid,
            &next_slh_kid,
            &body.wraps,
        ) {
            Ok(w) => w,
            Err(r) => return r,
        }
    } else {
        if !body.wraps.is_empty() {
            return Reply::error(
                "offline_ci publisher keys must store public keys only (0 wraps)",
                400,
            );
        }
        if !replaced_both_pubkeys {
            return Reply::error(
                "offline_ci rotation must supply fresh dual public keys (both algorithms must change)",
                400,
            );
        }
        Vec::new()
    };

    let next_rotation_required = if replaced_both_pubkeys {
        0u8
    } else {
        existing.rotation_required
    };
    let now = auth::now();
    db.run(
        "UPDATE publisher_keys \
         SET ml_dsa_87_pk_b64 = ?, dsa_kid_hex = ?, slh_dsa_sha2_256s_pk_b64 = ?, slh_kid_hex = ?, \
             key_version = ?, rotation_required = ? \
         WHERE id = ? AND owner_id = ? AND status = 'active' AND key_version = ?",
        vec![
            text(&next_dsa_pk_b64),
            text(&next_dsa_kid),
            text(&next_slh_pk_b64),
            text(&next_slh_kid),
            int(next_version),
            int(next_rotation_required),
            text(key_id),
            text(&org.org.id),
            int(existing.key_version),
        ],
    );
    // Replace old wraps so removed owners' prior encrypted wraps are purged from server storage.
    db.run(
        "DELETE FROM publisher_key_wraps WHERE owner_id = ? AND publisher_key_id = ?",
        vec![text(&org.org.id), text(key_id)],
    );
    for (recipient_uid, recipient_kem_kid_hex, granter_dsa_kid_hex, wrap_json) in verified_wraps {
        db.run(
            "INSERT INTO publisher_key_wraps(\
                owner_id, publisher_key_id, key_version, recipient_uid, recipient_kem_kid_hex, \
                granter_dsa_kid_hex, wrap_json, created_at\
             ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
            vec![
                text(&org.org.id),
                text(key_id),
                int(next_version),
                int(recipient_uid),
                text(&recipient_kem_kid_hex),
                text(&granter_dsa_kid_hex),
                text(&wrap_json),
                int(now),
            ],
        );
    }
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "publisher_key.rotate",
        key_id,
        "allow",
        &format!("version={next_version} replaced_pubkeys={replaced_both_pubkeys}"),
    );
    let updated = db
        .rows::<PubKeyRow>(
            "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                    slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                    created_by, created_at, revoked_at \
             FROM publisher_keys WHERE owner_id = ? AND id = ?",
            vec![text(&org.org.id), text(key_id)],
        )
        .pop();
    let Some(updated) = updated else {
        return Reply::error("Publisher key disappeared", 500);
    };
    Reply::ok(json!({ "publisher_key": hydrate_pub_key(db, updated, caller, true, None) }))
}

pub(crate) fn revoke_publisher_key_db(
    db: &mut Db,
    caller: &ApiCaller,
    org_slug: &str,
    key_id: &str,
) -> Reply {
    if !valid_publisher_key_id(key_id) {
        return Reply::error("Invalid publisher key id", 400);
    }
    let Some(org) = get_org_view_by_slug(db, org_slug) else {
        return Reply::error("Organization not found", 404);
    };
    if let Err(r) = require_org_owner(db, caller, &org.org.id, &org.org.slug) {
        return r;
    }
    let Some(existing) = db
        .rows::<PubKeyRow>(
            "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                    slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                    created_by, created_at, revoked_at \
             FROM publisher_keys WHERE id = ? AND owner_id = ?",
            vec![text(key_id), text(&org.org.id)],
        )
        .pop()
    else {
        return Reply::error("Publisher key not found", 404);
    };
    if existing.status != "active" {
        return Reply::error("Publisher key is already revoked", 409);
    }
    let now = auth::now();
    db.run(
        "UPDATE publisher_keys SET status = 'revoked', rotation_required = 0, revoked_at = ? \
         WHERE id = ? AND owner_id = ? AND status = 'active'",
        vec![int(now), text(key_id), text(&org.org.id)],
    );
    db.run(
        "DELETE FROM publisher_key_wraps WHERE owner_id = ? AND publisher_key_id = ?",
        vec![text(&org.org.id), text(key_id)],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &org.org.id,
        caller.uid,
        &actor,
        "publisher_key.revoke",
        key_id,
        "allow",
        &format!("slug={}", existing.slug),
    );
    Reply::ok(json!({ "revoked": key_id, "revoked_at": now }))
}

// ---------------------------------------------------------------------------
// Direct DB handlers: Independent `pinned_publisher_keys` trust store
// ---------------------------------------------------------------------------

fn resolve_scope_org(
    db: &Db,
    caller: &ApiCaller,
    scope_org_id: Option<&str>,
    scope_org: Option<&str>,
) -> std::result::Result<os_cloud_iam::tenancy::OrgView, Reply> {
    let raw = scope_org_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| scope_org.map(str::trim).filter(|s| !s.is_empty()));
    let org_id = match raw {
        Some(v) if v.starts_with("org:") => {
            if !valid_org_id_ref(v) {
                return Err(Reply::error("Invalid scope_org_id", 400));
            }
            v.to_owned()
        }
        Some(slug) => {
            if !valid_slug(slug) {
                return Err(Reply::error("Invalid scope_org slug", 400));
            }
            format!("org:{slug}")
        }
        None => {
            if caller.sa_principal.is_some() {
                let Some(pinned) = caller.pinned_org() else {
                    return Err(Reply::error("scope_org_id is required for service accounts", 400));
                };
                pinned.to_owned()
            } else {
                personal_org_id(caller.uid)
            }
        }
    };
    get_org_view_by_id(db, &org_id).ok_or_else(|| Reply::error("Scope organization not found", 404))
}

pub(crate) fn list_pins_db(
    db: &Db,
    caller: &ApiCaller,
    scope_org: Option<&str>,
    include_revoked: bool,
) -> Reply {
    let org = match resolve_scope_org(db, caller, None, scope_org) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if !caller.allows_org(db, &org.org.id)
        || crate::iam::require_iam(
            db,
            &org.org.id,
            &org.org.slug,
            &org.org.id,
            caller,
            "org.get",
            false,
        )
        .is_err()
    {
        return Reply::error("Not permitted to view pinned publisher keys for this scope", 403);
    }
    let query = if include_revoked {
        "SELECT id, scope_org_id, subject_org_id, publisher_key_id, label, ml_dsa_87_pk_b64, \
                dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, pinned_by, pinned_at, revoked_at \
         FROM pinned_publisher_keys WHERE scope_org_id = ? ORDER BY pinned_at DESC, id DESC"
    } else {
        "SELECT id, scope_org_id, subject_org_id, publisher_key_id, label, ml_dsa_87_pk_b64, \
                dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, pinned_by, pinned_at, revoked_at \
         FROM pinned_publisher_keys WHERE scope_org_id = ? AND revoked_at IS NULL \
         ORDER BY pinned_at DESC, id DESC"
    };
    let pins: Vec<Value> = db
        .rows::<PinRow>(query, vec![text(&org.org.id)])
        .into_iter()
        .map(|r| hydrate_pin(db, r))
        .collect();
    Reply::ok(json!({ "scope_org_id": org.org.id, "pins": pins }))
}

pub(crate) fn create_pin_db(
    db: &mut Db,
    caller: &ApiCaller,
    body: CreatePublisherPinReq,
) -> Reply {
    let scope_org = match resolve_scope_org(
        db,
        caller,
        body.scope_org_id.as_deref(),
        body.scope_org.as_deref(),
    ) {
        Ok(o) => o,
        Err(r) => return r,
    };
    if let Err(r) = require_org_owner(db, caller, &scope_org.org.id, &scope_org.org.slug) {
        return r;
    }
    let subject_org_id = body.subject_org_id.trim();
    if !valid_org_id_ref(subject_org_id) {
        return Reply::error("Invalid subject_org_id (expected 'org:<slug>')", 400);
    }
    let publisher_key_id = body.publisher_key_id.trim();
    if !valid_publisher_key_id(publisher_key_id) {
        return Reply::error("Invalid publisher_key_id", 400);
    }
    let label = match clean_pin_label(&body.label) {
        Ok(v) => v,
        Err(r) => return r,
    };
    // Strictly validate caller-supplied dual public keys independently of `publisher_keys` catalog.
    let (dsa_kid_hex, slh_kid_hex) = match validate_dual_pubkeys(
        &body.ml_dsa_87_pk_b64,
        &body.slh_dsa_sha2_256s_pk_b64,
        body.dsa_kid_hex.as_deref(),
        body.slh_kid_hex.as_deref(),
    ) {
        Ok(kids) => kids,
        Err(why) => return Reply::error(&why, 400),
    };
    let existing = db
        .rows::<PinRow>(
            "SELECT id, scope_org_id, subject_org_id, publisher_key_id, label, ml_dsa_87_pk_b64, \
                    dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, pinned_by, pinned_at, revoked_at \
             FROM pinned_publisher_keys WHERE scope_org_id = ? AND publisher_key_id = ?",
            vec![text(&scope_org.org.id), text(publisher_key_id)],
        )
        .pop();
    if existing.as_ref().is_some_and(|r| r.revoked_at.is_none()) {
        return Reply::error(
            "Publisher key is already actively pinned in this trust scope",
            409,
        );
    }
    let id = new_pin_id();
    let now = auth::now();
    if let Some(prev) = existing {
        db.run(
            "DELETE FROM pinned_publisher_keys WHERE id = ?",
            vec![text(&prev.id)],
        );
    }
    db.run(
        "INSERT INTO pinned_publisher_keys(\
            id, scope_org_id, subject_org_id, publisher_key_id, label, ml_dsa_87_pk_b64, \
            dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, pinned_by, pinned_at, revoked_at\
         ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
        vec![
            text(&id),
            text(&scope_org.org.id),
            text(subject_org_id),
            text(publisher_key_id),
            text(&label),
            text(&body.ml_dsa_87_pk_b64),
            text(&dsa_kid_hex),
            text(&body.slh_dsa_sha2_256s_pk_b64),
            text(&slh_kid_hex),
            int(caller.uid),
            int(now),
        ],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &scope_org.org.id,
        caller.uid,
        &actor,
        "trust.publisher_pin.create",
        &id,
        "allow",
        &format!("subject={subject_org_id} key={publisher_key_id}"),
    );
    let Some(row) = db
        .rows::<PinRow>(
            "SELECT id, scope_org_id, subject_org_id, publisher_key_id, label, ml_dsa_87_pk_b64, \
                    dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, pinned_by, pinned_at, revoked_at \
             FROM pinned_publisher_keys WHERE id = ?",
            vec![text(&id)],
        )
        .pop()
    else {
        return Reply::error("Failed to persist pinned publisher key", 500);
    };
    let mut reply = Reply::ok(json!({ "pin": hydrate_pin(db, row) }));
    reply.status = 201;
    reply
}

pub(crate) fn delete_pin_db(db: &mut Db, caller: &ApiCaller, pin_id: &str) -> Reply {
    if !valid_publisher_key_id(pin_id) {
        return Reply::error("Invalid pin id", 400);
    }
    let Some(row) = db
        .rows::<PinRow>(
            "SELECT id, scope_org_id, subject_org_id, publisher_key_id, label, ml_dsa_87_pk_b64, \
                    dsa_kid_hex, slh_dsa_sha2_256s_pk_b64, slh_kid_hex, pinned_by, pinned_at, revoked_at \
             FROM pinned_publisher_keys WHERE id = ?",
            vec![text(pin_id)],
        )
        .pop()
    else {
        return Reply::error("Pinned publisher key not found", 404);
    };
    let Some(scope_org) = get_org_view_by_id(db, &row.scope_org_id) else {
        return Reply::error("Scope organization not found", 404);
    };
    if let Err(r) = require_org_owner(db, caller, &scope_org.org.id, &scope_org.org.slug) {
        return r;
    }
    if row.revoked_at.is_some() {
        return Reply::error("Pinned publisher key is already removed", 404);
    }
    let now = auth::now();
    db.run(
        "UPDATE pinned_publisher_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
        vec![int(now), text(pin_id)],
    );
    let actor = actor_principal(caller);
    crate::identity::record_audit(
        db,
        &scope_org.org.id,
        caller.uid,
        &actor,
        "trust.publisher_pin.delete",
        pin_id,
        "allow",
        &format!("key={}", row.publisher_key_id),
    );
    Reply::ok(json!({ "deleted": pin_id, "revoked_at": now }))
}

// ---------------------------------------------------------------------------
// HTTP Route Dispatchers
// ---------------------------------------------------------------------------

pub(crate) async fn read_bounded_body_bytes(
    req: &mut Request,
    max_bytes: usize,
) -> Result<std::result::Result<Vec<u8>, Reply>> {
    if req
        .headers()
        .get("Content-Length")?
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Ok(Err(Reply::error("Request body exceeds size limit", 413)));
    }
    use futures_util::StreamExt;
    let mut out = Vec::new();
    let Ok(mut stream) = req.stream() else {
        return Ok(Ok(Vec::new()));
    };
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return Ok(Err(Reply::error("Request body exceeds size limit", 413)));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Ok(out))
}

fn query_param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_top_route(
    req: &mut Request,
    url: &Url,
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
        // GET /api/cloud/trust/publisher-pins
        (Method::Get, ["trust", "publisher-pins"]) => {
            let scope_org = query_param(url, "scope_org")
                .or_else(|| query_param(url, "scope_org_id"));
            let include_revoked = query_param(url, "include_revoked")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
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
                list_pins_db(db, &caller, scope_org.as_deref(), include_revoked)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/trust/publisher-pins
        (Method::Post, ["trust", "publisher-pins"]) => {
            // Authorize caller BEFORE buffering or deserializing request body.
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
                        if c.sa_principal.is_some()
                            || c.machine_credential()
                            || is_guest_id(c.uid)
                            || c.forced_ro()
                            || c.has_narrow_resource_pin()
                        {
                            Err(Reply::error(
                                "Only signed-in human organization owners may manage publisher keys",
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
            let raw = match read_bounded_body_bytes(req, MAX_PUBLISHER_PIN_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = serde_json::from_slice::<CreatePublisherPinReq>(&raw) else {
                return Ok(Some(Reply::error("Invalid publisher pin request", 400)));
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
                create_pin_db(db, &caller, body)
            })?;
            Ok(Some(reply))
        }
        // DELETE /api/cloud/trust/publisher-pins/:id
        (Method::Delete, ["trust", "publisher-pins", pin_id]) => {
            let pin_id = (*pin_id).to_owned();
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
                delete_pin_db(db, &caller, &pin_id)
            })?;
            Ok(Some(reply))
        }
        _ => Ok(None),
    }
}


#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_org_route(
    req: &mut Request,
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
        // GET /api/cloud/orgs/:org/publisher-keys
        (Method::Get, ["publisher-keys"]) => {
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
                list_publisher_keys_db(db, &caller, &org_slug_owned)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/publisher-keys
        (Method::Post, ["publisher-keys"]) => {
            // Authorize caller + org owner BEFORE buffering or deserializing untrusted wrap JSON.
            let org_pre = org_slug_owned.clone();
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
                    Ok(Some(c)) => match get_org_view_by_slug(db, &org_pre) {
                        Some(org) => require_org_owner(db, &c, &org.org.id, &org.org.slug),
                        None => Err(Reply::error("Organization not found", 404)),
                    },
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            let raw = match read_bounded_body_bytes(req, MAX_PUBLISHER_KEY_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = serde_json::from_slice::<CreatePublisherKeyReq>(&raw) else {
                return Ok(Some(Reply::error("Invalid create publisher key request", 400)));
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
                create_publisher_key_db(db, &caller, &org_slug_owned, body)
            })?;
            Ok(Some(reply))
        }
        // POST /api/cloud/orgs/:org/publisher-keys/:id/rotate
        (Method::Post, ["publisher-keys", key_id, "rotate"]) => {
            let key_id = (*key_id).to_owned();
            // Authorize caller + org owner BEFORE buffering or deserializing untrusted wrap JSON.
            let org_pre = org_slug_owned.clone();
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
                    Ok(Some(c)) => match get_org_view_by_slug(db, &org_pre) {
                        Some(org) => require_org_owner(db, &c, &org.org.id, &org.org.slug),
                        None => Err(Reply::error("Organization not found", 404)),
                    },
                    Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
                    Err(r) => Err(r),
                };
                (res, false)
            })?;
            if let Err(reply) = auth_check {
                return Ok(Some(reply));
            }
            let raw = match read_bounded_body_bytes(req, MAX_PUBLISHER_KEY_REQ_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let Ok(body) = serde_json::from_slice::<RotatePublisherKeyReq>(&raw) else {
                return Ok(Some(Reply::error("Invalid rotate publisher key request", 400)));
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
                rotate_publisher_key_db(db, &caller, &org_slug_owned, &key_id, body)
            })?;
            Ok(Some(reply))
        }
        // DELETE /api/cloud/orgs/:org/publisher-keys/:id
        (Method::Delete, ["publisher-keys", key_id]) => {
            let key_id = (*key_id).to_owned();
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
                revoke_publisher_key_db(db, &caller, &org_slug_owned, &key_id)
            })?;
            Ok(Some(reply))
        }
        _ => Ok(None),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::tenancy::{create_org_db, leave_org_db, remove_member_db, upsert_member_db};
    use crate::test_sql;
    use abi::sysroot::OrgRole;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use os_cloud_iam::tenancy::{CreateOrgReq, UpsertMemberReq, personal_org_slug};

    fn caller(uid: u32, name: &str) -> ApiCaller {
        ApiCaller {
            uid,
            username: name.into(),
            sa_principal: None,
            session_key: None,
            scope: None,
            cred: None,
        }
    }

    fn enroll_user(db: &mut Db, uid: u32, name: &str, seed_byte: u8) -> ([u8; 32], String, String) {
        test_sql::user(db, uid, name);
        let dsa_seed = [seed_byte; 32];
        let kem_seed = [seed_byte.wrapping_add(100); 64];
        let dsa_pk = pqc_auth::ml_dsa_87_public_from_seed(&dsa_seed);
        let kem_pk = pqc_auth::ml_kem_1024_public_from_seed(&kem_seed);
        let kem_kid = pqc_auth::volume_key_id_hex(&kem_pk);
        let dsa_kid = pqc_verify::key_id_hex("ml-dsa-87", &dsa_pk);
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid,
            user_id: format!("u-{name}"),
            key_version: 1,
            kdf_json: None,
            recovery_salt_b64: None,
            auth_pk_b64: None,
            recovery_pk_b64: None,
            ml_kem_1024_pk_b64: Some(URL_SAFE_NO_PAD.encode(&kem_pk)),
            ml_dsa_87_pk_b64: Some(URL_SAFE_NO_PAD.encode(&dsa_pk)),
            pw_wrapped_at_rest: None,
            recovery_wrapped_at_rest: None,
            keyless: false,
            updated_at: auth::now(),
        });
        (dsa_seed, dsa_kid, kem_kid)
    }

    fn fake_dual_pubkeys(tag: u8) -> (String, String, String, String) {
        let dsa_pk = pqc_auth::ml_dsa_87_public_from_seed(&[tag; 32]);
        let slh_pk = [tag.wrapping_add(0x55); pqc_verify::SLH_DSA_SHA2_256S_PUBLIC_KEY_LEN];
        let dsa_kid = pqc_verify::key_id_hex("ml-dsa-87", &dsa_pk);
        let slh_kid = pqc_verify::key_id_hex("slh-dsa-sha2-256s", &slh_pk);
        (
            URL_SAFE_NO_PAD.encode(&dsa_pk),
            URL_SAFE_NO_PAD.encode(slh_pk),
            dsa_kid,
            slh_kid,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_wrap(
        granter_seed: &[u8; 32],
        granter_dsa_kid: &str,
        key_id: &str,
        owner_id: &str,
        key_version: u32,
        dsa_kid: &str,
        slh_kid: &str,
        recipient_kem_kid: &str,
        commit_byte: u8,
        ctx: &[u8],
    ) -> PublisherKeyWrapV1 {
        let kem_ct = [0x11u8; pqc_auth::ML_KEM_1024_CIPHERTEXT_LEN];
        let nonce = [0x22u8; pqc_auth::AES_GCM_NONCE_LEN];
        let wrapped = [0x33u8; PUBLISHER_WRAPPED_BUNDLE_LEN];
        let commit = [commit_byte; pqc_auth::SHA384_LEN];
        let mut wrap = PublisherKeyWrapV1 {
            version: PUBLISHER_WRAP_VERSION,
            alg: PUBLISHER_WRAP_ALG.into(),
            sig_alg: PUBLISHER_WRAP_SIG_ALG.into(),
            publisher_key_id: key_id.into(),
            owner_id: owner_id.into(),
            key_version,
            dsa_kid_hex: dsa_kid.into(),
            slh_kid_hex: slh_kid.into(),
            recipient_kem_kid_hex: recipient_kem_kid.into(),
            granter_dsa_kid_hex: granter_dsa_kid.into(),
            kem_ct_b64: URL_SAFE_NO_PAD.encode(kem_ct),
            nonce_b64: URL_SAFE_NO_PAD.encode(nonce),
            wrapped_bundle_b64: URL_SAFE_NO_PAD.encode(wrapped),
            bundle_commit_b64: URL_SAFE_NO_PAD.encode(commit),
            sig_b64: String::new(),
        };
        let msg = canonical_wrap_signing_message(&wrap, &kem_ct, &nonce, &wrapped, &commit);
        let sig = pqc_auth::sign_ml_dsa_87(granter_seed, &msg, ctx).unwrap();
        wrap.sig_b64 = URL_SAFE_NO_PAD.encode(sig);
        wrap
    }

    #[test]
    fn wrapped_publisher_key_verification_tamper_reject_rotation_required_and_offline_ci() {
        let mut db = Db::test_authority();
        let (_, _, _) = enroll_user(&mut db, 0, "root", 1);
        let (alice_seed, alice_dsa_kid, alice_kem_kid) = enroll_user(&mut db, 201, "alice", 2);
        let (_, _, bob_kem_kid) = enroll_user(&mut db, 202, "bob", 3);
        let (_, _, carol_kem_kid) = enroll_user(&mut db, 203, "carol", 4);

        let root = caller(0, "root");
        let alice = caller(201, "alice");
        let bob = caller(202, "bob");
        let carol = caller(203, "carol");

        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "puborg".into(),
                    display_name: "Pub Org".into(),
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
                "puborg",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Owner,
                },
            )
            .0
            .status,
            200
        );
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "puborg",
                UpsertMemberReq {
                    username: "carol".into(),
                    role: OrgRole::Member,
                },
            )
            .0
            .status,
            200
        );

        let (dsa_b64, slh_b64, dsa_kid, slh_kid) = fake_dual_pubkeys(0x7a);
        let key_id = "pk:puborg:release";
        let w_alice = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:puborg",
            1,
            &dsa_kid,
            &slh_kid,
            &alice_kem_kid,
            0x44,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        let w_bob = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:puborg",
            1,
            &dsa_kid,
            &slh_kid,
            &bob_kem_kid,
            0x44,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );

        // Tamper 1: wrong FIPS 204 context rejected (400).
        let bad_ctx = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:puborg",
            1,
            &dsa_kid,
            &slh_kid,
            &alice_kem_kid,
            0x44,
            b"",
        );
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "puborg",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "release".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh_b64.clone(),
                    dsa_kid_hex: Some(dsa_kid.clone()),
                    slh_kid_hex: Some(slh_kid.clone()),
                    key_version: Some(1),
                    wraps: vec![bad_ctx],
                },
            )
            .status,
            400
        );

        // Tamper 2: flipped byte in signature rejected (400).
        let mut bad_sig = w_alice.clone();
        let mut sig_bytes = URL_SAFE_NO_PAD.decode(&bad_sig.sig_b64).unwrap();
        sig_bytes[0] ^= 0x80;
        bad_sig.sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes);
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "puborg",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "release".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    key_version: None,
                    wraps: vec![bad_sig],
                },
            )
            .status,
            400
        );

        // Tamper 3: non-uniform bundle_commit_b64 across owners rejected (400).
        let w_bob_bad_commit = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:puborg",
            1,
            &dsa_kid,
            &slh_kid,
            &bob_kem_kid,
            0x99,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "puborg",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "release".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    key_version: None,
                    wraps: vec![w_alice.clone(), w_bob_bad_commit],
                },
            )
            .status,
            400
        );

        // Tamper 4: non-owner member Carol as wrap recipient rejected (403).
        let w_carol = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:puborg",
            1,
            &dsa_kid,
            &slh_kid,
            &carol_kem_kid,
            0x44,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "puborg",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "release".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    key_version: None,
                    wraps: vec![w_alice.clone(), w_carol],
                },
            )
            .status,
            403
        );

        // Cross-tenant root (uid == 0) rejected (403).
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &root,
                "puborg",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "release".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh_b64.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    key_version: None,
                    wraps: vec![w_alice.clone()],
                },
            )
            .status,
            403
        );
        assert_eq!(list_publisher_keys_db(&db, &root, "puborg").status, 403);

        // Valid creation for owners Alice + Bob succeeds (201).
        let created = create_publisher_key_db(
            &mut db,
            &alice,
            "puborg",
            CreatePublisherKeyReq {
                publisher_key_id: Some(key_id.into()),
                slug: "release".into(),
                custody_mode: "wrapped".into(),
                ml_dsa_87_pk_b64: dsa_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: slh_b64.clone(),
                dsa_kid_hex: Some(dsa_kid.clone()),
                slh_kid_hex: Some(slh_kid.clone()),
                key_version: Some(1),
                wraps: vec![w_alice.clone(), w_bob],
            },
        );
        assert_eq!(created.status, 201);
        assert_eq!(created.body["publisher_key"]["wrap_count"], json!(2));
        assert_eq!(created.body["publisher_key"]["rotation_required"], json!(false));

        // Non-owner member Carol sees pubkey metadata without `my_wrap` or `owners`.
        let carol_list = list_publisher_keys_db(&db, &carol, "puborg");
        assert_eq!(carol_list.status, 200);
        assert!(carol_list.body.get("owners").is_none());
        assert!(carol_list.body["publisher_keys"][0].get("my_wrap").is_none());

        // Offline CI key: rejects non-empty wraps (400), accepts 0 wraps (201).
        let (ci_dsa, ci_slh, ci_dsa_kid, ci_slh_kid) = fake_dual_pubkeys(0x8b);
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "puborg",
                CreatePublisherKeyReq {
                    publisher_key_id: None,
                    slug: "ci".into(),
                    custody_mode: "offline_ci".into(),
                    ml_dsa_87_pk_b64: ci_dsa.clone(),
                    slh_dsa_sha2_256s_pk_b64: ci_slh.clone(),
                    dsa_kid_hex: Some(ci_dsa_kid.clone()),
                    slh_kid_hex: Some(ci_slh_kid.clone()),
                    key_version: None,
                    wraps: vec![w_alice],
                },
            )
            .status,
            400
        );
        let ci = create_publisher_key_db(
            &mut db,
            &alice,
            "puborg",
            CreatePublisherKeyReq {
                publisher_key_id: None,
                slug: "ci".into(),
                custody_mode: "offline_ci".into(),
                ml_dsa_87_pk_b64: ci_dsa,
                slh_dsa_sha2_256s_pk_b64: ci_slh,
                dsa_kid_hex: Some(ci_dsa_kid),
                slh_kid_hex: Some(ci_slh_kid),
                key_version: None,
                wraps: vec![],
            },
        );
        assert_eq!(ci.status, 201);
        assert_eq!(ci.body["publisher_key"]["wrap_count"], json!(0));

        // Removing owner Bob flags wrapped key `rotation_required = true`, leaves `offline_ci` false!
        assert_eq!(remove_member_db(&mut db, &alice, "puborg", "bob").0.status, 200);
        let after_rm = list_publisher_keys_db(&db, &alice, "puborg");
        let keys = after_rm.body["publisher_keys"].as_array().unwrap();
        let rel = keys.iter().find(|k| k["slug"] == "release").unwrap();
        let ci_row = keys.iter().find(|k| k["slug"] == "ci").unwrap();
        assert_eq!(rel["rotation_required"], json!(true));
        assert_eq!(ci_row["rotation_required"], json!(false));

        // High #16: pure re-wrap with unchanged dual signing pubkeys MUST be rejected (409)
        // when `rotation_required = true`, keeping `rotation_required = true` until BOTH signing
        // keys (`ml_dsa_87` + `slh_dsa_sha2_256s`) are rotated!
        let w_alice_v2_stale = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:puborg",
            2,
            &dsa_kid,
            &slh_kid,
            &alice_kem_kid,
            0x44,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        let stale_rot = rotate_publisher_key_db(
            &mut db,
            &alice,
            "puborg",
            key_id,
            RotatePublisherKeyReq {
                key_version: Some(2),
                ml_dsa_87_pk_b64: None,
                slh_dsa_sha2_256s_pk_b64: None,
                dsa_kid_hex: None,
                slh_kid_hex: None,
                wraps: vec![w_alice_v2_stale],
            },
        );
        assert_eq!(stale_rot.status, 409);

        // Rotating with fresh dual pubkeys (version 2, Alice only) clears `rotation_required`
        // and purges Bob's old wrap.
        let (dsa_b64_v2, slh_b64_v2, dsa_kid_v2, slh_kid_v2) = fake_dual_pubkeys(0x7b);
        let w_alice_v2 = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:puborg",
            2,
            &dsa_kid_v2,
            &slh_kid_v2,
            &alice_kem_kid,
            0x45,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        let rot = rotate_publisher_key_db(
            &mut db,
            &alice,
            "puborg",
            key_id,
            RotatePublisherKeyReq {
                key_version: Some(2),
                ml_dsa_87_pk_b64: Some(dsa_b64_v2),
                slh_dsa_sha2_256s_pk_b64: Some(slh_b64_v2),
                dsa_kid_hex: Some(dsa_kid_v2),
                slh_kid_hex: Some(slh_kid_v2),
                wraps: vec![w_alice_v2],
            },
        );
        assert_eq!(rot.status, 200);
        assert_eq!(rot.body["publisher_key"]["key_version"], json!(2));
        assert_eq!(rot.body["publisher_key"]["rotation_required"], json!(false));
        assert_eq!(rot.body["publisher_key"]["wrap_count"], json!(1));
        assert_eq!(
            db.rows::<Value>(
                "SELECT 1 FROM publisher_key_wraps WHERE publisher_key_id = ? AND recipient_uid = 202",
                vec![text(key_id)],
            )
            .len(),
            0
        );

        // Re-adding Bob as owner and having Bob leave also triggers `rotation_required = true`.
        assert_eq!(
            upsert_member_db(
                &mut db,
                &alice,
                "puborg",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Owner,
                },
            )
            .0
            .status,
            200
        );
        assert_eq!(leave_org_db(&mut db, &bob, "puborg").0.status, 200);
        assert_eq!(
            list_publisher_keys_db(&db, &alice, "puborg").body["publisher_keys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|k| k["slug"] == "release")
                .unwrap()["rotation_required"],
            json!(true)
        );

        // Offline CI rotates with new dual public keys (version 2).
        let (ci_dsa2, ci_slh2, _, _) = fake_dual_pubkeys(0x9c);
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "puborg",
                "pk:puborg:ci",
                RotatePublisherKeyReq {
                    key_version: Some(2),
                    ml_dsa_87_pk_b64: Some(ci_dsa2),
                    slh_dsa_sha2_256s_pk_b64: Some(ci_slh2),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    wraps: vec![],
                },
            )
            .status,
            200
        );

        // Revoking wipes wraps and blocks subsequent rotation.
        assert_eq!(revoke_publisher_key_db(&mut db, &alice, "puborg", key_id).status, 200);
        assert_eq!(revoke_publisher_key_db(&mut db, &alice, "puborg", key_id).status, 409);
        assert!(
            db.rows::<Value>(
                "SELECT 1 FROM publisher_key_wraps WHERE publisher_key_id = ?",
                vec![text(key_id)],
            )
            .is_empty()
        );

        // Personal workspace supports publisher keys (`owner_kind = "personal"`).
        let (p_dsa, p_slh, _, _) = fake_dual_pubkeys(0xaa);
        let p_res = create_publisher_key_db(
            &mut db,
            &alice,
            &personal_org_slug(201),
            CreatePublisherKeyReq {
                publisher_key_id: None,
                slug: "personal-ci".into(),
                custody_mode: "offline_ci".into(),
                ml_dsa_87_pk_b64: p_dsa,
                slh_dsa_sha2_256s_pk_b64: p_slh,
                dsa_kid_hex: None,
                slh_kid_hex: None,
                key_version: None,
                wraps: vec![],
            },
        );
        assert_eq!(p_res.status, 201);
        assert_eq!(p_res.body["publisher_key"]["owner_kind"], json!("personal"));

        // Independent `pinned_publisher_keys` trust store (no catalog dependency!).
        let (ext_dsa, ext_slh, ext_dsa_kid, ext_slh_kid) = fake_dual_pubkeys(0xbc);
        let pin = create_pin_db(
            &mut db,
            &alice,
            CreatePublisherPinReq {
                scope_org_id: None,
                scope_org: None,
                subject_org_id: "org:external-vendor".into(),
                publisher_key_id: "pk:external-vendor:official".into(),
                label: "Vendor Official".into(),
                ml_dsa_87_pk_b64: ext_dsa.clone(),
                slh_dsa_sha2_256s_pk_b64: ext_slh.clone(),
                dsa_kid_hex: Some(ext_dsa_kid),
                slh_kid_hex: Some(ext_slh_kid),
            },
        );
        assert_eq!(pin.status, 201);
        let pin_id = pin.body["pin"]["id"].as_str().unwrap().to_owned();
        assert_eq!(pin.body["pin"]["scope_org_id"], json!("org:personal-201"));
        // Duplicate active pin rejected (409).
        assert_eq!(
            create_pin_db(
                &mut db,
                &alice,
                CreatePublisherPinReq {
                    scope_org_id: None,
                    scope_org: None,
                    subject_org_id: "org:external-vendor".into(),
                    publisher_key_id: "pk:external-vendor:official".into(),
                    label: "Dup".into(),
                    ml_dsa_87_pk_b64: ext_dsa,
                    slh_dsa_sha2_256s_pk_b64: ext_slh,
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                },
            )
            .status,
            409
        );
        // Root (uid == 0) cannot read or delete Alice's personal trust pins (403).
        assert_eq!(
            list_pins_db(&db, &root, Some("org:personal-201"), false).status,
            403
        );
        assert_eq!(delete_pin_db(&mut db, &root, &pin_id).status, 403);
        assert_eq!(delete_pin_db(&mut db, &alice, &pin_id).status, 200);
        assert!(
            list_pins_db(&db, &alice, None, false).body["pins"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            list_pins_db(&db, &alice, None, true).body["pins"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn cross_crate_pqc_auth_publisher_key_wrap_roundtrip_and_tamper_reject() {
        let mut db = Db::test_authority();
        let (alice_dsa_seed, alice_dsa_kid, _) = enroll_user(&mut db, 301, "alice", 11);
        let (_, _, _) = enroll_user(&mut db, 302, "bob", 12);
        let alice_kem_seed = [11u8.wrapping_add(100); 64];
        let bob_kem_seed = [12u8.wrapping_add(100); 64];
        let alice_kem_pk = pqc_auth::ml_kem_1024_public_from_seed(&alice_kem_seed);
        let bob_kem_pk = pqc_auth::ml_kem_1024_public_from_seed(&bob_kem_seed);
        let alice_dsa_pk = pqc_auth::ml_dsa_87_public_from_seed(&alice_dsa_seed);

        let alice = caller(301, "alice");
        let bob = caller(302, "bob");
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "xorg".into(),
                    display_name: "Cross Crate Org".into(),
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
                "xorg",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Owner,
                },
            )
            .0
            .status,
            200
        );

        // Generate a real 128-byte dual ML-DSA-87 + SLH-DSA-SHA2-256s bundle via `pqc_auth`.
        let bundle = pqc_auth::publisher_key::PublisherKeyBundle {
            ml_dsa_87_seed: [0x41; 32],
            slh_dsa_sk_seed: [0x42; 32],
            slh_dsa_sk_prf: [0x43; 32],
            slh_dsa_pk_seed: [0x44; 32],
        };
        let pubkeys = bundle.public_keys();
        assert_eq!(
            pubkeys.dsa_kid_hex,
            pqc_verify::key_id_hex("ml-dsa-87", &pubkeys.ml_dsa_87_pk)
        );
        assert_eq!(
            pubkeys.slh_kid_hex,
            pqc_verify::key_id_hex("slh-dsa-sha2-256s", &pubkeys.slh_dsa_sha2_256s_pk)
        );
        let key_id = "pk:xorg:prod";
        let owner_id = "org:xorg";
        let raw_alice = pqc_auth::publisher_key::wrap_publisher_key_v1(
            key_id,
            owner_id,
            1,
            &bundle,
            &alice_kem_pk,
            &alice_dsa_seed,
        )
        .expect("wrap for alice");
        let raw_bob = pqc_auth::publisher_key::wrap_publisher_key_v1(
            key_id,
            owner_id,
            1,
            &bundle,
            &bob_kem_pk,
            &alice_dsa_seed,
        )
        .expect("wrap for bob");
        assert_eq!(raw_alice.granter_dsa_kid_hex, alice_dsa_kid);
        assert_eq!(raw_alice.bundle_commit_b64, raw_bob.bundle_commit_b64);

        // Round-trip over serde JSON into the Worker's strict `#[serde(deny_unknown_fields)]` type.
        let w_alice: PublisherKeyWrapV1 =
            serde_json::from_str(&serde_json::to_string(&raw_alice).unwrap()).unwrap();
        let w_bob: PublisherKeyWrapV1 =
            serde_json::from_str(&serde_json::to_string(&raw_bob).unwrap()).unwrap();
        let dsa_b64 = URL_SAFE_NO_PAD.encode(&pubkeys.ml_dsa_87_pk);
        let slh_b64 = URL_SAFE_NO_PAD.encode(&pubkeys.slh_dsa_sha2_256s_pk);

        // Tampered ciphertext, nonce, wrapped bundle, commit, or signature must all be rejected.
        for mutate in [
            |w: &mut PublisherKeyWrapV1| {
                let mut b = URL_SAFE_NO_PAD.decode(&w.kem_ct_b64).unwrap();
                b[0] ^= 0x01;
                w.kem_ct_b64 = URL_SAFE_NO_PAD.encode(b);
            },
            |w: &mut PublisherKeyWrapV1| {
                let mut b = URL_SAFE_NO_PAD.decode(&w.wrapped_bundle_b64).unwrap();
                b[0] ^= 0x02;
                w.wrapped_bundle_b64 = URL_SAFE_NO_PAD.encode(b);
            },
            |w: &mut PublisherKeyWrapV1| {
                let mut b = URL_SAFE_NO_PAD.decode(&w.bundle_commit_b64).unwrap();
                b[0] ^= 0x04;
                w.bundle_commit_b64 = URL_SAFE_NO_PAD.encode(b);
            },
            |w: &mut PublisherKeyWrapV1| {
                let mut b = URL_SAFE_NO_PAD.decode(&w.sig_b64).unwrap();
                b[0] ^= 0x08;
                w.sig_b64 = URL_SAFE_NO_PAD.encode(b);
            },
            |w: &mut PublisherKeyWrapV1| {
                w.key_version = 2;
            },
        ] {
            let mut tampered = w_alice.clone();
            mutate(&mut tampered);
            let res = create_publisher_key_db(
                &mut db,
                &alice,
                "xorg",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "prod".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa_b64.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh_b64.clone(),
                    dsa_kid_hex: Some(pubkeys.dsa_kid_hex.clone()),
                    slh_kid_hex: Some(pubkeys.slh_kid_hex.clone()),
                    key_version: Some(1),
                    wraps: vec![tampered],
                },
            );
            assert_eq!(res.status, 400, "tampered wrap must fail: {:?}", res.body);
        }

        // Valid cross-crate dual-owner batch is accepted by Worker verification.
        let created = create_publisher_key_db(
            &mut db,
            &alice,
            "xorg",
            CreatePublisherKeyReq {
                publisher_key_id: Some(key_id.into()),
                slug: "prod".into(),
                custody_mode: "wrapped".into(),
                ml_dsa_87_pk_b64: dsa_b64,
                slh_dsa_sha2_256s_pk_b64: slh_b64,
                dsa_kid_hex: Some(pubkeys.dsa_kid_hex.clone()),
                slh_kid_hex: Some(pubkeys.slh_kid_hex.clone()),
                key_version: Some(1),
                wraps: vec![w_alice, w_bob],
            },
        );
        assert_eq!(created.status, 201, "valid batch failed: {:?}", created.body);

        // Bob fetches his stored wrap from the server and unwraps the exact 128-byte dual bundle.
        let listed = list_publisher_keys_db(&db, &bob, "xorg");
        assert_eq!(listed.status, 200);
        let stored_bob: pqc_auth::publisher_key::PublisherKeyWrapV1 = serde_json::from_value(
            listed.body["publisher_keys"][0]["my_wrap"].clone(),
        )
        .expect("bob my_wrap deserializes into pqc_auth::PublisherKeyWrapV1");
        let unwrapped = pqc_auth::publisher_key::unwrap_publisher_key_v1(
            &stored_bob,
            key_id,
            owner_id,
            1,
            &bob_kem_seed,
            &bob_kem_pk,
            &alice_dsa_pk,
        )
        .expect("bob unwraps real dual bundle");
        assert_eq!(unwrapped.ml_dsa_87_seed, bundle.ml_dsa_87_seed);
        assert_eq!(unwrapped.slh_dsa_sk_seed, bundle.slh_dsa_sk_seed);
        assert_eq!(unwrapped.slh_dsa_sk_prf, bundle.slh_dsa_sk_prf);
        assert_eq!(unwrapped.slh_dsa_pk_seed, bundle.slh_dsa_pk_seed);
    }

    #[test]
    fn phase2_publisher_keys_strict_owner_set_scoping_single_alg_and_rewrap_rules() {
        let mut db = Db::test_authority();
        let (alice_seed, alice_dsa_kid, alice_kem_kid) = enroll_user(&mut db, 401, "alice", 21);
        let (_, _, bob_kem_kid) = enroll_user(&mut db, 402, "bob", 22);
        let alice = caller(401, "alice");
        let bob = caller(402, "bob");
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "orga".into(),
                    display_name: "Org A".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        assert_eq!(
            create_org_db(
                &mut db,
                &bob,
                CreateOrgReq {
                    slug: "orgb".into(),
                    display_name: "Org B".into(),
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
                "orga",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Owner,
                },
            )
            .0
            .status,
            200
        );

        let (dsa1, slh1, dsa_kid1, slh_kid1) = fake_dual_pubkeys(0x31);
        // Medium #17: cross-org canonical `pk:orgb:...` prefix squatting MUST fail 403!
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                CreatePublisherKeyReq {
                    publisher_key_id: Some("pk:orgb:release".into()),
                    slug: "rel".into(),
                    custody_mode: "offline_ci".into(),
                    ml_dsa_87_pk_b64: dsa1.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh1.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    key_version: Some(1),
                    wraps: vec![],
                },
            )
            .status,
            403
        );

        // Medium #17: non-`pk:` custom ID uniqueness is scoped to `owner_id` (both orgs may use `pk-shared`).
        let (dsa_b, slh_b, _, _) = fake_dual_pubkeys(0x32);
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                CreatePublisherKeyReq {
                    publisher_key_id: Some("pk-shared".into()),
                    slug: "ci-shared".into(),
                    custody_mode: "offline_ci".into(),
                    ml_dsa_87_pk_b64: dsa1.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh1.clone(),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    key_version: Some(1),
                    wraps: vec![],
                },
            )
            .status,
            201
        );
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &bob,
                "orgb",
                CreatePublisherKeyReq {
                    publisher_key_id: Some("pk-shared".into()),
                    slug: "ci-shared".into(),
                    custody_mode: "offline_ci".into(),
                    ml_dsa_87_pk_b64: dsa_b,
                    slh_dsa_sha2_256s_pk_b64: slh_b,
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    key_version: Some(1),
                    wraps: vec![],
                },
            )
            .status,
            201
        );

        // Medium #16: offline_ci rotate requires explicit monotonic `key_version` AND both algorithms changed!
        let (dsa2, slh2, _, _) = fake_dual_pubkeys(0x33);
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                "pk-shared",
                RotatePublisherKeyReq {
                    key_version: None,
                    ml_dsa_87_pk_b64: Some(dsa2.clone()),
                    slh_dsa_sha2_256s_pk_b64: Some(slh2.clone()),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    wraps: vec![],
                },
            )
            .status,
            400
        );
        // Single-algorithm change (only DSA rotated, SLH unchanged) rejected 400!
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                "pk-shared",
                RotatePublisherKeyReq {
                    key_version: Some(2),
                    ml_dsa_87_pk_b64: Some(dsa2.clone()),
                    slh_dsa_sha2_256s_pk_b64: Some(slh1.clone()),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    wraps: vec![],
                },
            )
            .status,
            400
        );
        // Dual change with key_version=2 succeeds; delayed replay with key_version=2 fails 409!
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                "pk-shared",
                RotatePublisherKeyReq {
                    key_version: Some(2),
                    ml_dsa_87_pk_b64: Some(dsa2),
                    slh_dsa_sha2_256s_pk_b64: Some(slh2),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    wraps: vec![],
                },
            )
            .status,
            200
        );
        let (dsa3, slh3, dsa_kid3, slh_kid3) = fake_dual_pubkeys(0x34);
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                "pk-shared",
                RotatePublisherKeyReq {
                    key_version: Some(2),
                    ml_dsa_87_pk_b64: Some(dsa3.clone()),
                    slh_dsa_sha2_256s_pk_b64: Some(slh3.clone()),
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    wraps: vec![],
                },
            )
            .status,
            409
        );

        // Medium #15: wrapped create/rotate MUST cover the exact full active unlocked owner set.
        let key_id = "pk:orga:wrapped";
        let w_alice_1 = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:orga",
            1,
            &dsa_kid3,
            &slh_kid3,
            &alice_kem_kid,
            0x51,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        let w_bob_1 = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:orga",
            1,
            &dsa_kid3,
            &slh_kid3,
            &bob_kem_kid,
            0x51,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        // Omitting Bob fails 409!
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "wrapped".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa3.clone(),
                    slh_dsa_sha2_256s_pk_b64: slh3.clone(),
                    dsa_kid_hex: Some(dsa_kid3.clone()),
                    slh_kid_hex: Some(slh_kid3.clone()),
                    key_version: Some(1),
                    wraps: vec![w_alice_1.clone()],
                },
            )
            .status,
            409
        );
        // Full owner set succeeds 201!
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                CreatePublisherKeyReq {
                    publisher_key_id: Some(key_id.into()),
                    slug: "wrapped".into(),
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa3,
                    slh_dsa_sha2_256s_pk_b64: slh3,
                    dsa_kid_hex: Some(dsa_kid3.clone()),
                    slh_kid_hex: Some(slh_kid3.clone()),
                    key_version: Some(1),
                    wraps: vec![w_alice_1, w_bob_1],
                },
            )
            .status,
            201
        );
        // Pure re-wrap when `rotation_required == 0` succeeds with full owner set, fails 409 if Bob omitted.
        let w_alice_2 = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:orga",
            2,
            &dsa_kid3,
            &slh_kid3,
            &alice_kem_kid,
            0x51,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        let w_bob_2 = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:orga",
            2,
            &dsa_kid3,
            &slh_kid3,
            &bob_kem_kid,
            0x51,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                key_id,
                RotatePublisherKeyReq {
                    key_version: Some(2),
                    ml_dsa_87_pk_b64: None,
                    slh_dsa_sha2_256s_pk_b64: None,
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    wraps: vec![w_alice_2.clone()],
                },
            )
            .status,
            409
        );
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "orga",
                key_id,
                RotatePublisherKeyReq {
                    key_version: Some(2),
                    ml_dsa_87_pk_b64: None,
                    slh_dsa_sha2_256s_pk_b64: None,
                    dsa_kid_hex: None,
                    slh_kid_hex: None,
                    wraps: vec![w_alice_2, w_bob_2],
                },
            )
            .status,
            200
        );

        // `list_publisher_keys_db` includes authoritative `granters` with Alice's ML-DSA-87 key.
        let listed = list_publisher_keys_db(&db, &bob, "orga");
        assert_eq!(listed.status, 200);
        let granters = listed.body["granters"].as_array().unwrap();
        assert!(
            granters
                .iter()
                .any(|g| g["dsa_kid_hex"].as_str() == Some(alice_dsa_kid.as_str()))
        );
        let _ = (dsa_kid1, slh_kid1);
    }

    #[test]
    fn r3_h15_h5_h6_h7_low1_publisher_key_closures() {
        let mut db = Db::test_authority();
        let (root_seed, root_dsa_kid, root_kem_kid) = enroll_user(&mut db, 0, "root", 41);
        let (alice_seed, alice_dsa_kid, alice_kem_kid) = enroll_user(&mut db, 901, "alice", 42);
        let (_, _, _bob_kem_kid) = enroll_user(&mut db, 902, "bob", 43);
        let alice = caller(901, "alice");
        let bob = caller(902, "bob");
        assert_eq!(
            create_org_db(
                &mut db,
                &alice,
                CreateOrgReq {
                    slug: "pkorg".into(),
                    display_name: "PK Org".into(),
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
                "pkorg",
                UpsertMemberReq {
                    username: "bob".into(),
                    role: OrgRole::Admin,
                }
            )
            .0
            .status,
            200
        );
        // Grant Bob a custom role carrying `org.owners.manage` WITHOUT `org_members.role == 'owner'` (H6).
        db.run(
            "INSERT INTO iam_custom_roles(id, org_id, slug, title, description, permissions_json, created_by, created_at) \
             VALUES('role:pkorg:fakeowner', 'org:pkorg', 'fakeowner', 'FakeOwner', '', '[\"org.get\",\"org.owners.manage\"]', 901, 1)",
            vec![],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, principal, role, created_by, created_at) \
             VALUES('bind-bob-fakeowner', 'org:pkorg', 'org:pkorg', 'user:bob', 'role:pkorg:fakeowner', 901, 1)",
            vec![],
        );
        let (dsa1_b64, slh1_b64, dsa1_kid, slh1_kid) = fake_dual_pubkeys(71);
        let key_id = "pk:pkorg:release";
        let w_alice_1 = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            key_id,
            "org:pkorg",
            1,
            &dsa1_kid,
            &slh1_kid,
            &alice_kem_kid,
            0x01,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        // Delegated non-owner Bob is REJECTED (403) on create!
        let bob_create = create_publisher_key_db(
            &mut db,
            &bob,
            "pkorg",
            CreatePublisherKeyReq {
                slug: "release".into(),
                publisher_key_id: Some(key_id.into()),
                key_version: None,
                custody_mode: "wrapped".into(),
                ml_dsa_87_pk_b64: dsa1_b64.clone(),
                slh_dsa_sha2_256s_pk_b64: slh1_b64.clone(),
                dsa_kid_hex: Some(dsa1_kid.clone()),
                slh_kid_hex: Some(slh1_kid.clone()),
                wraps: vec![w_alice_1.clone()],
            },
        );
        assert_eq!(bob_create.status, 403);

        // Real Owner Alice creates `pk:pkorg:release`.
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &alice,
                "pkorg",
                CreatePublisherKeyReq {
                    slug: "release".into(),
                    publisher_key_id: Some(key_id.into()),
                    key_version: None,
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: dsa1_b64,
                    slh_dsa_sha2_256s_pk_b64: slh1_b64,
                    dsa_kid_hex: Some(dsa1_kid.clone()),
                    slh_kid_hex: Some(slh1_kid.clone()),
                    wraps: vec![w_alice_1],
                },
            )
            .status,
            201
        );
        // Delegated non-owner Bob does NOT receive owner custody `owners`/`granters` on list,
        // and cannot rotate or revoke!
        let bob_list = list_publisher_keys_db(&db, &bob, "pkorg");
        assert_eq!(bob_list.status, 200);
        assert!(bob_list.body.get("owners").is_none());
        assert_eq!(
            revoke_publisher_key_db(&mut db, &bob, "pkorg", key_id).status,
            403
        );

        // R2-1 / H15: Percent-encoded canonical `pk%3Apkorg%3Arelease` decodes cleanly for rotate & delete;
        // double-encoded `pk%253Apkorg%253Arelease` returns 400; `%2F`/`%00` rejected at decode boundary.
        let rotate_segs = crate::tenancy::decode_cloud_path_segments(
            "/api/cloud/orgs/pkorg/publisher-keys/pk%3Apkorg%3Arelease/rotate",
        )
        .expect("decode %3A rotate path");
        assert_eq!(rotate_segs[3], "pk:pkorg:release");
        let (dsa2_b64, slh2_b64, dsa2_kid, slh2_kid) = fake_dual_pubkeys(72);
        let w_alice_2 = sign_wrap(
            &alice_seed,
            &alice_dsa_kid,
            &rotate_segs[3],
            "org:pkorg",
            2,
            &dsa2_kid,
            &slh2_kid,
            &alice_kem_kid,
            0x02,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        assert_eq!(
            rotate_publisher_key_db(
                &mut db,
                &alice,
                "pkorg",
                &rotate_segs[3],
                RotatePublisherKeyReq {
                    key_version: Some(2),
                    ml_dsa_87_pk_b64: Some(dsa2_b64),
                    slh_dsa_sha2_256s_pk_b64: Some(slh2_b64),
                    dsa_kid_hex: Some(dsa2_kid.clone()),
                    slh_kid_hex: Some(slh2_kid.clone()),
                    wraps: vec![w_alice_2.clone()],
                },
            )
            .status,
            200
        );
        let dbl_segs = crate::tenancy::decode_cloud_path_segments(
            "/api/cloud/orgs/pkorg/publisher-keys/pk%253Apkorg%253Arelease",
        )
        .expect("single-pass decode leaves %3A");
        assert_eq!(
            revoke_publisher_key_db(&mut db, &alice, "pkorg", &dbl_segs[3]).status,
            400
        );
        assert_eq!(
            crate::tenancy::decode_cloud_path_segments(
                "/api/cloud/orgs/pkorg/publisher-keys/pk%2Fbad"
            )
            .unwrap_err()
            .status,
            400
        );
        assert_eq!(
            crate::tenancy::decode_cloud_path_segments(
                "/api/cloud/orgs/pkorg/publisher-keys/pk%00bad"
            )
            .unwrap_err()
            .status,
            400
        );

        // H6: Explicit IAM deny on `org.owners.manage` hides key from `list_rotation_publisher_keys`
        // and blocks `validate_publisher_key_rewraps` with 403!
        let alice_dsa_pk: [u8; pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN] =
            pqc_auth::ml_dsa_87_public_from_seed(&alice_seed)
                .try_into()
                .expect("ml-dsa-87 pk len");
        assert_eq!(
            list_rotation_publisher_keys(&db, 901, &alice_kem_kid, None).len(),
            1
        );
        let deny_rules = json!([{
            "denied_principals": ["user:alice"],
            "exception_principals": [],
            "denied_permissions": ["org.owners.manage"],
            "condition": null
        }])
        .to_string();
        db.run(
            "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
             VALUES('deny-alice-owner', 'org:pkorg', 'org:pkorg', 'Deny alice owner', ?, 901, 1)",
            vec![text(&deny_rules)],
        );
        assert!(list_rotation_publisher_keys(&db, 901, &alice_kem_kid, None).is_empty());
        let deny_rewrap = validate_publisher_key_rewraps(
            &db,
            901,
            None,
            std::slice::from_ref(&alice_kem_kid),
            &"b".repeat(96),
            &[(alice_dsa_kid.clone(), alice_dsa_pk)],
            &[PublisherKeyRewrapItem {
                owner_id: Some("org:pkorg".into()),
                publisher_key_id: key_id.into(),
                key_version: 2,
                new_key_version: 3,
                wraps: vec![w_alice_2.clone()],
            }],
        );
        assert_eq!(deny_rewrap.err().unwrap().status, 403);
        db.run("DELETE FROM iam_deny_policies WHERE id = 'deny-alice-owner'", vec![]);

        // H14: Explicit blank `owner_id` fails closed with 400 rather than falling back to wrap JSON.
        let blank_owner = validate_publisher_key_rewraps(
            &db,
            901,
            None,
            std::slice::from_ref(&alice_kem_kid),
            &"b".repeat(96),
            &[(alice_dsa_kid.clone(), alice_dsa_pk)],
            &[PublisherKeyRewrapItem {
                owner_id: Some("   ".into()),
                publisher_key_id: key_id.into(),
                key_version: 2,
                new_key_version: 3,
                wraps: vec![w_alice_2.clone()],
            }],
        );
        assert_eq!(blank_owner.err().unwrap().status, 400);

        // H7: Total wrap cap (MAX_PUBLISHER_REWRAP_TOTAL_WRAPS = 512) rejects inflated batches with 400.
        let oversized_items: Vec<PublisherKeyRewrapItem> = (0..3)
            .map(|i| PublisherKeyRewrapItem {
                owner_id: Some("org:pkorg".into()),
                publisher_key_id: format!("pk:pkorg:k{i}"),
                key_version: 1,
                new_key_version: 2,
                wraps: vec![w_alice_2.clone(); 200],
            })
            .collect();
        let cap_err = validate_publisher_key_rewraps(
            &db,
            901,
            None,
            std::slice::from_ref(&alice_kem_kid),
            &"c".repeat(96),
            &[(alice_dsa_kid.clone(), alice_dsa_pk)],
            &oversized_items,
        )
        .err()
        .expect("600 total wraps must exceed 512 cap");
        assert_eq!(cap_err.status, 400);

        // H5: Temporarily locked sole owner STILL retains prior key (`has_pending_publisher_key_wraps == true`).
        let mut alice_u = db.user("alice").unwrap();
        alice_u.locked = true;
        db.set_user("alice", &alice_u);
        assert!(has_pending_publisher_key_wraps(&db, 901, &alice_kem_kid));
        alice_u.locked = false;
        db.set_user("alice", &alice_u);

        // H5 + H6: `uid == 0` under `break_glass_disabled`:
        //  - With NO org OIDC binding in `org:rootorg`, `has_pending_publisher_key_wraps` is STILL true!
        //  - With persisted org OIDC binding, global PQC session is excluded from
        //    `list_rotation_publisher_keys` and rejected (403) by `validate_publisher_key_rewraps`,
        //    while an org OIDC session sees the key!
        let root_caller = caller(0, "root");
        assert_eq!(
            create_org_db(
                &mut db,
                &root_caller,
                CreateOrgReq {
                    slug: "rootorg".into(),
                    display_name: "Root Org".into(),
                },
                Some(16),
            )
            .status,
            201
        );
        let (rdsa_b64, rslh_b64, rdsa_kid, rslh_kid) = fake_dual_pubkeys(73);
        let root_key_id = "pk:rootorg:main";
        let w_root = sign_wrap(
            &root_seed,
            &root_dsa_kid,
            root_key_id,
            "org:rootorg",
            1,
            &rdsa_kid,
            &rslh_kid,
            &root_kem_kid,
            0x03,
            PUBLISHER_WRAP_SIG_DOMAIN.as_bytes(),
        );
        assert_eq!(
            create_publisher_key_db(
                &mut db,
                &root_caller,
                "rootorg",
                CreatePublisherKeyReq {
                    slug: "main".into(),
                    publisher_key_id: Some(root_key_id.into()),
                    key_version: None,
                    custody_mode: "wrapped".into(),
                    ml_dsa_87_pk_b64: rdsa_b64,
                    slh_dsa_sha2_256s_pk_b64: rslh_b64,
                    dsa_kid_hex: Some(rdsa_kid),
                    slh_kid_hex: Some(rslh_kid),
                    wraps: vec![w_root.clone()],
                }
            )
            .status,
            201
        );
        db.run(
            "INSERT OR REPLACE INTO cloud_config(k, v) VALUES('break_glass_disabled', '1')",
            vec![],
        );
        // No OIDC binding in rootorg -> prior key MUST STILL be retained (H5)!
        assert!(has_pending_publisher_key_wraps(&db, 0, &root_kem_kid));
        // Add enabled OIDC binding + test global PQC session vs org OIDC session (H6).
        db.run(
            "INSERT INTO org_oidc_providers(id, org_id, slug, display_name, issuer, client_id, audience, jwks_url, enabled, created_by, created_at) \
             VALUES('prov-rootorg', 'org:rootorg', 'sso', 'SSO', 'https://sso.example', 'cid', 'aud', 'https://sso.example/jwks', 1, 0, 1)",
            vec![],
        );
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('lnk-r', 0, 'prov-rootorg', 'https://sso.example', 'sub-r', 1)",
            vec![],
        );
        let (_, global_tok) = auth::issue(&mut db, None, 0);
        let global_sk = auth::token_hash(&global_tok);
        let (_, oidc_tok) = auth::issue(&mut db, None, 0);
        let oidc_sk = auth::token_hash(&oidc_tok);
        db.run(
            "INSERT INTO session_auth_meta(session_key, auth_method, provider, org_id, created_at) \
             VALUES(?, 'oidc', 'prov-rootorg', 'org:rootorg', 1)",
            vec![text(&oidc_sk)],
        );
        assert!(
            list_rotation_publisher_keys(&db, 0, &root_kem_kid, Some(&global_sk)).is_empty(),
            "global PQC session must NOT see rootorg publisher key under break_glass_disabled"
        );
        let root_dsa_pk: [u8; pqc_verify::ML_DSA_87_PUBLIC_KEY_LEN] =
            pqc_auth::ml_dsa_87_public_from_seed(&root_seed)
                .try_into()
                .expect("ml-dsa-87 pk len");
        assert_eq!(
            validate_publisher_key_rewraps(
                &db,
                0,
                Some(&global_sk),
                std::slice::from_ref(&root_kem_kid),
                &"d".repeat(96),
                &[(root_dsa_kid, root_dsa_pk)],
                &[PublisherKeyRewrapItem {
                    owner_id: Some("org:rootorg".into()),
                    publisher_key_id: root_key_id.into(),
                    key_version: 1,
                    new_key_version: 2,
                    wraps: vec![w_root],
                }],
            )
            .err()
            .unwrap()
            .status,
            403
        );
        assert_eq!(
            list_rotation_publisher_keys(&db, 0, &root_kem_kid, Some(&oidc_sk)).len(),
            1
        );

        // Low #1: Missing active KEM must NOT treat stored wrap as current (`my_wrap: null, my_wrap_stale: true`).
        db.run("UPDATE user_pqc_keys SET ml_kem_1024_pk_b64 = NULL WHERE uid = 901", vec![]);
        let listed_no_kem = list_publisher_keys_db(&db, &alice, "pkorg");
        assert_eq!(listed_no_kem.status, 200);
        assert!(listed_no_kem.body["publisher_keys"][0]["my_wrap"].is_null());
        assert_eq!(
            listed_no_kem.body["publisher_keys"][0]["my_wrap_stale"],
            json!(true)
        );

        // H5: Malformed `wrap_json` fails closed inside `list_pending_publisher_key_wrap_ids`.
        db.run(
            "UPDATE publisher_key_wraps SET wrap_json = '{corrupt' WHERE owner_id = 'org:pkorg' AND publisher_key_id = ?",
            vec![text(key_id)],
        );
        assert_eq!(
            list_pending_publisher_key_wrap_ids(&db, 901, &"0".repeat(96)),
            vec![key_id.to_owned()]
        );

        // R2-1 / H15: Percent-encoded DELETE `pk%3Apkorg%3Arelease` revokes cleanly and clears pending wraps!
        let del_segs = crate::tenancy::decode_cloud_path_segments(
            "/api/cloud/orgs/pkorg/publisher-keys/pk%3Apkorg%3Arelease",
        )
        .expect("decode %3A delete path");
        assert_eq!(
            revoke_publisher_key_db(&mut db, &alice, "pkorg", &del_segs[3]).status,
            200
        );
        assert!(!has_pending_publisher_key_wraps(&db, 901, &alice_kem_kid));
    }
}
