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
        ApiCaller, active_owner_uids, get_org_view_by_id, get_org_view_by_slug, resolve_api_caller,
        user_active_pqc_key,
    },
};
use abi::sysroot::valid_slug;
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

/// Idempotent SQLite tables for dual publisher keys, owner wraps, and independent trust pins
/// (preserves `SCHEMA_VERSION = "11"`).
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS publisher_keys(\
        id TEXT PRIMARY KEY, \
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
        UNIQUE(owner_id, slug)\
    )",
    "CREATE INDEX IF NOT EXISTS publisher_keys_owner ON publisher_keys(owner_id, status)",
    "CREATE TABLE IF NOT EXISTS publisher_key_wraps(\
        publisher_key_id TEXT NOT NULL, \
        key_version INTEGER NOT NULL, \
        recipient_uid INTEGER NOT NULL, \
        recipient_kem_kid_hex TEXT NOT NULL, \
        granter_dsa_kid_hex TEXT NOT NULL, \
        wrap_json TEXT NOT NULL, \
        created_at INTEGER NOT NULL, \
        PRIMARY KEY(publisher_key_id, key_version, recipient_kem_kid_hex)\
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
            }));
        }
    }
    out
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
    Ok(verified)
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

fn hydrate_pub_key(db: &Db, row: PubKeyRow, caller: &ApiCaller, is_owner: bool) -> Value {
    let wraps = db.rows::<WrapRow>(
        "SELECT recipient_uid, recipient_kem_kid_hex, wrap_json \
         FROM publisher_key_wraps WHERE publisher_key_id = ? AND key_version = ? \
         ORDER BY recipient_uid",
        vec![text(&row.id), int(row.key_version)],
    );
    let wrap_count = wraps.len();
    let recipient_uids: Vec<u32> = wraps.iter().map(|w| w.recipient_uid).collect();
    let my_wrap: Option<Value> = if is_owner && caller.sa_principal.is_none() {
        let caller_kem = user_active_pqc_key(db, caller.uid).map(|k| k.kem_kid_hex);
        wraps
            .iter()
            .find(|w| {
                w.recipient_uid == caller.uid
                    && caller_kem
                        .as_deref()
                        .is_none_or(|ck| ck == w.recipient_kem_kid_hex)
            })
            .or_else(|| wraps.iter().find(|w| w.recipient_uid == caller.uid))
            .and_then(|w| serde_json::from_str::<Value>(&w.wrap_json).ok())
    } else {
        None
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
    if let Some(w) = my_wrap
        && let Some(m) = obj.as_object_mut()
    {
        m.insert("my_wrap".into(), w);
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
    if !caller.allows_org(db, org_id) || caller.forced_ro() {
        return Err(Reply::error("Permission denied", 403));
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
    let keys: Vec<Value> = rows
        .into_iter()
        .map(|r| hydrate_pub_key(db, r, caller, is_owner))
        .collect();
    if is_owner {
        Reply::ok(json!({
            "publisher_keys": keys,
            "owners": active_owner_recipients_json(db, &org.org.id),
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
             WHERE id = ? OR (owner_id = ? AND slug = ?) OR dsa_kid_hex = ? OR slh_kid_hex = ?",
            vec![
                text(&key_id),
                text(&org.org.id),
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
                publisher_key_id, key_version, recipient_uid, recipient_kem_kid_hex, \
                granter_dsa_kid_hex, wrap_json, created_at\
             ) VALUES(?, ?, ?, ?, ?, ?, ?)",
            vec![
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
             FROM publisher_keys WHERE id = ?",
            vec![text(&key_id)],
        )
        .pop();
    let Some(row) = row else {
        return Reply::error("Failed to persist publisher key", 500);
    };
    let mut reply = Reply::ok(json!({ "publisher_key": hydrate_pub_key(db, row, caller, true) }));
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
    if let Some(asked_ver) = body.key_version
        && asked_ver != next_version
    {
        return Reply::error(
            &format!("key_version must equal next version ({next_version})"),
            409,
        );
    }
    let (next_dsa_pk_b64, next_slh_pk_b64, next_dsa_kid, next_slh_kid, replaced_pubkeys) =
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
                let same = dsa_kid == existing.dsa_kid_hex && slh_kid == existing.slh_kid_hex;
                if !same {
                    let clash = !db
                        .rows::<Value>(
                            "SELECT 1 FROM publisher_keys \
                             WHERE id != ? AND (dsa_kid_hex = ? OR slh_kid_hex = ?)",
                            vec![text(key_id), text(&dsa_kid), text(&slh_kid)],
                        )
                        .is_empty();
                    if clash {
                        return Reply::error(
                            "Replacement publisher public key is already registered",
                            409,
                        );
                    }
                }
                (dsa_b64.clone(), slh_b64.clone(), dsa_kid, slh_kid, !same)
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
        if !replaced_pubkeys {
            return Reply::error(
                "offline_ci rotation must supply fresh dual public keys",
                400,
            );
        }
        Vec::new()
    };

    let now = auth::now();
    db.run(
        "UPDATE publisher_keys \
         SET ml_dsa_87_pk_b64 = ?, dsa_kid_hex = ?, slh_dsa_sha2_256s_pk_b64 = ?, slh_kid_hex = ?, \
             key_version = ?, rotation_required = 0 \
         WHERE id = ? AND owner_id = ? AND status = 'active' AND key_version = ?",
        vec![
            text(&next_dsa_pk_b64),
            text(&next_dsa_kid),
            text(&next_slh_pk_b64),
            text(&next_slh_kid),
            int(next_version),
            text(key_id),
            text(&org.org.id),
            int(existing.key_version),
        ],
    );
    // Replace old wraps so removed owners' prior encrypted wraps are purged from server storage.
    db.run(
        "DELETE FROM publisher_key_wraps WHERE publisher_key_id = ?",
        vec![text(key_id)],
    );
    for (recipient_uid, recipient_kem_kid_hex, granter_dsa_kid_hex, wrap_json) in verified_wraps {
        db.run(
            "INSERT INTO publisher_key_wraps(\
                publisher_key_id, key_version, recipient_uid, recipient_kem_kid_hex, \
                granter_dsa_kid_hex, wrap_json, created_at\
             ) VALUES(?, ?, ?, ?, ?, ?, ?)",
            vec![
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
        &format!("version={next_version} replaced_pubkeys={replaced_pubkeys}"),
    );
    let updated = db
        .rows::<PubKeyRow>(
            "SELECT id, owner_kind, owner_id, slug, custody_mode, ml_dsa_87_pk_b64, dsa_kid_hex, \
                    slh_dsa_sha2_256s_pk_b64, slh_kid_hex, key_version, status, rotation_required, \
                    created_by, created_at, revoked_at \
             FROM publisher_keys WHERE id = ?",
            vec![text(key_id)],
        )
        .pop();
    let Some(updated) = updated else {
        return Reply::error("Publisher key disappeared", 500);
    };
    Reply::ok(json!({ "publisher_key": hydrate_pub_key(db, updated, caller, true) }))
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
        "DELETE FROM publisher_key_wraps WHERE publisher_key_id = ?",
        vec![text(key_id)],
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
    let method = req.method();
    match (method, segs) {
        // GET /api/cloud/trust/publisher-pins
        (Method::Get, ["trust", "publisher-pins"]) => {
            let scope_org = query_param(url, "scope_org")
                .or_else(|| query_param(url, "scope_org_id"));
            let include_revoked = query_param(url, "include_revoked")
                .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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
            let Ok(body) = req.json::<CreatePublisherPinReq>().await else {
                return Ok(Some(Reply::error("Invalid publisher pin request", 400)));
            };
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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
    let method = req.method();
    let org_slug_owned = org_slug.to_owned();
    match (method, sub) {
        // GET /api/cloud/orgs/:org/publisher-keys
        (Method::Get, ["publisher-keys"]) => {
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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
            let Ok(body) = req.json::<CreatePublisherKeyReq>().await else {
                return Ok(Some(Reply::error("Invalid create publisher key request", 400)));
            };
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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
            let Ok(body) = req.json::<RotatePublisherKeyReq>().await else {
                return Ok(Some(Reply::error("Invalid rotate publisher key request", 400)));
            };
            let reply = api::run(state, move |db| {
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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
                let caller = match resolve_api_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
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

        // Re-wrap to version 2 (Alice only) clears `rotation_required` and purges Bob's old wrap.
        let w_alice_v2 = sign_wrap(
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
        let rot = rotate_publisher_key_db(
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
}
