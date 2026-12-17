//! Service Accounts (RFC 9964 ML-DSA-87 JWT exchange + `actAs` impersonation), Workload Identity
//! (`k8s` / Cloudflare Containers / OIDC), PQC-first Two-Layer OIDC/SSO, Org Security Policies,
//! and Immutable Append-Only IAM Audit Log (`#116` Track B Phase B3 + Wave C1 CNSA 2.0).
use crate::{
    api::{self, Reply},
    auth,
    creds::{self, Credential},
    db::{Db, int, text},
    iam::{bump_policy_epoch, check_permission, org_policy_epoch, revoke_stale_org_credentials},
    tenancy::{
        ApiCaller, clean_display_name, get_org_by_slug, member_role, resolve_api_caller_checked,
    },
};
use abi::{
    auth_v2::{RemoteScope, valid_id},
    sysroot::valid_slug,
};
use os_cloud_iam::{
    iam::{MAX_DESCRIPTION_LEN, OSLOGIN_SA_UID_BASE},
    identity::{
        AUDIT_DEFAULT_LIMIT, AUDIT_MAX_LIMIT, AuditEventRecord, CreateSaKeyReq,
        CreateServiceAccountReq, CreateWorkloadIdentityReq, ImpersonateSaReq,
        InstanceOidcProviderConfig, JWT_ALG_ML_DSA_87, JWT_CLOCK_SKEW_SECS,
        LinkedOidcIdentityRecord, MAX_JWKS_BYTES, MAX_JWKS_CANDIDATES, MAX_SA_KEY_LABEL_LEN,
        MIN_RSA_MODULUS_BITS, OidcExchangeReq, OrgOidcProviderRecord, OrgSecurityPolicyRecord,
        PatchOrgOidcProviderReq, PatchServiceAccountReq, PublicOidcProviderInfo,
        SA_TOKEN_DEFAULT_TTL_SECS, SA_TOKEN_MAX_TTL_SECS, SaTokenExchangeReq,
        ServiceAccountKeyRecord, ServiceAccountRecord, UpdateOrgSecurityPolicyReq,
        UpsertOrgOidcProviderReq, WorkloadIdentityBindingRecord, WorkloadTokenExchangeReq, checked_sa_posix_uid, clamp_audit_detail, email_matches_domain,
        jwk_has_private_fields, jwt_alg_allowed, parse_json_no_dup_keys, parse_jwt_unverified,
        rsa_jwk_modulus_bits, sa_email_for, sa_id_for, sa_principal_for, sanitize_oidc_username,
        select_jwks_candidates, valid_akp_ml_dsa_87_pub, valid_domain, valid_issuer_url,
        valid_jwk_key_ops, valid_subject_pattern, valid_workload_provider_kind,
        validate_jwt_claims, validate_oidc_id_token_claims, validate_public_static_jwks,
        workload_subject_matches,
    },
};
use os_core::permissions::{GUEST, Id, Node, Store, User, is_guest_id};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;
use worker::*;

/// Maximum request body size accepted on public unauthenticated token-exchange endpoints
/// (`sa-token`, `workload-token`, `oidc/exchange`) and small identity DTOs (64 KiB).
pub const MAX_AUTH_BODY_BYTES: usize = 64 * 1024;

/// Maximum permitted lifetime for OIDC ID tokens (`24 hours`, bounding `jwt_replay_jti` retention).
pub const OIDC_ID_TOKEN_MAX_TTL_SECS: u64 = 86_400;

/// Maximum permitted lifetime for Workload Identity JWT assertions (`24 hours`).
pub const WORKLOAD_JWT_MAX_TTL_SECS: u64 = 86_400;

/// Maximum number of expired `jwt_replay_jti` rows pruned per exchange call (bounded per-tx work).
const JTI_PRUNE_BATCH_LIMIT: u64 = 512;

/// Maximum Workload Identity bindings evaluated per `workload-token` request (JWKS fetch cap).
const MAX_WI_BINDINGS_PER_EXCHANGE: usize = 4;

// ---------------------------------------------------------------------------
// PQC-First ML-DSA-87 (RFC 9964) & Opt-In Classical RSA WebCrypto Verifier
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(inline_js = "
export async function verifyJwtJwk(jwkJson, alg, signingInput, sigB64Url) {
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(sigB64Url) || (sigB64Url.length % 4) === 1) {
      return false;
    }
    const jwk = JSON.parse(jwkJson);
    if (!jwk || jwk.kty !== 'RSA') {
      return false;
    }
    const b64 = sigB64Url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
    const bin = atob(b64 + pad);
    const sig = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) sig[i] = bin.charCodeAt(i);
    const data = new TextEncoder().encode(signingInput);
    let keyAlg, verifyAlg;
    if (alg === 'PS384') {
      keyAlg = { name: 'RSA-PSS', hash: 'SHA-384' };
      verifyAlg = { name: 'RSA-PSS', saltLength: 48 };
    } else if (alg === 'RS384') {
      keyAlg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-384' };
      verifyAlg = { name: 'RSASSA-PKCS1-v1_5' };
    } else if (alg === 'RS256') {
      keyAlg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
      verifyAlg = { name: 'RSASSA-PKCS1-v1_5' };
    } else {
      return false;
    }
    const key = await crypto.subtle.importKey('jwk', jwk, keyAlg, false, ['verify']);
    if (!key?.algorithm || typeof key.algorithm.modulusLength !== 'number' || key.algorithm.modulusLength < 2048) {
      return false;
    }
    return Boolean(await crypto.subtle.verify(verifyAlg, key, sig, data));
  } catch (_) {
    return false;
  }
}
")]
extern "C" {
    #[wasm_bindgen(catch, js_name = verifyJwtJwk)]
    async fn verify_jwt_jwk_js(
        jwk_json: &str,
        alg: &str,
        signing_input: &str,
        sig_b64url: &str,
    ) -> std::result::Result<JsValue, JsValue>;
}

fn verify_ml_dsa_87_jwk(jwk: &Value, signing_input: &str, sig_b64: &str) -> bool {
    if jwk.get("kty").and_then(Value::as_str) != Some("AKP") {
        return false;
    }
    if jwk.get("alg").and_then(Value::as_str) != Some(JWT_ALG_ML_DSA_87) {
        return false;
    }
    if let Some(u) = jwk.get("use")
        && u.as_str() != Some("sig")
    {
        return false;
    }
    if let Some(ops) = jwk.get("key_ops")
        && !valid_jwk_key_ops(ops, true)
    {
        return false;
    }
    if !valid_akp_ml_dsa_87_pub(jwk) {
        return false;
    }
    let Some(pub_b64) = jwk.get("pub").and_then(Value::as_str) else {
        return false;
    };
    pqc_auth::verify_jws_ml_dsa_87(pub_b64, signing_input, sig_b64)
}

async fn verify_jwt_signature_against_jwk(
    jwk: &Value,
    alg: &str,
    signing_input: &str,
    sig_b64: &str,
) -> bool {
    if alg == JWT_ALG_ML_DSA_87 {
        return verify_ml_dsa_87_jwk(jwk, signing_input, sig_b64);
    }
    if !matches!(alg, "PS384" | "RS384" | "RS256") {
        return false;
    }
    if rsa_jwk_modulus_bits(jwk).is_none_or(|bits| bits < MIN_RSA_MODULUS_BITS) {
        return false;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let Ok(jwk_json) = serde_json::to_string(jwk) else {
            return false;
        };
        verify_jwt_jwk_js(&jwk_json, alg, signing_input, sig_b64)
            .await
            .ok()
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (jwk, signing_input, sig_b64);
        false
    }
}

fn verified_domain(claims: &Value, email: Option<&str>, domain: &str) -> bool {
    claims.get("email_verified").and_then(Value::as_bool) == Some(true)
        && email.is_some_and(|mail| email_matches_domain(mail, domain))
}

fn act_as_scope(parent: Option<&RemoteScope>, requested: Option<RemoteScope>) -> RemoteScope {
    let requested = requested.unwrap_or_else(default_sa_scope);
    match parent {
        Some(scope) => os_net_policy::RemoteScopeExt::attenuate(scope, &requested),
        None => requested,
    }
}

fn public_jwks_url(url: &str) -> bool {
    let Ok(parsed) = Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed
            .port_or_known_default()
            .is_some_and(|p| os_net_policy::egress::public_fetch_host(host, p))
}

fn append_jwks_chunk(body: &mut Vec<u8>, chunk: &[u8]) -> Option<()> {
    if chunk.len() > MAX_JWKS_BYTES - body.len() {
        return None;
    }
    body.extend_from_slice(chunk);
    Some(())
}

async fn resolve_jwks(static_jwks: Option<&str>, jwks_url: Option<&str>) -> Option<Value> {
    use futures_util::StreamExt;
    if let Some(raw) = static_jwks.filter(|s| !s.trim().is_empty()) {
        return (raw.len() <= MAX_JWKS_BYTES)
            .then(|| parse_json_no_dup_keys(raw.as_bytes()).ok())
            .flatten();
    }
    let url = jwks_url.filter(|url| valid_issuer_url(url))?;
    if !public_jwks_url(url) {
        return None;
    }
    let mut init = RequestInit::new();
    init.with_redirect(RequestRedirect::Manual);
    let mut resp = Fetch::Request(Request::new_with_init(url, &init).ok()?)
        .send()
        .await
        .ok()?;
    if resp.status_code() != 200 {
        return None;
    }
    if resp
        .headers()
        .get("Content-Length")
        .ok()
        .flatten()
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > MAX_JWKS_BYTES as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    let mut stream = resp.stream().ok()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.ok()?;
        append_jwks_chunk(&mut bytes, &chunk)?;
    }
    parse_json_no_dup_keys(&bytes).ok()
}

async fn verify_jwt_with_jwks(
    jwks: &Value,
    parsed: &os_cloud_iam::identity::ParsedJwt,
    allow_classical_rsa: bool,
) -> bool {
    if !jwt_alg_allowed(&parsed.header.alg, allow_classical_rsa) {
        return false;
    }
    let candidates = select_jwks_candidates(jwks, parsed.header.kid.as_deref(), &parsed.header.alg);
    for jwk in candidates.iter().take(MAX_JWKS_CANDIDATES) {
        if verify_jwt_signature_against_jwk(
            jwk,
            &parsed.header.alg,
            &parsed.signing_input,
            &parsed.signature_b64,
        )
        .await
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Idempotent SQLite Schema (preserves `SCHEMA_VERSION = "11"`)
// ---------------------------------------------------------------------------

pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS service_accounts(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', posix_uid INTEGER NOT NULL UNIQUE CHECK(posix_uid >= 200000 AND posix_uid < 1000000), disabled INTEGER NOT NULL DEFAULT 0, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
    "INSERT INTO meta(k,v) SELECT 'sa_posix_uid_hwm',MAX(200000,COALESCE(MAX(posix_uid),0)) FROM service_accounts WHERE true ON CONFLICT(k) DO UPDATE SET v=MAX(CAST(meta.v AS INTEGER),CAST(excluded.v AS INTEGER))",
    "CREATE INDEX IF NOT EXISTS service_accounts_org ON service_accounts(org_id)",
    "CREATE TABLE IF NOT EXISTS service_account_keys(kid TEXT PRIMARY KEY, sa_id TEXT NOT NULL, org_id TEXT NOT NULL, algorithm TEXT NOT NULL, public_jwk TEXT NOT NULL, kem_public_key_b64 TEXT NOT NULL DEFAULT '', label TEXT, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0)",
    "CREATE INDEX IF NOT EXISTS service_account_keys_sa ON service_account_keys(sa_id)",
    "CREATE TABLE IF NOT EXISTS workload_identity_bindings(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, sa_id TEXT NOT NULL, provider_kind TEXT NOT NULL, issuer TEXT NOT NULL, subject_pattern TEXT NOT NULL, audience TEXT NOT NULL DEFAULT '', jwks_url TEXT, static_jwks_json TEXT, allow_classical_rsa INTEGER NOT NULL DEFAULT 0, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS wi_bindings_sa ON workload_identity_bindings(sa_id)",
    "CREATE TABLE IF NOT EXISTS org_security_policies(org_id TEXT PRIMARY KEY, disable_sa_key_creation INTEGER NOT NULL DEFAULT 0, sso_only INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS org_oidc_providers(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, issuer TEXT NOT NULL, client_id TEXT NOT NULL, audience TEXT NOT NULL, jwks_url TEXT, static_jwks_json TEXT, verified_domain TEXT, group_claim TEXT NOT NULL DEFAULT 'groups', sync_groups INTEGER NOT NULL DEFAULT 1, auto_provision INTEGER NOT NULL DEFAULT 1, allow_classical_rsa INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
    "CREATE INDEX IF NOT EXISTS org_oidc_providers_org ON org_oidc_providers(org_id)",
    "CREATE TABLE IF NOT EXISTS user_oidc_links(id TEXT PRIMARY KEY, uid INTEGER NOT NULL, provider_scope TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT, linked_at INTEGER NOT NULL, UNIQUE(provider_scope, issuer, subject))",
    "CREATE INDEX IF NOT EXISTS user_oidc_links_uid ON user_oidc_links(uid)",
    "CREATE TABLE IF NOT EXISTS jwt_replay_jti(trust_domain TEXT NOT NULL, issuer TEXT NOT NULL, jti TEXT NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(trust_domain, issuer, jti))",
    "CREATE INDEX IF NOT EXISTS jwt_replay_jti_exp ON jwt_replay_jti(expires_at)",
    "CREATE TABLE IF NOT EXISTS session_auth_meta(session_key TEXT PRIMARY KEY, auth_method TEXT NOT NULL, provider TEXT, org_id TEXT, created_at INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS iam_audit_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL, actor_uid INTEGER NOT NULL, actor_principal TEXT NOT NULL, action TEXT NOT NULL, resource_id TEXT NOT NULL, decision TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)",
    "CREATE INDEX IF NOT EXISTS iam_audit_org_seq ON iam_audit_events(org_id, seq DESC)",
];

pub fn schema(sql: &SqlStorage) -> Result<()> {
    for &stmt in SCHEMA {
        sql.exec(stmt, None)?;
    }
    crate::db::ensure_column(
        sql,
        "service_account_keys",
        "kem_public_key_b64",
        "TEXT NOT NULL DEFAULT ''",
    )?;
    crate::db::ensure_column(sql, "service_account_keys", "label", "TEXT")?;
    crate::db::ensure_column(
        sql,
        "workload_identity_bindings",
        "allow_classical_rsa",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    crate::db::ensure_column(
        sql,
        "org_oidc_providers",
        "allow_classical_rsa",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Immutable Append-Only Audit Log
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn record_audit(
    db: &mut Db,
    org_id: &str,
    actor_uid: u32,
    actor_principal: &str,
    action: &str,
    resource_id: &str,
    decision: &str,
    detail: &str,
) {
    let tok = auth::random_token();
    let id = format!("aud-{}", &tok[..16]);
    let now = auth::now();
    let clamped = clamp_audit_detail(detail);
    db.run(
        "INSERT INTO iam_audit_events(id, org_id, actor_uid, actor_principal, action, resource_id, decision, detail, created_at) \
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
        vec![
            text(&id),
            text(org_id),
            int(actor_uid),
            text(actor_principal),
            text(action),
            text(resource_id),
            text(decision),
            text(&clamped),
            int(now),
        ],
    );
}

#[derive(Deserialize)]
struct AuditRow {
    seq: u64,
    id: String,
    org_id: String,
    actor_uid: u32,
    actor_principal: String,
    action: String,
    resource_id: String,
    decision: String,
    detail: String,
    created_at: u64,
}

pub fn list_audit_events(
    db: &Db,
    org_id: &str,
    limit: usize,
    action_filter: Option<&str>,
) -> Vec<AuditEventRecord> {
    let lim = limit.clamp(1, AUDIT_MAX_LIMIT) as u64;
    let rows = if let Some(act) = action_filter.filter(|s| !s.is_empty()) {
        db.rows::<AuditRow>(
            "SELECT seq, id, org_id, actor_uid, actor_principal, action, resource_id, decision, detail, created_at \
             FROM iam_audit_events WHERE org_id = ? AND action = ? ORDER BY seq DESC LIMIT ?",
            vec![text(org_id), text(act), int(lim)],
        )
    } else {
        db.rows::<AuditRow>(
            "SELECT seq, id, org_id, actor_uid, actor_principal, action, resource_id, decision, detail, created_at \
             FROM iam_audit_events WHERE org_id = ? ORDER BY seq DESC LIMIT ?",
            vec![text(org_id), int(lim)],
        )
    };
    rows.into_iter()
        .map(|r| AuditEventRecord {
            seq: r.seq,
            id: r.id,
            org_id: r.org_id,
            actor_uid: r.actor_uid,
            actor_principal: r.actor_principal,
            action: r.action,
            resource_id: r.resource_id,
            decision: r.decision,
            detail: r.detail,
            created_at: r.created_at,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Service Accounts Helpers & Token Minting / Revocation
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SaRow {
    id: String,
    org_id: String,
    org_slug: String,
    slug: String,
    display_name: String,
    description: String,
    posix_uid: u32,
    disabled: u8,
    created_by: u32,
    created_at: u64,
}

impl From<SaRow> for ServiceAccountRecord {
    fn from(r: SaRow) -> Self {
        let email = sa_email_for(&r.org_slug, &r.slug);
        let principal = sa_principal_for(&r.org_slug, &r.slug);
        Self {
            id: r.id,
            org_id: r.org_id,
            org_slug: r.org_slug,
            slug: r.slug,
            email,
            principal,
            display_name: r.display_name,
            description: r.description,
            posix_uid: r.posix_uid,
            disabled: r.disabled != 0,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

pub fn list_service_accounts(db: &Db, org_id: &str) -> Vec<ServiceAccountRecord> {
    db.rows::<SaRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.slug, s.display_name, s.description, \
         s.posix_uid, s.disabled, s.created_by, s.created_at \
         FROM service_accounts s JOIN orgs o ON o.id = s.org_id \
         WHERE s.org_id = ? ORDER BY s.slug",
        vec![text(org_id)],
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

pub fn get_service_account(db: &Db, org_id: &str, slug: &str) -> Option<ServiceAccountRecord> {
    db.rows::<SaRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.slug, s.display_name, s.description, \
         s.posix_uid, s.disabled, s.created_by, s.created_at \
         FROM service_accounts s JOIN orgs o ON o.id = s.org_id \
         WHERE s.org_id = ? AND s.slug = ?",
        vec![text(org_id), text(slug)],
    )
    .pop()
    .map(Into::into)
}

pub fn get_service_account_by_id(db: &Db, sa_id: &str) -> Option<ServiceAccountRecord> {
    db.rows::<SaRow>(
        "SELECT s.id, s.org_id, o.slug AS org_slug, s.slug, s.display_name, s.description, \
         s.posix_uid, s.disabled, s.created_by, s.created_at \
         FROM service_accounts s JOIN orgs o ON o.id = s.org_id \
         WHERE s.id = ?",
        vec![text(sa_id)],
    )
    .pop()
    .map(Into::into)
}

fn next_sa_posix_uid(db: &mut Db) -> Option<u32> {
    #[derive(Deserialize)]
    struct MaxUid {
        m: u64,
    }
    let current = db.rows::<MaxUid>(
        "SELECT MAX(COALESCE((SELECT MAX(posix_uid) FROM service_accounts),0), ?, COALESCE((SELECT CAST(v AS INTEGER) FROM meta WHERE k='sa_posix_uid_hwm'),0)) AS m",
        vec![int(OSLOGIN_SA_UID_BASE)],
    ).pop()?.m;
    let uid = checked_sa_posix_uid(
        current
            .checked_sub(u64::from(OSLOGIN_SA_UID_BASE))?
            .checked_add(1)?,
    )?;
    db.set_meta("sa_posix_uid_hwm", &uid.to_string());
    Some(uid)
}

#[derive(Deserialize)]
struct SaKeyRow {
    kid: String,
    sa_id: String,
    org_id: String,
    algorithm: String,
    public_jwk: String,
    kem_public_key_b64: String,
    label: Option<String>,
    created_by: u32,
    created_at: u64,
    expires_at: Option<u64>,
    revoked: u8,
}

impl From<SaKeyRow> for ServiceAccountKeyRecord {
    fn from(r: SaKeyRow) -> Self {
        let public_jwk: Value = serde_json::from_str(&r.public_jwk).unwrap_or(Value::Null);
        Self {
            kid: r.kid,
            sa_id: r.sa_id,
            org_id: r.org_id,
            algorithm: r.algorithm,
            public_jwk,
            kem_public_key_b64: r.kem_public_key_b64,
            label: r.label,
            created_by: r.created_by,
            created_at: r.created_at,
            expires_at: r.expires_at,
            revoked: r.revoked != 0,
        }
    }
}

fn list_sa_keys(db: &Db, sa_id: &str) -> Vec<ServiceAccountKeyRecord> {
    db.rows::<SaKeyRow>(
        "SELECT kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, label, created_by, created_at, expires_at, revoked \
         FROM service_account_keys WHERE sa_id = ? ORDER BY created_at DESC",
        vec![text(sa_id)],
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

fn get_sa_key_by_kid(db: &Db, kid: &str) -> Option<ServiceAccountKeyRecord> {
    db.rows::<SaKeyRow>(
        "SELECT kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, label, created_by, created_at, expires_at, revoked \
         FROM service_account_keys WHERE kid = ?",
        vec![text(kid)],
    )
    .pop()
    .map(Into::into)
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
struct WiRow {
    id: String,
    org_id: String,
    sa_id: String,
    provider_kind: String,
    issuer: String,
    subject_pattern: String,
    audience: String,
    jwks_url: Option<String>,
    static_jwks_json: Option<String>,
    allow_classical_rsa: u8,
    created_by: u32,
    created_at: u64,
}

impl WiRow {
    fn into_record(self) -> WorkloadIdentityBindingRecord {
        let has_static_jwks = self
            .static_jwks_json
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        WorkloadIdentityBindingRecord {
            id: self.id,
            org_id: self.org_id,
            sa_id: self.sa_id,
            provider_kind: self.provider_kind,
            issuer: self.issuer,
            subject_pattern: self.subject_pattern,
            audience: self.audience,
            jwks_url: self.jwks_url,
            has_static_jwks,
            allow_classical_rsa: self.allow_classical_rsa != 0,
            created_by: self.created_by,
            created_at: self.created_at,
        }
    }
}

fn list_wi_bindings_raw(db: &Db, sa_id: &str) -> Vec<WiRow> {
    db.rows::<WiRow>(
        "SELECT id, org_id, sa_id, provider_kind, issuer, subject_pattern, audience, jwks_url, static_jwks_json, allow_classical_rsa, created_by, created_at \
         FROM workload_identity_bindings WHERE sa_id = ? ORDER BY created_at",
        vec![text(sa_id)],
    )
}

/// Revoke every live `ServiceAuth v2` credential belonging to `sa_id`.
pub fn revoke_sa_credentials(db: &mut Db, sa_id: &str) -> usize {
    let rows = db.rows::<Credential>(
        &format!("SELECT {} FROM credentials WHERE ns LIKE 'sa.%'", creds::columns()),
        vec![],
    );
    let mut revoked = 0usize;
    for c in rows {
        if c.sa_id().as_deref() == Some(sa_id) {
            db.revoke(&c.ns, &c.token);
            revoked += 1;
        }
    }
    revoked
}

fn key_is_current(db: &Db, key: &ServiceAccountKeyRecord, now: u64) -> bool {
    !key.revoked
        && key.expires_at.is_none_or(|expiry| expiry > now)
        && get_sa_key_by_kid(db, &key.kid).as_ref() == Some(key)
}

fn sa_is_current(db: &Db, sa: &ServiceAccountRecord, epoch: u64) -> bool {
    !sa.disabled
        && get_service_account_by_id(db, &sa.id).as_ref() == Some(sa)
        && org_policy_epoch(db, &sa.org_id) == epoch
}

/// Prune expired `jwt_replay_jti` entries in a bounded batch so `jwt_replay_jti` never grows
/// unboundedly and a single exchange never stalls on a giant DELETE scan (H2 + M9).
pub(crate) fn prune_expired_jti_bounded(db: &mut Db, now: u64) {
    db.run(
        "DELETE FROM jwt_replay_jti WHERE rowid IN (SELECT rowid FROM jwt_replay_jti WHERE expires_at < ? LIMIT ?)",
        vec![int(now), int(JTI_PRUNE_BATCH_LIMIT)],
    );
}

/// Returns `true` if `(trust_domain, issuer, jti)` is already recorded in `jwt_replay_jti`.
pub(crate) fn jti_exists_in_domain(db: &Db, trust_domain: &str, issuer: &str, jti: &str) -> bool {
    !db.rows::<Value>(
        "SELECT 1 FROM jwt_replay_jti WHERE trust_domain = ? AND issuer = ? AND jti = ? LIMIT 1",
        vec![text(trust_domain), text(issuer), text(jti)],
    )
    .is_empty()
}

/// Record `(trust_domain, issuer, jti)` in `jwt_replay_jti` with a strictly bounded expiry
/// timestamp (`<= now + 86_400 + skew`). Returns `true` if freshly inserted, `false` on replay.
pub(crate) fn insert_jti_bounded(
    db: &mut Db,
    trust_domain: &str,
    issuer: &str,
    jti: &str,
    exp: u64,
    now: u64,
) -> bool {
    prune_expired_jti_bounded(db, now);
    let bounded_exp = exp
        .min(now.saturating_add(OIDC_ID_TOKEN_MAX_TTL_SECS))
        .saturating_add(JWT_CLOCK_SKEW_SECS);
    let inserted = db.rows::<Value>(
        "INSERT INTO jwt_replay_jti(trust_domain, issuer, jti, expires_at) VALUES(?, ?, ?, ?) ON CONFLICT DO NOTHING RETURNING jti",
        vec![
            text(trust_domain),
            text(issuer),
            text(jti),
            int(bounded_exp),
        ],
    );
    inserted.len() == 1
}

/// Enforce a maximum lifetime (`exp - now` and `exp - iat` / stale `iat`) on validated JWT claims
/// so callers cannot create permanent un-prunable `jwt_replay_jti` rows (M9).
pub(crate) fn validate_jwt_bounded_lifetime(
    claims: &os_cloud_iam::identity::ValidatedJwtClaims,
    max_ttl_secs: u64,
    now: u64,
) -> std::result::Result<(), &'static str> {
    let max_window = max_ttl_secs.saturating_add(JWT_CLOCK_SKEW_SECS);
    if claims.exp > now.saturating_add(max_window) {
        return Err("JWT lifetime exceeds maximum allowed TTL");
    }
    if let Some(iat) = claims.iat {
        if claims.exp.saturating_sub(iat) > max_window {
            return Err("JWT exp - iat duration exceeds maximum allowed TTL");
        }
        if now > iat.saturating_add(max_window) {
            return Err("JWT iat timestamp is too old");
        }
    }
    Ok(())
}

/// Enforce bounded lifetime & non-stale `iat` on an OIDC ID token (H4 + M9).
fn validate_oidc_token_ttl(
    raw_claims: &Value,
    exp: u64,
    now: u64,
) -> std::result::Result<(), &'static str> {
    let max_window = OIDC_ID_TOKEN_MAX_TTL_SECS.saturating_add(JWT_CLOCK_SKEW_SECS);
    if exp > now.saturating_add(max_window) {
        return Err("OIDC ID token lifetime exceeds maximum allowed TTL");
    }
    if let Some(iat) = raw_claims.get("iat").and_then(Value::as_u64) {
        if exp.saturating_sub(iat) > max_window {
            return Err("OIDC ID token exp - iat duration exceeds maximum allowed TTL");
        }
        if now > iat.saturating_add(max_window) {
            return Err("OIDC ID token iat timestamp is too old");
        }
    }
    Ok(())
}

/// Returns `true` if a parsed JWT is explicitly typed or scoped for Varlink (`typ == "varlink+jwt"`
/// or carries `varlink_scopes` / `varlink_targets`), preventing responder-to-Cloud-IAM escalation
/// via `/api/cloud/auth/sa-token` (H2).
pub(crate) fn is_varlink_scoped_jwt(parsed: &os_cloud_iam::identity::ParsedJwt) -> bool {
    parsed
        .header
        .typ
        .as_deref()
        .is_some_and(|t| t.eq_ignore_ascii_case("varlink+jwt"))
        || parsed.claims.get("varlink_scopes").is_some()
        || parsed.claims.get("varlink_targets").is_some()
}

/// Consume an OIDC ID token in `jwt_replay_jti` (using `jti` when present or `sha256:<hash>`
/// fallback when omitted) to eliminate unlimited OIDC ID token replay (H4).
fn consume_oidc_id_token_db(
    db: &mut Db,
    scope_label: &str,
    issuer: &str,
    jti: Option<&str>,
    raw_id_token: &str,
    exp: u64,
    now: u64,
) -> std::result::Result<(), Reply> {
    if exp <= now {
        return Err(Reply::error("OIDC token expired during verification", 401));
    }
    let replay_key = jti
        .filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(|c| c == '\0' || c.is_control()))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("sha256:{}", auth::token_hash(raw_id_token)));
    let trust_domain = format!("oidc:{scope_label}");
    if insert_jti_bounded(db, &trust_domain, issuer, &replay_key, exp, now) {
        Ok(())
    } else {
        Err(Reply::error("Replayed OIDC ID token", 401))
    }
}

/// Validate Mode A (`link_to_current_user: true`) org access before writing `user_oidc_links` (H4).
fn validate_oidc_mode_a_link_db(
    db: &Db,
    org_id: Option<&str>,
    auto_provision: bool,
    uid: u32,
) -> std::result::Result<(), Reply> {
    let Some(oid) = org_id else {
        return Ok(());
    };
    if let Some(ov) = crate::tenancy::get_org_view_by_id(db, oid)
        && ov.is_personal
        && ov.owner_uid != Some(uid)
    {
        return Err(Reply::error(
            "Only the personal workspace owner may link an OIDC identity to it",
            403,
        ));
    }
    if !auto_provision && member_role(db, oid, uid).is_none() {
        return Err(Reply::error(
            "Organization membership is required to link an OIDC identity when auto_provision is disabled",
            403,
        ));
    }
    Ok(())
}

/// Delete stale `user_oidc_links` and revoke org-scoped OIDC browser sessions for `uid` when the
/// user leaves or is removed from `org_id` so they cannot re-admit themselves via OIDC (H4).
pub(crate) fn revoke_org_member_oidc_state(db: &mut Db, org_id: &str, uid: u32) {
    #[derive(Deserialize)]
    struct SessionKeyRow {
        session_key: String,
    }
    let session_keys = db.rows::<SessionKeyRow>(
        "SELECT m.session_key \
         FROM session_auth_meta m \
         JOIN sessions s ON s.key = m.session_key \
         WHERE s.uid = ? AND m.org_id = ? AND m.auth_method = 'oidc' \
         UNION \
         SELECT s.key AS session_key \
         FROM sessions s \
         JOIN org_oidc_providers p ON p.id = s.oidc_provider_id \
         WHERE s.uid = ? AND p.org_id = ?",
        vec![int(uid), text(org_id), int(uid), text(org_id)],
    );
    for row in &session_keys {
        let session_ns = format!("session.{}", row.session_key);
        let creds = db.rows::<Credential>(
            "SELECT * FROM credentials WHERE ns = ?",
            vec![text(&session_ns)],
        );
        for cred in creds {
            db.revoke(&cred.ns, &cred.token);
        }
        db.delete_session(&row.session_key);
        db.run(
            "DELETE FROM session_auth_meta WHERE session_key = ?",
            vec![text(&row.session_key)],
        );
    }
    db.run(
        "DELETE FROM user_oidc_links \
         WHERE uid = ? AND provider_scope IN (SELECT id FROM org_oidc_providers WHERE org_id = ?)",
        vec![int(uid), text(org_id)],
    );
}

fn consume_assertion(
    db: &mut Db,
    trust_domain: &str,
    claims: &os_cloud_iam::identity::ValidatedJwtClaims,
    now: u64,
) -> std::result::Result<(), Reply> {
    if claims.exp <= now {
        return Err(Reply::error("JWT expired before exchange", 401));
    }
    let jti = claims
        .jti
        .as_deref()
        .filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(|c| c == '\0' || c.is_control()))
        .ok_or_else(|| Reply::error("JWT requires jti", 401))?;
    if insert_jti_bounded(db, trust_domain, &claims.iss, jti, claims.exp, now) {
        Ok(())
    } else {
        Err(Reply::error("Replayed JWT assertion", 401))
    }
}

fn workload_trust_domain(org_id: &str, jwks_url: Option<&str>, static_jwks: Option<&str>) -> String {
    if let Some(raw) = static_jwks.filter(|s| !s.trim().is_empty()) {
        format!("wi:{org_id}:static:{}", auth::token_hash(raw))
    } else if let Some(url) = jwks_url.filter(|s| !s.trim().is_empty()) {
        format!("wi:{org_id}:url:{url}")
    } else {
        format!("wi:{org_id}:none")
    }
}

fn reconcile_provider_groups(
    db: &mut Db,
    org_id: &str,
    uid: u32,
    provider: &str,
    groups: &[String],
) -> (bool, Vec<String>) {
    #[derive(Deserialize)]
    struct Group {
        id: String,
        slug: String,
        from_provider: u8,
        from_other_source: u8,
    }
    let memberships = db.rows::<Group>(
        "SELECT g.id, g.slug,
          EXISTS(SELECT 1 FROM org_group_members m WHERE m.group_id=g.id AND m.uid=?1 AND m.source_kind='oidc' AND m.provider_id=?2) AS from_provider,
          EXISTS(SELECT 1 FROM org_group_members m WHERE m.group_id=g.id AND m.uid=?1 AND (m.source_kind!='oidc' OR m.provider_id!=?2)) AS from_other_source
         FROM org_groups g WHERE g.org_id=?3 ORDER BY g.slug",
        vec![int(uid), text(provider), text(org_id)],
    );
    let mut changed = false;
    let mut synced_groups = Vec::new();
    let org_slug = org_id.strip_prefix("org:").unwrap_or("");
    let claims: BTreeSet<&str> = groups.iter().map(String::as_str).collect();
    for group in memberships {
        // H5: NEVER auto-sync users via OIDC into an organization group holding `org.owners.manage`!
        let group_principal = format!("group:{org_slug}:{}", group.slug);
        let owner_privileged = !org_slug.is_empty()
            && crate::iam::principal_grants_permission(
                db,
                org_id,
                &group_principal,
                "org.owners.manage",
            );
        let wanted = !owner_privileged && claims.contains(group.slug.as_str());
        if wanted {
            synced_groups.push(group.slug);
        }
        if wanted == (group.from_provider != 0) {
            continue;
        }
        let sql = if wanted {
            "INSERT INTO org_group_members(group_id,uid,provider_id,source_kind) VALUES(?,?,?,'oidc')"
        } else {
            "DELETE FROM org_group_members WHERE group_id=? AND uid=? AND provider_id=? AND source_kind='oidc'"
        };
        db.run(sql, vec![text(&group.id), int(uid), text(provider)]);
        changed |= group.from_other_source == 0;
    }
    (changed, synced_groups)
}

fn default_sa_scope() -> RemoteScope {
    RemoteScope {
        cloud_fs: true,
        volumes: true,
        registry_pull: true,
        registry_push: true,
        cluster_read: true,
        cluster_write: true,
        cluster_watch: true,
        cluster_lease: true,
        relay: true,
        ..Default::default()
    }
}

fn mint_sa_credential(
    db: &mut Db,
    sa: &ServiceAccountRecord,
    requested_scope: Option<RemoteScope>,
    instance_id: Option<String>,
    ttl_secs: Option<u64>,
) -> std::result::Result<Value, Reply> {
    mint_sa_credential_with_io(db, sa, requested_scope, instance_id, ttl_secs, None, None)
}

fn mint_sa_credential_with_io(
    db: &mut Db,
    sa: &ServiceAccountRecord,
    requested_scope: Option<RemoteScope>,
    instance_id: Option<String>,
    ttl_secs: Option<u64>,
    io_rbps: Option<u64>,
    io_wbps: Option<u64>,
) -> std::result::Result<Value, Reply> {
    mint_sa_credential_with_io_and_pin(
        db,
        sa,
        requested_scope,
        instance_id,
        ttl_secs,
        io_rbps,
        io_wbps,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn mint_sa_credential_with_io_and_pin(
    db: &mut Db,
    sa: &ServiceAccountRecord,
    requested_scope: Option<RemoteScope>,
    instance_id: Option<String>,
    ttl_secs: Option<u64>,
    io_rbps: Option<u64>,
    io_wbps: Option<u64>,
    volume_pin_restricted: bool,
) -> std::result::Result<Value, Reply> {
    if !(OSLOGIN_SA_UID_BASE..1_000_000).contains(&sa.posix_uid) {
        return Err(Reply::error(
            "Service account POSIX UID outside reserved range",
            403,
        ));
    }
    if sa.disabled {
        return Err(Reply::error("Service account is disabled", 403));
    }
    let inst = match instance_id.filter(|s| !s.trim().is_empty()) {
        Some(id) => {
            if !valid_id(&id) {
                return Err(Reply::error("Invalid instance_id", 400));
            }
            id
        }
        None => format!("sa-{}", &auth::random_token()[..16]),
    };
    let ttl = ttl_secs
        .unwrap_or(SA_TOKEN_DEFAULT_TTL_SECS)
        .min(SA_TOKEN_MAX_TTL_SECS);
    if ttl == 0 {
        return Err(Reply::error("Credential has expired", 401));
    }
    let now = auth::now();
    let expires = now.saturating_add(ttl);
    let epoch = org_policy_epoch(db, &sa.org_id);
    // Default SA scope permits cloud_fs + volumes + registry + cluster (all gated by live IAM!).
    let mut scope = requested_scope.unwrap_or_else(default_sa_scope);
    // Force org boundary & compiled policy_epoch so SA tokens can NEVER cross orgs or evade epoch revocation!
    if scope.org_id.as_deref().is_some_and(|p| p != sa.org_id) {
        return Err(Reply::error("Requested scope org_id mismatches service account org", 403));
    }
    scope.org_id = Some(sa.org_id.clone());
    scope.policy_epoch = Some(epoch);

    let raw_token = format!("ossa_{}", auth::random_token());
    let token_hash = auth::token_hash(&raw_token);
    let ns = format!("sa.{}", sa.org_slug);
    let lineage = format!("sa:{}:{}", sa.id, &token_hash[..16.min(token_hash.len())]);
    let groups_json = serde_json::to_string(&vec![sa.posix_uid]).unwrap_or_else(|_| "[]".into());
    let mut placement = json!({
        "kind": "service_account",
        "instance_id": inst,
        "sa_id": sa.id,
        "sa_principal": sa.principal,
        "org_id": sa.org_id,
        "cgroup": "/services/sa",
        "scope": scope,
        "pin_provenance_v2": true,
    });
    if let Some(r) = io_rbps {
        placement["io_rbps"] = json!(r);
    }
    if let Some(w) = io_wbps {
        placement["io_wbps"] = json!(w);
    }
    if volume_pin_restricted {
        placement["volume_pin_restricted"] = json!(true);
    }
    let cloud_access = u8::from(scope.cloud_fs);
    db.run(
        "INSERT OR REPLACE INTO credentials(token, ns, pid, uid, gid, groups, umask, started, owner, expires, placement, generation, cloud_access) \
         VALUES(?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
        vec![
            text(&token_hash),
            text(&ns),
            int(sa.posix_uid),
            int(sa.posix_uid),
            text(&groups_json),
            int(0o022),
            int(now),
            text(&lineage),
            int(expires),
            text(&placement.to_string()),
            int(cloud_access),
        ],
    );
    db.set_expiry("credential", &token_hash, expires);

    Ok(json!({
        "access_token": raw_token,
        "token_type": "ServiceAuthV2",
        "instance_id": inst,
        "sa_id": sa.id,
        "principal": sa.principal,
        "posix_uid": sa.posix_uid,
        "org_id": sa.org_id,
        "policy_epoch": epoch,
        "expires_in": ttl,
        "expires_at": expires,
        "scope": scope,
    }))
}

// ---------------------------------------------------------------------------
// Org Security Policies & Two-Layer OIDC / SSO
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SecPolicyRow {
    org_id: String,
    disable_sa_key_creation: u8,
    sso_only: u8,
    updated_at: u64,
}

pub fn get_org_security_policy(db: &Db, org_id: &str) -> OrgSecurityPolicyRecord {
    match db
        .rows::<SecPolicyRow>(
            "SELECT org_id, disable_sa_key_creation, sso_only, updated_at FROM org_security_policies WHERE org_id = ?",
            vec![text(org_id)],
        )
        .pop()
    {
        Some(r) => OrgSecurityPolicyRecord {
            org_id: r.org_id,
            disable_sa_key_creation: r.disable_sa_key_creation != 0,
            sso_only: r.sso_only != 0,
            updated_at: r.updated_at,
        },
        None => OrgSecurityPolicyRecord {
            org_id: org_id.to_owned(),
            disable_sa_key_creation: false,
            sso_only: false,
            updated_at: 0,
        },
    }
}

#[derive(Deserialize)]
struct SessionMetaRow {
    #[allow(dead_code)]
    auth_method: String,
    #[allow(dead_code)]
    provider: Option<String>,
    #[allow(dead_code)]
    org_id: Option<String>,
}

pub fn record_session_auth_meta(
    db: &mut Db,
    session_key: &str,
    auth_method: &str,
    provider: Option<&str>,
    org_id: Option<&str>,
) {
    db.run(
        "INSERT INTO session_auth_meta(session_key, auth_method, provider, org_id, created_at) VALUES(?, ?, ?, ?, ?) \
         ON CONFLICT(session_key) DO UPDATE SET auth_method = excluded.auth_method, provider = excluded.provider, org_id = excluded.org_id, created_at = excluded.created_at",
        vec![
            text(session_key),
            text(auth_method),
            provider.into(),
            org_id.into(),
            int(auth::now()),
        ],
    );
    if auth_method == "oidc" {
        db.set_session_oidc_provider(session_key, provider);
    } else {
        db.set_session_oidc_provider(session_key, None);
    }
}

fn interactive_link_uid(
    db: &Db,
    process_token: Option<&str>,
    session_key: Option<&str>,
) -> std::result::Result<u32, Reply> {
    if process_token.is_some() {
        return Err(Reply::error(
            "OIDC account links require an interactive browser session",
            403,
        ));
    }
    let uid = auth::identity(db, session_key).id;
    if is_guest_id(uid) {
        return Err(Reply::error("Sign in to Cloud first", 401));
    }
    Ok(uid)
}

fn interactive_link_uid_checked(
    db: &Db,
    process_token: Option<&str>,
    session_key: Option<&str>,
    expected_uid: Option<u32>,
) -> std::result::Result<u32, Reply> {
    let uid = interactive_link_uid(db, process_token, session_key)?;
    auth::check_expected_uid_value(expected_uid, uid)?;
    Ok(uid)
}

pub(crate) fn org_login_allowed(
    db: &Db,
    org_id: &str,
    slug: &str,
    uid: u32,
    sa: Option<&str>,
    is_node: bool,
    session: Option<&str>,
) -> bool {
    if is_node || sa.is_some() {
        return true;
    }
    let disabled = crate::tenancy::break_glass_disabled(db);
    if !get_org_security_policy(db, org_id).sso_only && !(uid == 0 && disabled) {
        return true;
    }
    if let Some(key) = session {
        let rows = db.rows::<SessionMetaRow>(
            "SELECT m.auth_method, m.provider, m.org_id FROM session_auth_meta m
             JOIN org_oidc_providers p ON p.id = m.provider AND p.org_id = m.org_id
             WHERE m.session_key = ? AND m.org_id = ? AND p.enabled = 1 AND m.auth_method = 'oidc'",
            vec![text(key), text(org_id)],
        );
        if !rows.is_empty() {
            return true;
        }
    }
    !(uid == 0 && disabled)
        && check_permission(
            db,
            org_id,
            slug,
            org_id,
            Some("org"),
            None,
            uid,
            "org.owners.manage",
        )
        .allowed
}

/// True if `uid` has a persisted OIDC account link bound to an enabled `org_oidc_providers` row
/// belonging to `org_id` (required for `uid == 0` to access `org_id` when `break_glass_disabled`).
pub(crate) fn user_has_active_org_oidc_binding(db: &Db, org_id: &str, uid: u32) -> bool {
    let has_links = !db
        .rows::<Value>(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='user_oidc_links'",
            vec![],
        )
        .is_empty();
    let has_providers = !db
        .rows::<Value>(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='org_oidc_providers'",
            vec![],
        )
        .is_empty();
    if !has_links || !has_providers {
        return false;
    }
    !db.rows::<Value>(
        "SELECT 1 FROM user_oidc_links l \
         JOIN org_oidc_providers p ON p.id = l.provider_scope AND p.issuer = l.issuer \
         WHERE l.uid = ? AND p.org_id = ? AND p.enabled = 1 LIMIT 1",
        vec![int(uid), text(org_id)],
    )
    .is_empty()
}

pub fn check_org_sso_policy(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    caller: &ApiCaller,
    session_key: Option<&str>,
) -> std::result::Result<(), Reply> {
    let session = caller
        .cred
        .as_ref()
        .map_or(session_key, |c| c.ns.strip_prefix("session."));
    if org_login_allowed(
        db,
        org_id,
        org_slug,
        caller.uid,
        caller.sa_principal.as_deref(),
        caller.cred.as_ref().is_some_and(Credential::is_node),
        session,
    ) {
        Ok(())
    } else {
        Err(Reply::error(
            "Organization requires an active SSO session",
            403,
        ))
    }
}

#[derive(Clone, Deserialize, PartialEq)]
struct OrgOidcRow {
    id: String,
    org_id: String,
    org_slug: String,
    slug: String,
    display_name: String,
    issuer: String,
    client_id: String,
    audience: String,
    jwks_url: Option<String>,
    static_jwks_json: Option<String>,
    verified_domain: Option<String>,
    group_claim: String,
    sync_groups: u8,
    auto_provision: u8,
    allow_classical_rsa: u8,
    enabled: u8,
    created_by: u32,
    created_at: u64,
}

impl OrgOidcRow {
    fn into_record(self) -> OrgOidcProviderRecord {
        let has_static_jwks = self
            .static_jwks_json
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        OrgOidcProviderRecord {
            id: self.id,
            org_id: self.org_id,
            org_slug: self.org_slug,
            slug: self.slug,
            display_name: self.display_name,
            issuer: self.issuer,
            client_id: self.client_id,
            audience: self.audience,
            jwks_url: self.jwks_url,
            has_static_jwks,
            verified_domain: self.verified_domain,
            group_claim: self.group_claim,
            sync_groups: self.sync_groups != 0,
            auto_provision: self.auto_provision != 0,
            allow_classical_rsa: self.allow_classical_rsa != 0,
            enabled: self.enabled != 0,
            created_by: self.created_by,
            created_at: self.created_at,
        }
    }
}

fn list_org_oidc_raw(db: &Db, org_id: &str) -> Vec<OrgOidcRow> {
    db.rows::<OrgOidcRow>(
        "SELECT p.id, p.org_id, o.slug AS org_slug, p.slug, p.display_name, p.issuer, p.client_id, \
         p.audience, p.jwks_url, p.static_jwks_json, p.verified_domain, p.group_claim, \
         p.sync_groups, p.auto_provision, p.allow_classical_rsa, p.enabled, p.created_by, p.created_at \
         FROM org_oidc_providers p JOIN orgs o ON o.id = p.org_id \
         WHERE p.org_id = ? ORDER BY p.slug",
        vec![text(org_id)],
    )
}

fn get_org_oidc_raw(db: &Db, org_id: &str, slug: &str) -> Option<OrgOidcRow> {
    db.rows::<OrgOidcRow>(
        "SELECT p.id, p.org_id, o.slug AS org_slug, p.slug, p.display_name, p.issuer, p.client_id, \
         p.audience, p.jwks_url, p.static_jwks_json, p.verified_domain, p.group_claim, \
         p.sync_groups, p.auto_provision, p.allow_classical_rsa, p.enabled, p.created_by, p.created_at \
         FROM org_oidc_providers p JOIN orgs o ON o.id = p.org_id \
         WHERE p.org_id = ? AND p.slug = ?",
        vec![text(org_id), text(slug)],
    )
    .pop()
}

fn load_instance_oidc_providers(env: &Env) -> Vec<InstanceOidcProviderConfig> {
    let raw = env
        .var("OIDC_PROVIDERS_JSON")
        .ok()
        .map(|v| v.to_string())
        .or_else(|| env.secret("OIDC_PROVIDERS_JSON").ok().map(|v| v.to_string()));
    let Some(raw) = raw.filter(|s| !s.trim().is_empty()) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<InstanceOidcProviderConfig>>(&raw).unwrap_or_default()
}

#[derive(Deserialize)]
struct OidcLinkRow {
    id: String,
    uid: u32,
    provider_scope: String,
    issuer: String,
    subject: String,
    email: Option<String>,
    linked_at: u64,
}

impl From<OidcLinkRow> for LinkedOidcIdentityRecord {
    fn from(r: OidcLinkRow) -> Self {
        Self {
            id: r.id,
            uid: r.uid,
            provider_scope: r.provider_scope,
            issuer: r.issuer,
            subject: r.subject,
            email: r.email,
            linked_at: r.linked_at,
        }
    }
}

fn require_caller(
    db: &Db,
    proc_token: Option<&str>,
    instance_id: Option<&str>,
    key: Option<&str>,
    guest: Option<&str>,
    expected_uid: Option<u32>,
) -> std::result::Result<ApiCaller, Reply> {
    match crate::tenancy::resolve_api_caller_checked(
        db,
        proc_token,
        instance_id,
        key,
        guest,
        expected_uid,
    ) {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(Reply::error("Sign in to Cloud first", 401)),
        Err(r) => Err(r),
    }
}

fn caller_actor_principal(caller: &ApiCaller) -> String {
    caller
        .sa_principal
        .clone()
        .unwrap_or_else(|| format!("user:{}", caller.username))
}

fn require_perm(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    resource_id: &str,
    caller: &ApiCaller,
    permission: &str,
    write: bool,
) -> std::result::Result<(), Reply> {
    crate::iam::require_iam(db, org_id, org_slug, resource_id, caller, permission, write)
        .map(|_| ())
}

fn query_param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty())
}

async fn rate_limit_auth(
    req: &Request,
    env: &Env,
    action: &str,
) -> Result<std::result::Result<(), Reply>> {
    if let Ok(limiter) = env.rate_limiter("LOGIN_LIMIT") {
        let ip = req
            .headers()
            .get("CF-Connecting-IP")?
            .unwrap_or_else(|| "local".into());
        if !limiter.limit(format!("{action}:{ip}")).await?.success {
            return Ok(Err(Reply::error(
                "Too many authentication attempts; please try again later",
                429,
            )));
        }
    }
    Ok(Ok(()))
}

fn parse_bounded_auth_json<T: serde::de::DeserializeOwned>(
    raw: &[u8],
    invalid_msg: &str,
) -> std::result::Result<T, Reply> {
    if raw.len() > MAX_AUTH_BODY_BYTES {
        return Err(Reply::error("Request body exceeds 64 KiB limit", 413));
    }
    serde_json::from_slice::<T>(raw).map_err(|_| Reply::error(invalid_msg, 400))
}

pub(crate) async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    req: &mut Request,
    max_bytes: usize,
    invalid_msg: &str,
) -> Result<std::result::Result<T, Reply>> {
    let raw = match read_bounded_request_bytes(req, max_bytes).await? {
        Ok(b) => b,
        Err(r) => return Ok(Err(r)),
    };
    Ok(serde_json::from_slice::<T>(&raw).map_err(|_| Reply::error(invalid_msg, 400)))
}

// ---------------------------------------------------------------------------
// Public / Top-Level `/api/cloud/auth/*` & `/api/cloud/oidc/*` Router
// ---------------------------------------------------------------------------

#[allow(
    clippy::too_many_arguments,
    reason = "shared top-route signature dispatched from tenancy alongside catalog/org_invites/publisher_keys"
)]
pub async fn handle_top_route(
    req: &mut Request,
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
    let url = req.url()?;
    let https = auth::is_https_request(req, &url)?;

    match (method, segs) {
        // POST /api/cloud/auth/sa-token — RFC 9964 ML-DSA-87 JWT assertion -> short-lived ServiceAuth v2 token
        (Method::Post, ["auth", "sa-token"]) => {
            if let Err(r) = rate_limit_auth(req, env, "sa-token").await? {
                return Ok(Some(r));
            }
            let raw = match read_bounded_request_bytes(req, MAX_AUTH_BODY_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let body: SaTokenExchangeReq = match parse_bounded_auth_json(
                &raw,
                "Invalid service account token exchange request",
            ) {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if body.grant_type != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
                return Ok(Some(Reply::error("Unsupported grant_type", 400)));
            }
            let parsed = match parse_jwt_unverified(&body.assertion) {
                Ok(p) => p,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };
            if parsed.header.alg != JWT_ALG_ML_DSA_87 {
                return Ok(Some(Reply::error(
                    "Service account assertions must use ML-DSA-87 (RFC 9964)",
                    401,
                )));
            }
            if is_varlink_scoped_jwt(&parsed) {
                return Ok(Some(Reply::error(
                    "Varlink-scoped JWTs cannot be exchanged at /api/cloud/auth/sa-token",
                    401,
                )));
            }
            let Some(kid) = parsed.header.kid.clone().filter(|s| !s.is_empty()) else {
                return Ok(Some(Reply::error("JWT header missing 'kid'", 400)));
            };
            let now = auth::now();
            let Some(audience) = env
                .var("SA_TOKEN_AUDIENCE")
                .ok()
                .map(|v| v.to_string())
                .filter(|v| !v.trim().is_empty())
            else {
                return Ok(Some(Reply::error(
                    "SA_TOKEN_AUDIENCE is required for service account assertions",
                    503,
                )));
            };
            let claims = match validate_jwt_claims(&parsed.claims, None, Some(&audience), None, now)
            {
                Ok(c) => c,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };
            if let Err(msg) = validate_jwt_bounded_lifetime(&claims, SA_TOKEN_MAX_TTL_SECS, now) {
                return Ok(Some(Reply::error(msg, 401)));
            }
            if claims.iss != claims.sub {
                return Ok(Some(Reply::error("Service account JWT requires iss == sub", 401)));
            }

            // Step 1: Read key & SA metadata synchronously.
            let lookup = crate::db::transact(state, {
                let kid = kid.clone();
                let iss = claims.iss.clone();
                move |db| {
                    let Some(krec) = get_sa_key_by_kid(db, &kid) else {
                        return (Err(Reply::error("Unknown service account key", 401)), false);
                    };
                    if krec.algorithm != JWT_ALG_ML_DSA_87 {
                        return (
                            Err(Reply::error("Service account key is not ML-DSA-87", 401)),
                            false,
                        );
                    }
                    if krec.revoked {
                        return (Err(Reply::error("Service account key has been revoked", 401)), false);
                    }
                    if krec.expires_at.is_some_and(|exp| auth::now() >= exp) {
                        return (Err(Reply::error("Service account key has expired", 401)), false);
                    }
                    let Some(sa) = get_service_account_by_id(db, &krec.sa_id) else {
                        return (Err(Reply::error("Service account not found", 401)), false);
                    };
                    if sa.disabled {
                        return (Err(Reply::error("Service account is disabled", 403)), false);
                    }
                    if iss != sa.email && iss != sa.id && iss != sa.principal {
                        return (
                            Err(Reply::error(
                                "JWT iss/sub does not match service account key owner",
                                401,
                            )),
                            false,
                        );
                    }
                    (Ok((org_policy_epoch(db, &sa.org_id), sa, krec)), false)
                }
            })?;
            let (epoch, sa, verified_key) = match lookup {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };

            // Step 2: Verify RFC 9964 ML-DSA-87 JWS signature (empty context b"").
            let sig_ok = verify_ml_dsa_87_jwk(
                &verified_key.public_jwk,
                &parsed.signing_input,
                &parsed.signature_b64,
            );
            if !sig_ok {
                return Ok(Some(Reply::error("Invalid ML-DSA-87 JWT signature", 401)));
            }

            // Step 3: Enforce JTI replay protection, mint ServiceAuth v2 token, record audit log.
            let reply = api::run(state, move |db| {
                let now = auth::now();
                if !key_is_current(db, &verified_key, now) || !sa_is_current(db, &sa, epoch) {
                    return Reply::error("Service account or key policy changed", 403);
                }
                let claims = match validate_jwt_claims(
                    &parsed.claims,
                    Some(&claims.iss),
                    Some(&audience),
                    None,
                    now,
                ) {
                    Ok(c) => c,
                    Err(e) => return Reply::error(&e, 401),
                };
                if let Err(msg) =
                    validate_jwt_bounded_lifetime(&claims, SA_TOKEN_MAX_TTL_SECS, now)
                {
                    return Reply::error(msg, 401);
                }
                if let Some(jti) = claims.jti.as_deref().filter(|s| !s.is_empty())
                    && jti_exists_in_domain(db, &format!("varlink:{}", sa.org_id), &claims.iss, jti)
                {
                    return Reply::error(
                        "JWT assertion jti was already consumed at /api/varlink/authorize",
                        401,
                    );
                }
                let trust_domain = format!("sa-key:{}", sa.org_id);
                if let Err(r) = consume_assertion(db, &trust_domain, &claims, now) {
                    return r;
                }
                let ttl = claims.exp.saturating_sub(now).min(SA_TOKEN_MAX_TTL_SECS);
                match mint_sa_credential(db, &sa, body.scope, body.instance_id, Some(ttl)) {
                    Ok(v) => {
                        record_audit(
                            db,
                            &sa.org_id,
                            sa.posix_uid,
                            &sa.principal,
                            "sa.token.exchange_jwt",
                            &sa.id,
                            "allow",
                            &format!("kid={kid}"),
                        );
                        Reply::ok(v)
                    }
                    Err(r) => r,
                }
            })?;
            Ok(Some(reply))
        }

        // POST /api/cloud/auth/workload-token — k8s / CF Container / OIDC JWT -> SA ServiceAuth v2 token
        (Method::Post, ["auth", "workload-token"]) => {
            if let Err(r) = rate_limit_auth(req, env, "workload-token").await? {
                return Ok(Some(r));
            }
            let raw = match read_bounded_request_bytes(req, MAX_AUTH_BODY_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let body: WorkloadTokenExchangeReq = match parse_bounded_auth_json(
                &raw,
                "Invalid workload token exchange request",
            ) {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if !valid_slug(&body.org_slug) || !valid_slug(&body.sa_slug) {
                return Ok(Some(Reply::error("Invalid org_slug or sa_slug", 400)));
            }
            let parsed = match parse_jwt_unverified(&body.subject_token) {
                Ok(p) => p,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };
            let now = auth::now();
            let claims = match validate_jwt_claims(&parsed.claims, None, None, None, now) {
                Ok(c) => c,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };
            if let Err(msg) = validate_jwt_bounded_lifetime(&claims, WORKLOAD_JWT_MAX_TTL_SECS, now)
            {
                return Ok(Some(Reply::error(msg, 401)));
            }

            let lookup = crate::db::transact(state, {
                let org_slug = body.org_slug.clone();
                let sa_slug = body.sa_slug.clone();
                let iss = claims.iss.clone();
                let sub = claims.sub.clone();
                move |db| {
                    let Some(org) = get_org_by_slug(db, &org_slug) else {
                        return (Err(Reply::error("Organization not found", 404)), false);
                    };
                    let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                        return (Err(Reply::error("Service account not found", 404)), false);
                    };
                    if sa.disabled {
                        return (Err(Reply::error("Service account is disabled", 403)), false);
                    }
                    let matched: Vec<WiRow> = list_wi_bindings_raw(db, &sa.id)
                        .into_iter()
                        .filter(|w| w.issuer == iss && workload_subject_matches(&w.subject_pattern, &sub))
                        .collect();
                    if matched.is_empty() {
                        return (
                            Err(Reply::error(
                                "No matching Workload Identity binding for issuer and subject",
                                403,
                            )),
                            false,
                        );
                    }
                    (Ok((org_policy_epoch(db, &sa.org_id), sa, matched)), false)
                }
            })?;
            let (epoch, sa, bindings) = match lookup {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };

            let mut verified_binding = None;
            for b in bindings.into_iter().take(MAX_WI_BINDINGS_PER_EXCHANGE) {
                let allow_rsa = b.allow_classical_rsa != 0;
                if !jwt_alg_allowed(&parsed.header.alg, allow_rsa) {
                    continue;
                }
                if b.audience.is_empty()
                    || validate_jwt_claims(
                        &parsed.claims,
                        Some(&b.issuer),
                        Some(&b.audience),
                        None,
                        now,
                    )
                    .is_err()
                {
                    continue;
                }
                if let Some(jwks) =
                    resolve_jwks(b.static_jwks_json.as_deref(), b.jwks_url.as_deref()).await
                    && verify_jwt_with_jwks(&jwks, &parsed, allow_rsa).await
                {
                    verified_binding = Some(b);
                    break;
                }
            }
            let Some(binding) = verified_binding else {
                return Ok(Some(Reply::error(
                    "Workload Identity JWT signature or audience verification failed",
                    401,
                )));
            };

            let reply = api::run(state, move |db| {
                let now = auth::now();
                if !list_wi_bindings_raw(db, &sa.id).contains(&binding)
                    || !sa_is_current(db, &sa, epoch)
                {
                    return Reply::error("Workload identity policy changed", 403);
                }
                let claims = match validate_jwt_claims(
                    &parsed.claims,
                    Some(&binding.issuer),
                    Some(&binding.audience),
                    None,
                    now,
                ) {
                    Ok(c) => c,
                    Err(e) => return Reply::error(&e, 401),
                };
                let trust_domain = workload_trust_domain(
                    &sa.org_id,
                    binding.jwks_url.as_deref(),
                    binding.static_jwks_json.as_deref(),
                );
                if let Err(r) = consume_assertion(db, &trust_domain, &claims, now) {
                    return r;
                }
                let binding_id = binding.id;
                match mint_sa_credential(
                    db,
                    &sa,
                    body.scope,
                    body.instance_id,
                    Some(SA_TOKEN_DEFAULT_TTL_SECS.min(claims.exp - now)),
                ) {
                    Ok(mut v) => {
                        v["workload_binding_id"] = json!(binding_id);
                        v["workload_subject"] = json!(claims.sub);
                        record_audit(
                            db,
                            &sa.org_id,
                            sa.posix_uid,
                            &sa.principal,
                            "sa.token.exchange_workload",
                            &sa.id,
                            "allow",
                            &format!("binding={binding_id} sub={}", claims.sub),
                        );
                        Reply::ok(v)
                    }
                    Err(r) => r,
                }
            })?;
            Ok(Some(reply))
        }

        // GET /api/cloud/oidc/providers[?org=<slug>]
        (Method::Get, ["oidc", "providers"]) => {
            let org_filter = query_param(&url, "org");
            let instance_providers = load_instance_oidc_providers(env);
            let reply = api::run(state, move |db| {
                let mut out: Vec<PublicOidcProviderInfo> = instance_providers
                    .into_iter()
                    .map(|p| PublicOidcProviderInfo {
                        layer: "instance".into(),
                        slug: p.slug,
                        org_slug: None,
                        display_name: p.display_name,
                        issuer: p.issuer,
                        client_id: p.client_id,
                        verified_domain: None,
                        allow_classical_rsa: p.allow_classical_rsa,
                    })
                    .collect();
                if let Some(ref oslug) = org_filter
                    && valid_slug(oslug)
                    && let Some(org) = get_org_by_slug(db, oslug)
                {
                    for p in list_org_oidc_raw(db, &org.id) {
                        if p.enabled != 0 {
                            out.push(PublicOidcProviderInfo {
                                layer: "org".into(),
                                slug: p.slug,
                                org_slug: Some(org.slug.clone()),
                                display_name: p.display_name,
                                issuer: p.issuer,
                                client_id: p.client_id,
                                verified_domain: p.verified_domain,
                                allow_classical_rsa: p.allow_classical_rsa != 0,
                            });
                        }
                    }
                }
                Reply::ok(json!({ "providers": out }))
            })?;
            Ok(Some(reply))
        }

        // GET /api/cloud/oidc/links
        (Method::Get, ["oidc", "links"]) => {
            let reply = api::run(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                if caller.sa_principal.is_some() {
                    return Reply::error("Service accounts do not hold human OIDC links", 400);
                }
                let links: Vec<LinkedOidcIdentityRecord> = db
                    .rows::<OidcLinkRow>(
                        "SELECT id, uid, provider_scope, issuer, subject, email, linked_at \
                         FROM user_oidc_links WHERE uid = ? ORDER BY linked_at DESC",
                        vec![int(caller.uid)],
                    )
                    .into_iter()
                    .map(Into::into)
                    .collect();
                Reply::ok(json!({ "links": links }))
            })?;
            Ok(Some(reply))
        }

        // DELETE /api/cloud/oidc/links/:id
        (Method::Delete, ["oidc", "links", link_id]) => {
            let link_id = (*link_id).to_owned();
            let reply = api::run(state, move |db| {
                let uid = match interactive_link_uid_checked(
                    db,
                    proc_token.as_deref(),
                    key.as_deref(),
                    expected_uid,
                ) {
                    Ok(uid) => uid,
                    Err(r) => return r,
                };
                db.run(
                    "DELETE FROM user_oidc_links WHERE id = ? AND uid = ?",
                    vec![text(&link_id), int(uid)],
                );
                Reply::ok(json!({ "unlinked": link_id }))
            })?;
            Ok(Some(reply))
        }

        // POST /api/cloud/oidc/exchange — Layer 1 (Instance) or Layer 2 (Org) OIDC JWT verification,
        // account linking, SSO login cookie issuance, and OIDC group-claim -> Org group sync!
        (Method::Post, ["oidc", "exchange"]) => {
            if let Err(r) = rate_limit_auth(req, env, "oidc-exchange").await? {
                return Ok(Some(r));
            }
            let raw = match read_bounded_request_bytes(req, MAX_AUTH_BODY_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let body: OidcExchangeReq =
                match parse_bounded_auth_json(&raw, "Invalid OIDC exchange request") {
                    Ok(b) => b,
                    Err(r) => return Ok(Some(r)),
                };
            if body.link_to_current_user {
                let cookie = key.clone();
                let token = proc_token.clone();
                if let Err(reply) = crate::db::transact(state, move |db| {
                    (
                        interactive_link_uid_checked(
                            db,
                            token.as_deref(),
                            cookie.as_deref(),
                            expected_uid,
                        ),
                        false,
                    )
                })? {
                    return Ok(Some(reply));
                }
            }
            if !valid_slug(&body.provider_slug) {
                return Ok(Some(Reply::error("Invalid provider_slug", 400)));
            }
            let parsed = match parse_jwt_unverified(&body.id_token) {
                Ok(p) => p,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };

            struct ResolvedProvider {
                verified_provider: Option<OrgOidcRow>,
                scope_label: String,
                org_id: Option<String>,
                org_slug: Option<String>,
                issuer: String,
                client_id: String,
                extra_audiences: Vec<String>,
                jwks_url: Option<String>,
                static_jwks_json: Option<String>,
                verified_domain: Option<String>,
                group_claim: Option<String>,
                sync_groups: bool,
                auto_provision: bool,
                allow_classical_rsa: bool,
            }

            let resolved = if let Some(ref oslug) = body.org_slug {
                if !valid_slug(oslug) {
                    return Ok(Some(Reply::error("Invalid org_slug", 400)));
                }
                let oslug_c = oslug.clone();
                let pslug_c = body.provider_slug.clone();
                let found = crate::db::transact(state, move |db| {
                    let Some(org) = get_org_by_slug(db, &oslug_c) else {
                        return (Err(Reply::error("Organization not found", 404)), false);
                    };
                    let Some(p) = get_org_oidc_raw(db, &org.id, &pslug_c) else {
                        return (Err(Reply::error("Organization OIDC provider not found", 404)), false);
                    };
                    if p.enabled == 0 {
                        return (Err(Reply::error("Organization OIDC provider is disabled", 403)), false);
                    }
                    let extra_audiences = if !p.audience.is_empty() && p.audience != p.client_id {
                        vec![p.audience.clone()]
                    } else {
                        Vec::new()
                    };
                    (
                        Ok(ResolvedProvider {
                            verified_provider: Some(p.clone()),
                            scope_label: p.id,
                            org_id: Some(org.id),
                            org_slug: Some(org.slug),
                            issuer: p.issuer,
                            client_id: p.client_id,
                            extra_audiences,
                            jwks_url: p.jwks_url,
                            static_jwks_json: p.static_jwks_json,
                            verified_domain: p.verified_domain,
                            group_claim: Some(p.group_claim),
                            sync_groups: p.sync_groups != 0,
                            auto_provision: p.auto_provision != 0,
                            allow_classical_rsa: p.allow_classical_rsa != 0,
                        }),
                        false,
                    )
                })?;
                match found {
                    Ok(v) => v,
                    Err(r) => return Ok(Some(r)),
                }
            } else {
                let Some(inst_p) = load_instance_oidc_providers(env)
                    .into_iter()
                    .find(|p| p.slug == body.provider_slug)
                else {
                    return Ok(Some(Reply::error("Instance OIDC provider not found", 404)));
                };
                let extra_audiences = inst_p
                    .audience
                    .filter(|a| !a.is_empty() && a != &inst_p.client_id)
                    .into_iter()
                    .collect();
                let static_str = inst_p
                    .static_jwks
                    .as_ref()
                    .and_then(|v| serde_json::to_string(v).ok());
                ResolvedProvider {
                    verified_provider: None,
                    scope_label: format!("instance:{}", inst_p.slug),
                    org_id: None,
                    org_slug: None,
                    issuer: inst_p.issuer,
                    client_id: inst_p.client_id,
                    extra_audiences,
                    jwks_url: inst_p.jwks_url,
                    static_jwks_json: static_str,
                    verified_domain: None,
                    group_claim: None,
                    sync_groups: false,
                    auto_provision: inst_p.auto_provision,
                    allow_classical_rsa: inst_p.allow_classical_rsa,
                }
            };

            if !jwt_alg_allowed(&parsed.header.alg, resolved.allow_classical_rsa) {
                return Ok(Some(Reply::error(
                    "OIDC provider requires ML-DSA-87 tokens (enable allow_classical_rsa for PS384/RS384/RS256 fallback)",
                    401,
                )));
            }

            let now = auth::now();
            let extra_aud_refs: Vec<&str> =
                resolved.extra_audiences.iter().map(String::as_str).collect();
            let claims = match validate_oidc_id_token_claims(
                &parsed.claims,
                &resolved.issuer,
                &resolved.client_id,
                &extra_aud_refs,
                resolved.group_claim.as_deref(),
                now,
            ) {
                Ok(c) => c,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };
            if let Err(msg) = validate_oidc_token_ttl(&parsed.claims, claims.exp, now) {
                return Ok(Some(Reply::error(msg, 401)));
            }
            let oidc_jti = parsed
                .claims
                .get("jti")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if let Some(ref req_dom) = resolved.verified_domain {
                let ok = verified_domain(&parsed.claims, claims.email.as_deref(), req_dom);
                if !ok {
                    return Ok(Some(Reply::error(
                        "OIDC email does not match organization verified_domain",
                        403,
                    )));
                }
            }
            let Some(jwks) = resolve_jwks(
                resolved.static_jwks_json.as_deref(),
                resolved.jwks_url.as_deref(),
            )
            .await
            else {
                return Ok(Some(Reply::error("Unable to load OIDC provider JWKS", 502)));
            };
            if !verify_jwt_with_jwks(&jwks, &parsed, resolved.allow_classical_rsa).await {
                return Ok(Some(Reply::error("OIDC ID token signature verification failed", 401)));
            }

            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let mut drain_tenant: Option<String> = None;
                let reply = (|| -> Reply {
                    let now = auth::now();
                    if now >= claims.exp {
                        return Reply::error("OIDC token expired during verification", 401);
                    }
                    if let Err(msg) = validate_oidc_token_ttl(&parsed.claims, claims.exp, now) {
                        return Reply::error(msg, 401);
                    }
                    if let Some(p) = &resolved.verified_provider
                        && get_org_oidc_raw(db, &p.org_id, &p.slug).as_ref() != Some(p)
                    {
                        return Reply::error("OIDC provider changed during verification", 403);
                    }
                    if let Err(r) = consume_oidc_id_token_db(
                        db,
                        &resolved.scope_label,
                        &claims.iss,
                        oidc_jti.as_deref(),
                        &body.id_token,
                        claims.exp,
                        now,
                    ) {
                        return r;
                    }
                    let existing_link = db
                        .rows::<OidcLinkRow>(
                            "SELECT id, uid, provider_scope, issuer, subject, email, linked_at \
                             FROM user_oidc_links WHERE provider_scope = ? AND issuer = ? AND subject = ?",
                            vec![text(&resolved.scope_label), text(&claims.iss), text(&claims.sub)],
                        )
                        .pop();

                    // Mode A: Link this verified OIDC subject to the currently signed-in global user!
                    if body.link_to_current_user {
                        let uid = match interactive_link_uid_checked(
                            db,
                            proc_token.as_deref(),
                            key.as_deref(),
                            expected_uid,
                        ) {
                            Ok(uid) => uid,
                            Err(r) => return r,
                        };
                        if let Err(r) = validate_oidc_mode_a_link_db(
                            db,
                            resolved.org_id.as_deref(),
                            resolved.auto_provision,
                            uid,
                        ) {
                            return r;
                        }
                        if let Some(ref ex) = existing_link
                            && ex.uid != uid
                        {
                            return Reply::error("OIDC identity is already linked to another account", 409);
                        }
                        let link_id = existing_link
                            .as_ref()
                            .map(|e| e.id.clone())
                            .unwrap_or_else(|| format!("oidc-{}", &auth::random_token()[..16]));
                        let now = auth::now();
                        db.run(
                            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, email, linked_at) \
                             VALUES(?, ?, ?, ?, ?, ?, ?) \
                             ON CONFLICT(provider_scope, issuer, subject) DO UPDATE SET email = excluded.email, provider_scope = excluded.provider_scope",
                            vec![
                                text(&link_id),
                                int(uid),
                                text(&resolved.scope_label),
                                text(&claims.iss),
                                text(&claims.sub),
                                claims.email.as_deref().into(),
                                int(now),
                            ],
                        );
                        if let Some(ref oid) = resolved.org_id {
                            record_audit(
                                db,
                                oid,
                                uid,
                                &format!("user:{}", db.username(uid)),
                                "oidc.identity.link",
                                &resolved.scope_label,
                                "allow",
                                &format!("sub={}", claims.sub),
                            );
                        }
                        return Reply::ok(json!({
                            "linked": true,
                            "link": LinkedOidcIdentityRecord {
                                id: link_id,
                                uid,
                                provider_scope: resolved.scope_label,
                                issuer: claims.iss,
                                subject: claims.sub,
                                email: claims.email,
                                linked_at: now,
                            },
                        }));
                    }

                    // Mode B: Sign in (or auto-provision global user + link), sync org groups, issue SSO cookie!
                    let personal_org_owner = resolved
                        .org_id
                        .as_deref()
                        .and_then(|oid| crate::tenancy::get_org_view_by_id(db, oid))
                        .filter(|ov| ov.is_personal)
                        .map(|ov| ov.owner_uid);
                    let (uid, provisioned) = if let Some(link) = existing_link {
                        let Some((_, u)) = db.user_by_id(link.uid) else {
                            return Reply::error("Linked cloud account no longer exists", 403);
                        };
                        if u.locked {
                            return Reply::error("Cloud account is locked", 403);
                        }
                        if let Some(owner_uid) = personal_org_owner
                            && owner_uid != Some(link.uid)
                        {
                            return Reply::error(
                                "Personal workspaces cannot add external members via OIDC",
                                403,
                            );
                        }
                        (link.uid, false)
                    } else {
                        if personal_org_owner.is_some() {
                            return Reply::error(
                                "OIDC auto-provisioning is disabled for personal workspaces",
                                403,
                            );
                        }
                        if !resolved.auto_provision {
                            return Reply::error(
                                "No cloud account linked to this OIDC identity and auto-provisioning is disabled",
                                403,
                            );
                        }
                        let base = sanitize_oidc_username(
                            claims.preferred_username.as_deref(),
                            claims.email.as_deref(),
                            &claims.sub,
                        );
                        let mut chosen = base.clone();
                        let mut n = 1u32;
                        while db.user(&chosen).is_some() || db.group(&chosen).is_some() {
                            chosen = format!("{base}-{n}");
                            n += 1;
                        }
                        let home = format!("/guest/{chosen}");
                        let gid = db.next_id(Id::Group);
                        db.set_group(&chosen, gid);
                        let new_uid = db.next_id(Id::User);
                        // OIDC auto-provisioned accounts start in explicit `keyless = true` state with
                        // an immutable `user_id` until enrolled via `POST /api/cloud-auth/enroll-vault`.
                        db.set_user(
                            &chosen,
                            &User {
                                id: new_uid,
                                group: gid,
                                groups: [GUEST].into(),
                                home: home.clone(),
                                locked: false,
                                salt: String::new(),
                                hash: String::new(),
                            },
                        );
                        db.init_keyless_pqc_user(new_uid, &auth::new_user_id(), auth::now());
                        let profile = crate::iam::ensure_oslogin_profile(db, new_uid);
                        let (home_uid, home_gid) = profile
                            .as_ref()
                            .map(|p| (p.posix_uid, p.posix_gid))
                            .unwrap_or((new_uid, gid));
                        if db.node("/guest").is_some_and(|nd| nd.directory) && db.node(&home).is_none() {
                            db.set_node(&home, &Node::directory(home_uid, home_gid, 0o700));
                        }
                        let link_id = format!("oidc-{}", &auth::random_token()[..16]);
                        db.run(
                            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, email, linked_at) \
                             VALUES(?, ?, ?, ?, ?, ?, ?)",
                            vec![
                                text(&link_id),
                                int(new_uid),
                                text(&resolved.scope_label),
                                text(&claims.iss),
                                text(&claims.sub),
                                claims.email.as_deref().into(),
                                int(auth::now()),
                            ],
                        );
                        (new_uid, true)
                    };

                    // Ensure org membership & optional OIDC group-claim -> Org group sync (enqueuing
                    // durable volume revocations if group removal or deny-group addition drops access).
                    let mut synced_groups = Vec::new();
                    if let (Some(org_id), Some(org_slug)) =
                        (resolved.org_id.as_deref(), resolved.org_slug.as_deref())
                    {
                        let (synced, tenant) = match sync_oidc_login_org_membership_db(
                            db,
                            org_id,
                            org_slug,
                            uid,
                            &resolved.scope_label,
                            resolved.sync_groups,
                            resolved.auto_provision,
                            &claims.groups,
                        ) {
                            Ok(v) => v,
                            Err(r) => return r,
                        };
                        synced_groups = synced;
                        drain_tenant = tenant;
                        let uname = db.username(uid);
                        record_audit(
                            db,
                            org_id,
                            uid,
                            &format!("user:{uname}"),
                            "oidc.session.login",
                            &format!("org:{org_slug}"),
                            "allow",
                            &format!("provider={} synced_groups={:?}", resolved.scope_label, synced_groups),
                        );
                    }

                    let (mut sess_body, session_token) = auth::issue(db, key.as_deref(), uid);
                    let new_key = auth::token_hash(&session_token);
                    record_session_auth_meta(
                        db,
                        &new_key,
                        "oidc",
                        Some(&resolved.scope_label),
                        resolved.org_id.as_deref(),
                    );
                    sess_body["signed_in"] = json!(true);
                    sess_body["auth_method"] = json!("oidc");
                    sess_body["provider"] = json!(resolved.scope_label);
                    sess_body["provisioned"] = json!(provisioned);
                    sess_body["synced_groups"] = json!(synced_groups);
                    let pqc = crate::api::ensure_user_pqc_row(db, uid);
                    sess_body["user_id"] = json!(pqc.user_id);
                    sess_body["key_version"] = json!(pqc.key_version);
                    sess_body["keyless"] = json!(pqc.keyless);
                    sess_body["ml_kem_1024_pk_b64"] = json!(pqc.ml_kem_1024_pk_b64);
                    sess_body["ml_dsa_87_pk_b64"] = json!(pqc.ml_dsa_87_pk_b64);
                    if !pqc.keyless {
                        sess_body["recovery_salt_b64"] =
                            json!(crate::api::effective_recovery_salt_b64(&pqc));
                    }
                    Reply::ok(sess_body).cookie(auth::cookie(https, &session_token, auth::TTL))
                })();
                let commit = reply.commit;
                let drain = if commit { drain_tenant } else { None };
                ((reply, drain), commit)
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(Some(reply))
        }

        _ => Ok(None),
    }
}

/// Ensure org membership and reconcile OIDC-synced org groups inside the caller's SQLite
/// transaction, enqueuing durable volume key revocations if group removal or deny-group addition
/// transitions effective volume access `allowed -> denied` (H3), and failing closed when
/// `auto_provision` is `false` for non-members (H4).
#[allow(clippy::too_many_arguments)]
fn sync_oidc_login_org_membership_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    uid: u32,
    provider_scope: &str,
    sync_groups: bool,
    auto_provision: bool,
    claimed_groups: &[String],
) -> std::result::Result<(Vec<String>, Option<String>), Reply> {
    let now = auth::now();
    let needs_member = member_role(db, org_id, uid).is_none();
    if needs_member
        && crate::tenancy::get_org_view_by_id(db, org_id).is_some_and(|ov| ov.is_personal)
    {
        // Never add members to single-owner personal workspaces via OIDC login sync.
        return Err(Reply::error(
            "Personal workspaces cannot add external members via OIDC",
            403,
        ));
    }
    if needs_member && !auto_provision {
        return Err(Reply::error(
            "Organization membership is required when OIDC auto_provision is disabled",
            403,
        ));
    }
    let before_snap = (sync_groups || needs_member)
        .then(|| crate::tenancy::snapshot_org_user_volume_access(db, org_id, org_slug, uid));
    let mut changed = needs_member;
    if needs_member {
        db.run(
            "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, 'viewer', ?)",
            vec![text(org_id), int(uid), int(now)],
        );
    }
    let mut synced_groups = Vec::new();
    if sync_groups {
        let (updated, synced) =
            reconcile_provider_groups(db, org_id, uid, provider_scope, claimed_groups);
        changed |= updated;
        synced_groups = synced;
    }
    let mut drain_tenant = None;
    if changed {
        let epoch = bump_policy_epoch(db, org_id);
        let _ = revoke_stale_org_credentials(db, org_id, epoch, Some(uid));
        if let Some(snap) = before_snap {
            let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, snap);
            if !lost.is_empty() {
                drain_tenant = Some(os_cloud_iam::tenancy::org_tenant_name(org_slug));
            }
        }
    }
    Ok((synced_groups, drain_tenant))
}

// ---------------------------------------------------------------------------
// Org-Scoped `/api/cloud/orgs/:org/{service-accounts,security-policy,oidc,audit}` Router
// ---------------------------------------------------------------------------

fn parse_impersonate_sa_req(bytes: &[u8]) -> std::result::Result<ImpersonateSaReq, Reply> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(ImpersonateSaReq {
            ttl_secs: None,
            instance_id: None,
            scope: None,
        });
    }
    serde_json::from_slice::<ImpersonateSaReq>(bytes)
        .map_err(|_| Reply::error("Invalid service account impersonation request", 400))
}

/// Revoke ALL browser sessions (including `sessions` rows, `unlock_share`, expiries, fds,
/// session-scoped credentials, and `session_auth_meta`) bound to an OIDC provider ID inside the
/// active DB transaction so revoked OIDC cookies immediately fail on ALL endpoints (PAT management,
/// ordinary session lookup, unlock-share, etc.).
///
/// Also sweeps legacy metadata-less sessions (`sessions.oidc_provider_id IS NULL` and absent/null
/// provider in `session_auth_meta`) for ANY user linked to `provider_id` (both keyless and
/// vault-enrolled) and for orphaned keyless users, while NEVER touching sessions explicitly issued
/// by a different OIDC provider (`s.oidc_provider_id != ?` or `m.provider != ?`) or explicit
/// non-OIDC PQC sessions (`m.auth_method != 'oidc'`) (Additional High 4).
fn revoke_oidc_provider_sessions(db: &mut Db, provider_id: &str) {
    #[derive(Deserialize)]
    struct SessionKeyRow {
        session_key: String,
    }
    let session_keys = db.rows::<SessionKeyRow>(
        "SELECT session_key FROM session_auth_meta WHERE provider = ? \
         UNION \
         SELECT key AS session_key FROM sessions WHERE oidc_provider_id = ? \
         UNION \
         SELECT s.key AS session_key \
         FROM sessions s \
         JOIN user_oidc_links l ON l.uid = s.uid \
         LEFT JOIN session_auth_meta m ON m.session_key = s.key \
         WHERE l.provider_scope = ? \
           AND s.oidc_provider_id IS NULL \
           AND (m.session_key IS NULL OR (m.auth_method = 'oidc' AND m.provider IS NULL)) \
         UNION \
         SELECT s.key AS session_key \
         FROM sessions s \
         JOIN user_pqc_keys k ON k.uid = s.uid \
         LEFT JOIN session_auth_meta m ON m.session_key = s.key \
         WHERE k.keyless = 1 \
           AND s.oidc_provider_id IS NULL \
           AND (m.session_key IS NULL OR (m.auth_method = 'oidc' AND m.provider IS NULL)) \
           AND NOT EXISTS ( \
             SELECT 1 FROM user_oidc_links l \
             JOIN org_oidc_providers p ON p.id = l.provider_scope \
             WHERE l.uid = s.uid AND p.enabled = 1 AND p.id != ? \
           ) \
           AND NOT EXISTS ( \
             SELECT 1 FROM user_oidc_links l \
             WHERE l.uid = s.uid AND l.provider_scope LIKE 'instance:%' \
           )",
        vec![
            text(provider_id),
            text(provider_id),
            text(provider_id),
            text(provider_id),
        ],
    );
    for row in &session_keys {
        let session_ns = format!("session.{}", row.session_key);
        let creds = db.rows::<Credential>(
            "SELECT * FROM credentials WHERE ns = ?",
            vec![text(&session_ns)],
        );
        for cred in creds {
            db.revoke(&cred.ns, &cred.token);
        }
        db.delete_session(&row.session_key);
    }
    db.run(
        "DELETE FROM session_auth_meta WHERE provider = ?",
        vec![text(provider_id)],
    );
}

#[allow(clippy::too_many_arguments)]
fn upsert_org_oidc_provider_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    caller_uid: u32,
    slug: &str,
    display_name: &str,
    issuer: &str,
    client_id: &str,
    audience: &str,
    jwks_url: Option<&str>,
    static_json: Option<&str>,
    verified_domain: Option<&str>,
    group_claim: &str,
    sync_groups: bool,
    auto_provision: bool,
    allow_classical_rsa: bool,
    enabled: bool,
) -> (OrgOidcProviderRecord, bool) {
    let now = auth::now();
    let existing = get_org_oidc_raw(db, org_id, slug);
    let trust_changed = existing.as_ref().is_some_and(|old| {
        old.issuer != issuer
            || old.client_id != client_id
            || old.audience != audience
            || old.jwks_url.as_deref() != jwks_url
            || old.static_jwks_json.as_deref() != static_json
            || old.verified_domain.as_deref() != verified_domain
            || (old.allow_classical_rsa != 0) != allow_classical_rsa
    });
    let group_policy_changed = trust_changed
        || existing.as_ref().is_some_and(|old| {
            old.group_claim != group_claim || (old.sync_groups != 0) != sync_groups
        });
    let enabled_changed = existing
        .as_ref()
        .is_some_and(|old| (old.enabled != 0) != enabled);
    let disabled_now = enabled_changed && !enabled;

    let before_snap = (existing.is_some() && (group_policy_changed || disabled_now)).then(|| {
        crate::tenancy::snapshot_org_volume_access(db, org_id, org_slug, None, &["*".to_owned()])
    });

    let id = if let Some(ref old) = existing {
        if trust_changed {
            // Rotate provider ID so old user_oidc_links, SSO sessions (including `sessions` rows
            // and orphaned keyless OIDC sessions), and synced group memberships can never survive
            // a trust-domain / JWKS / RSA change. Revoke sessions BEFORE deleting `user_oidc_links`
            // so orphaned keyless sessions linked to `old.id` are discovered and deleted too!
            revoke_oidc_provider_sessions(db, &old.id);
            db.run(
                "DELETE FROM user_oidc_links WHERE provider_scope = ?",
                vec![text(&old.id)],
            );
            db.run(
                "DELETE FROM org_group_members WHERE source_kind = 'oidc' AND provider_id = ?",
                vec![text(&old.id)],
            );
            db.run(
                "DELETE FROM org_oidc_providers WHERE id = ?",
                vec![text(&old.id)],
            );
            format!("idp-{}", auth::random_token())
        } else {
            if group_policy_changed || disabled_now {
                db.run(
                    "DELETE FROM org_group_members WHERE source_kind = 'oidc' AND provider_id = ?",
                    vec![text(&old.id)],
                );
            }
            if disabled_now {
                revoke_oidc_provider_sessions(db, &old.id);
            }
            old.id.clone()
        }
    } else {
        format!("idp-{}", auth::random_token())
    };

    db.run(
        "INSERT INTO org_oidc_providers(id, org_id, slug, display_name, issuer, client_id, audience, jwks_url, static_jwks_json, verified_domain, group_claim, sync_groups, auto_provision, allow_classical_rsa, enabled, created_by, created_at) \
         VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(org_id, slug) DO UPDATE SET display_name=excluded.display_name, issuer=excluded.issuer, client_id=excluded.client_id, audience=excluded.audience, jwks_url=excluded.jwks_url, static_jwks_json=excluded.static_jwks_json, verified_domain=excluded.verified_domain, group_claim=excluded.group_claim, sync_groups=excluded.sync_groups, auto_provision=excluded.auto_provision, allow_classical_rsa=excluded.allow_classical_rsa, enabled=excluded.enabled",
        vec![
            text(&id),
            text(org_id),
            text(slug),
            text(display_name),
            text(issuer),
            text(client_id),
            text(audience),
            jwks_url.into(),
            static_json.into(),
            verified_domain.into(),
            text(group_claim),
            int(u8::from(sync_groups)),
            int(u8::from(auto_provision)),
            int(u8::from(allow_classical_rsa)),
            int(u8::from(enabled)),
            int(caller_uid),
            int(now),
        ],
    );

    if trust_changed || group_policy_changed || enabled_changed {
        let epoch = bump_policy_epoch(db, org_id);
        if trust_changed || group_policy_changed || (enabled_changed && !enabled) {
            revoke_stale_org_credentials(db, org_id, epoch, None);
        }
    }
    if let Some(snap) = before_snap {
        let _ = crate::tenancy::diff_and_enqueue_volume_revocations(db, snap);
    }

    (
        OrgOidcProviderRecord {
            id,
            org_id: org_id.to_owned(),
            org_slug: org_slug.to_owned(),
            slug: slug.to_owned(),
            display_name: display_name.to_owned(),
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            audience: audience.to_owned(),
            jwks_url: jwks_url.map(str::to_owned),
            has_static_jwks: static_json.is_some(),
            verified_domain: verified_domain.map(str::to_owned),
            group_claim: group_claim.to_owned(),
            sync_groups,
            auto_provision,
            allow_classical_rsa,
            enabled,
            created_by: caller_uid,
            created_at: now,
        },
        trust_changed,
    )
}

async fn read_bounded_request_bytes(
    req: &mut Request,
    max_bytes: usize,
) -> Result<std::result::Result<Vec<u8>, Reply>> {
    if req
        .headers()
        .get("Content-Length")?
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > max_bytes as u64)
    {
        return Ok(Err(Reply::error(
            &format!("Request body exceeds {} KiB limit", max_bytes / 1024),
            413,
        )));
    }
    use futures_util::StreamExt;
    let mut out = Vec::new();
    let Ok(mut stream) = req.stream() else {
        return Ok(Ok(Vec::new()));
    };
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > max_bytes.saturating_sub(out.len()) {
            return Ok(Err(Reply::error(
                &format!("Request body exceeds {} KiB limit", max_bytes / 1024),
                413,
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Ok(out))
}

fn parse_strict_bounded_json<T: serde::de::DeserializeOwned>(
    raw: &[u8],
    max_bytes: usize,
    invalid_msg: &str,
) -> std::result::Result<T, Reply> {
    if raw.len() > max_bytes {
        return Err(Reply::error("Request body exceeds 128 KiB limit", 413));
    }
    let val = parse_json_no_dup_keys(raw)
        .map_err(|e| Reply::error(&format!("{invalid_msg}: {e}"), 400))?;
    serde_json::from_value::<T>(val).map_err(|_| Reply::error(invalid_msg, 400))
}

fn validate_and_serialize_static_jwks(
    static_jwks: Option<&Value>,
) -> std::result::Result<Option<String>, Reply> {
    let Some(v) = static_jwks else {
        return Ok(None);
    };
    validate_public_static_jwks(v).map_err(|e| Reply::error(&e, 400))?;
    let s = serde_json::to_string(v)
        .map_err(|_| Reply::error("Invalid static_jwks JSON", 400))?;
    if s.len() > MAX_JWKS_BYTES {
        return Err(Reply::error("static_jwks exceeds 128 KiB limit", 413));
    }
    Ok(Some(s))
}

fn parse_sa_key_request_bytes(raw: &[u8], now: u64) -> std::result::Result<ValidatedSaKey, Reply> {
    let body: CreateSaKeyReq = parse_strict_bounded_json(
        raw,
        MAX_JWKS_BYTES,
        "Invalid service account key registration request (client-generated public_jwk and kem_public_key_b64 are required)",
    )?;
    validate_create_sa_key_req(&body, now)
}

fn parse_workload_identity_request_bytes(
    raw: &[u8],
) -> std::result::Result<(CreateWorkloadIdentityReq, Option<String>), Reply> {
    let body: CreateWorkloadIdentityReq = parse_strict_bounded_json(
        raw,
        MAX_JWKS_BYTES,
        "Invalid workload identity binding request",
    )?;
    if body.audience.trim().is_empty() || !valid_workload_provider_kind(&body.provider_kind) {
        return Err(Reply::error(
            "provider_kind must be k8s, cf_container, or oidc",
            400,
        ));
    }
    if !valid_issuer_url(&body.issuer) {
        return Err(Reply::error("Invalid workload identity issuer URL", 400));
    }
    if !valid_subject_pattern(&body.subject_pattern) {
        return Err(Reply::error("Invalid subject_pattern", 400));
    }
    if let Some(ref u) = body.jwks_url
        && (!valid_issuer_url(u) || !public_jwks_url(u))
    {
        return Err(Reply::error("Invalid jwks_url", 400));
    }
    if body.jwks_url.is_none() && body.static_jwks.is_none() {
        return Err(Reply::error("Provide jwks_url or static_jwks", 400));
    }
    let static_json = validate_and_serialize_static_jwks(body.static_jwks.as_ref())?;
    Ok((body, static_json))
}

struct ValidatedOidcProviderUpsert {
    slug: String,
    display_name: String,
    issuer: String,
    client_id: String,
    audience: String,
    jwks_url: Option<String>,
    static_json: Option<String>,
    verified_domain: Option<String>,
    group_claim: String,
    sync_groups: bool,
    auto_provision: bool,
    allow_classical_rsa: bool,
    enabled: bool,
}

fn parse_oidc_provider_request_bytes(
    raw: &[u8],
) -> std::result::Result<ValidatedOidcProviderUpsert, Reply> {
    let body: UpsertOrgOidcProviderReq =
        parse_strict_bounded_json(raw, MAX_JWKS_BYTES, "Invalid OIDC provider request")?;
    if !valid_slug(&body.slug) {
        return Err(Reply::error("Invalid OIDC provider slug", 400));
    }
    if !valid_issuer_url(&body.issuer) {
        return Err(Reply::error("Invalid issuer URL", 400));
    }
    let client_id = body.client_id.trim().to_owned();
    if client_id.is_empty() || client_id.len() > 160 {
        return Err(Reply::error("Invalid client_id", 400));
    }
    let audience = body
        .audience
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&client_id)
        .to_owned();
    if let Some(ref u) = body.jwks_url
        && (!valid_issuer_url(u) || !public_jwks_url(u))
    {
        return Err(Reply::error("Invalid jwks_url", 400));
    }
    if body.jwks_url.is_none() && body.static_jwks.is_none() {
        return Err(Reply::error("Provide jwks_url or static_jwks", 400));
    }
    if let Some(ref dom) = body.verified_domain
        && !valid_domain(dom)
    {
        return Err(Reply::error("Invalid verified_domain", 400));
    }
    let display_name = clean_display_name(&body.display_name, &body.slug)?;
    let group_claim = body
        .group_claim
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or("groups")
        .to_owned();
    let static_json = validate_and_serialize_static_jwks(body.static_jwks.as_ref())?;
    Ok(ValidatedOidcProviderUpsert {
        slug: body.slug,
        display_name,
        issuer: body.issuer,
        client_id,
        audience,
        jwks_url: body.jwks_url,
        static_json,
        verified_domain: body.verified_domain,
        group_claim,
        sync_groups: body.sync_groups,
        auto_provision: body.auto_provision,
        allow_classical_rsa: body.allow_classical_rsa,
        enabled: body.enabled,
    })
}

fn parse_patch_oidc_provider_request_bytes(
    raw: &[u8],
) -> std::result::Result<(PatchOrgOidcProviderReq, Option<Option<String>>), Reply> {
    let body: PatchOrgOidcProviderReq =
        parse_strict_bounded_json(raw, MAX_JWKS_BYTES, "Invalid OIDC provider update request")?;
    if let Some(ref issuer) = body.issuer
        && !valid_issuer_url(issuer)
    {
        return Err(Reply::error("Invalid issuer URL", 400));
    }
    if let Some(ref cid) = body.client_id {
        let trimmed = cid.trim();
        if trimmed.is_empty() || trimmed.len() > 160 {
            return Err(Reply::error("Invalid client_id", 400));
        }
    }
    if let Some(Some(ref u)) = body.jwks_url
        && (!valid_issuer_url(u) || !public_jwks_url(u))
    {
        return Err(Reply::error("Invalid jwks_url", 400));
    }
    if let Some(Some(ref dom)) = body.verified_domain
        && !valid_domain(dom)
    {
        return Err(Reply::error("Invalid verified_domain", 400));
    }
    let static_json_patch = match &body.static_jwks {
        None => None,
        Some(None) => Some(None),
        Some(Some(v)) => Some(validate_and_serialize_static_jwks(Some(v))?),
    };
    Ok((body, static_json_patch))
}

fn patch_org_oidc_provider_db(
    db: &mut Db,
    org_id: &str,
    org_slug: &str,
    caller_uid: u32,
    prov_slug: &str,
    patch: &PatchOrgOidcProviderReq,
    static_json_patch: Option<Option<String>>,
) -> std::result::Result<(OrgOidcProviderRecord, bool), Reply> {
    let Some(existing) = get_org_oidc_raw(db, org_id, prov_slug) else {
        return Err(Reply::error("Organization OIDC provider not found", 404));
    };
    let display_name = match patch.display_name.as_deref() {
        Some(dn) => clean_display_name(dn, &existing.slug)?,
        None => existing.display_name,
    };
    let issuer = patch.issuer.clone().unwrap_or(existing.issuer);
    let client_id = patch
        .client_id
        .as_deref()
        .map(str::trim)
        .map(str::to_owned)
        .unwrap_or(existing.client_id);
    let audience = match patch.audience.as_deref() {
        Some(a) => {
            let trimmed = a.trim();
            if trimmed.is_empty() {
                client_id.clone()
            } else {
                trimmed.to_owned()
            }
        }
        None => existing.audience,
    };
    let jwks_url = match &patch.jwks_url {
        Some(v) => v.clone(),
        None => existing.jwks_url,
    };
    let enabled = patch.enabled.unwrap_or(existing.enabled != 0);
    let static_json = match static_json_patch {
        Some(v) => v,
        None => match existing.static_jwks_json {
            Some(ref raw) if !raw.trim().is_empty() => {
                let revalidated = parse_json_no_dup_keys(raw.as_bytes())
                    .map_err(|e| {
                        Reply::error(
                            &format!("Stored static_jwks is invalid and must be replaced: {e}"),
                            400,
                        )
                    })
                    .and_then(|parsed| validate_and_serialize_static_jwks(Some(&parsed)));
                if enabled {
                    // M6: Revalidate any preserved legacy `static_jwks_json` through the strict
                    // duplicate-free parser and public static JWKS validator whenever the resulting
                    // provider is enabled!
                    revalidated?
                } else {
                    // M6 + Additional High 4: Disabling (or patching a disabled provider) without
                    // supplying `static_jwks` must still NEVER copy unvalidated legacy JSON or
                    // private JWK fields back into SQLite: keep canonical validated JSON if valid,
                    // or scrub to `None` (`NULL`) if malformed/private!
                    revalidated.ok().flatten()
                }
            }
            _ => None,
        },
    };
    if enabled && jwks_url.is_none() && static_json.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Err(Reply::error("Provide jwks_url or static_jwks", 400));
    }
    let verified_domain = match &patch.verified_domain {
        Some(v) => v.clone(),
        None => existing.verified_domain,
    };
    let group_claim = match patch.group_claim.as_deref() {
        Some(gc) => {
            let trimmed = gc.trim();
            if trimmed.is_empty() || trimmed.len() > 64 {
                return Err(Reply::error("Invalid group_claim", 400));
            }
            trimmed.to_owned()
        }
        None => existing.group_claim,
    };
    let sync_groups = patch.sync_groups.unwrap_or(existing.sync_groups != 0);
    let auto_provision = patch.auto_provision.unwrap_or(existing.auto_provision != 0);
    let allow_classical_rsa = patch
        .allow_classical_rsa
        .unwrap_or(existing.allow_classical_rsa != 0);
    Ok(upsert_org_oidc_provider_db(
        db,
        org_id,
        org_slug,
        caller_uid,
        &existing.slug,
        &display_name,
        &issuer,
        &client_id,
        &audience,
        jwks_url.as_deref(),
        static_json.as_deref(),
        verified_domain.as_deref(),
        &group_claim,
        sync_groups,
        auto_provision,
        allow_classical_rsa,
        enabled,
    ))
}

struct ValidatedSaKey {
    kid: String,
    public_jwk: Value,
    public_jwk_str: String,
    kem_public_key_b64: String,
    label: Option<String>,
    expires_at: Option<u64>,
}

fn validate_create_sa_key_req(
    body: &CreateSaKeyReq,
    now: u64,
) -> std::result::Result<ValidatedSaKey, Reply> {
    if jwk_has_private_fields(&body.public_jwk) {
        return Err(Reply::error(
            "public_jwk must not contain private key fields (priv, d, p, q, dp, dq, qi, oth, k)",
            400,
        ));
    }
    let jwk: pqc_auth::SaPublicJwk = serde_json::from_value(body.public_jwk.clone()).map_err(
        |_| {
            Reply::error(
                "public_jwk must be a canonical RFC 9964 AKP ML-DSA-87 public JWK ({kty, alg, kid, pub})",
                400,
            )
        },
    )?;
    pqc_auth::validate_sa_public_jwk(&jwk).map_err(|e| Reply::error(&e, 400))?;
    auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
        &body.kem_public_key_b64,
        "kem_public_key_b64",
    )
    .map_err(|e| Reply::error(&e, 400))?;
    let label = match body.label.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(l) if l.len() > MAX_SA_KEY_LABEL_LEN || l.chars().any(|c| c.is_control()) => {
            return Err(Reply::error("Invalid service account key label", 400));
        }
        Some(l) => Some(l.to_owned()),
        None => None,
    };
    let expires_at = if let Some(ts) = body.expires_at {
        if ts <= now || ts > now.saturating_add(365 * 86_400) {
            return Err(Reply::error(
                "expires_at must be in the future and within 365 days",
                400,
            ));
        }
        Some(ts)
    } else {
        body.ttl_secs
            .map(|t| now.saturating_add(t.clamp(60, 365 * 86_400)))
    };
    let public_jwk = serde_json::to_value(&jwk)
        .map_err(|_| Reply::error("Failed to serialize canonical public_jwk", 500))?;
    let public_jwk_str = serde_json::to_string(&public_jwk)
        .map_err(|_| Reply::error("Failed to serialize canonical public_jwk", 500))?;
    Ok(ValidatedSaKey {
        kid: jwk.kid,
        public_jwk,
        public_jwk_str,
        kem_public_key_b64: body.kem_public_key_b64.clone(),
        label,
        expires_at,
    })
}

async fn fetch_parent_io_quota(
    env: &Env,
    ns: &str,
    token_hash: &str,
) -> (Option<u64>, Option<u64>) {
    let mut init = RequestInit::new();
    init.with_method(Method::Post).with_body(Some(
        json!({ "ns": ns, "token_hash": token_hash })
            .to_string()
            .into(),
    ));
    let Ok(req) = Request::new_with_init("https://machine/internal/io-quota", &init) else {
        return (None, None);
    };
    let Ok(ns_binding) = env.durable_object("MACHINE") else {
        return (None, None);
    };
    let Ok(stub) = ns_binding.id_from_name(ns).and_then(|id| id.get_stub()) else {
        return (None, None);
    };
    let Ok(mut resp) = stub.fetch_with_request(req).await else {
        return (None, None);
    };
    if resp.status_code() != 200 {
        return (None, None);
    }
    let Ok(v) = resp.json::<Value>().await else {
        return (None, None);
    };
    (v["rbps"].as_u64(), v["wbps"].as_u64())
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_org_route(
    req: &mut Request,
    env: &Env,
    state: &State,
    org_slug: &str,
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
    let url = req.url()?;
    let org_slug_owned = org_slug.to_owned();

    let reply = match (method, segs) {
        // -------------------------------------------------------------------
        // Service Accounts CRUD
        // -------------------------------------------------------------------
        (Method::Get, ["service-accounts"]) => api::run(state, move |db| {
            let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.list", false)
                && require_perm(db, &org.id, &org.slug, &org.id, &caller, "org.get", false).is_err()
            {
                return r;
            }
            Reply::ok(json!({
                "service_accounts": list_service_accounts(db, &org.id),
                "security_policy": get_org_security_policy(db, &org.id),
            }))
        }),

        (Method::Post, ["service-accounts"]) => {
            let body = match read_bounded_json::<CreateServiceAccountReq>(
                req,
                MAX_AUTH_BODY_BYTES,
                "Invalid service account request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            if !valid_slug(&body.slug) {
                return Ok(Some(Reply::error("Invalid service account slug", 400)));
            }
            let display_name = match clean_display_name(&body.display_name, &body.slug) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let desc = body.description.trim().to_owned();
            if desc.len() > MAX_DESCRIPTION_LEN || desc.chars().any(|c| c.is_control()) {
                return Ok(Some(Reply::error("Invalid description", 400)));
            }
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.manage", true) {
                    return r;
                }
                if get_service_account(db, &org.id, &body.slug).is_some() {
                    return Reply::error("Service account already exists", 409);
                }
                let now = auth::now();
                let sa_id = sa_id_for(&org.slug, &body.slug);
                let Some(posix_uid) = next_sa_posix_uid(db) else {
                    return Reply::error("Service account UID range exhausted", 409);
                };
                db.run(
                    "INSERT INTO service_accounts(id, org_id, slug, display_name, description, posix_uid, disabled, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, 0, ?, ?)",
                    vec![
                        text(&sa_id),
                        text(&org.id),
                        text(&body.slug),
                        text(&display_name),
                        text(&desc),
                        int(posix_uid),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "sa.create", &sa_id, "allow", &display_name);
                let rec = ServiceAccountRecord {
                    id: sa_id,
                    org_id: org.id,
                    org_slug: org.slug.clone(),
                    slug: body.slug.clone(),
                    email: sa_email_for(&org.slug, &body.slug),
                    principal: sa_principal_for(&org.slug, &body.slug),
                    display_name,
                    description: desc,
                    posix_uid,
                    disabled: false,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({ "service_account": rec }));
                reply.status = 201;
                reply
            })
        }

        (Method::Patch, ["service-accounts", sa_slug]) => {
            let sa_slug = (*sa_slug).to_owned();
            let body = match read_bounded_json::<PatchServiceAccountReq>(
                req,
                MAX_AUTH_BODY_BYTES,
                "Invalid patch service account request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let (reply, revoke_plan) = crate::db::transact(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.manage", true) {
                    return ((r, None), false);
                }
                let Some(mut sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return ((Reply::error("Service account not found", 404), None), false);
                };
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &sa.principal,
                    true,
                ) {
                    return ((r, None), false);
                }
                let was_disabled = sa.disabled;
                if let Some(d) = body.disabled {
                    sa.disabled = d;
                }
                if let Some(ref dn) = body.display_name {
                    match clean_display_name(dn, &sa.slug) {
                        Ok(v) => sa.display_name = v,
                        Err(r) => return ((r, None), false),
                    }
                }
                if let Some(ref desc) = body.description {
                    let t = desc.trim();
                    if t.len() > MAX_DESCRIPTION_LEN || t.chars().any(|c| c.is_control()) {
                        return ((Reply::error("Invalid description", 400), None), false);
                    }
                    sa.description = t.to_owned();
                }
                db.run(
                    "UPDATE service_accounts SET disabled = ?, display_name = ?, description = ? WHERE id = ?",
                    vec![
                        int(u8::from(sa.disabled)),
                        text(&sa.display_name),
                        text(&sa.description),
                        text(&sa.id),
                    ],
                );
                let mut revoked = 0usize;
                let mut plan = None;
                if sa.disabled {
                    revoked = revoke_sa_credentials(db, &sa.id);
                    let _ = bump_policy_epoch(db, &org.id);
                    if !was_disabled {
                        let tenant = os_cloud_iam::tenancy::org_tenant_name(&org.slug);
                        let keys = crate::tenancy::sa_pqc_keys(db, &sa.id, true, false);
                        crate::tenancy::record_resolved_keys_history(db, &tenant, &keys);
                        let kids: Vec<String> = keys.into_iter().map(|k| k.kem_kid_hex).collect();
                        if !crate::tenancy::enqueue_tenant_member_removed_kids(db, &tenant, &kids)
                            .is_empty()
                        {
                            plan = Some(tenant);
                        }
                    }
                }
                let actor = caller_actor_principal(&caller);
                record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    if sa.disabled { "sa.disable" } else { "sa.update" },
                    &sa.id,
                    "allow",
                    &format!("disabled={} revoked={revoked}", sa.disabled),
                );
                (
                    (
                        Reply::ok(json!({ "service_account": sa, "revoked_credentials": revoked })),
                        plan,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = revoke_plan {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Delete, ["service-accounts", sa_slug]) => {
            let sa_slug = (*sa_slug).to_owned();
            let (reply, revoke_plan) = crate::db::transact(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.manage", true) {
                    return ((r, None), false);
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return ((Reply::error("Service account not found", 404), None), false);
                };
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &sa.principal,
                    true,
                ) {
                    return ((r, None), false);
                }
                let tenant = os_cloud_iam::tenancy::org_tenant_name(&org.slug);
                let all_keys = crate::tenancy::sa_pqc_keys(db, &sa.id, true, true);
                crate::tenancy::record_resolved_keys_history(db, &tenant, &all_keys);
                let kids: Vec<String> = all_keys.into_iter().map(|k| k.kem_kid_hex).collect();
                let revoked = revoke_sa_credentials(db, &sa.id);
                db.run("DELETE FROM service_account_keys WHERE sa_id = ?", vec![text(&sa.id)]);
                db.run("DELETE FROM workload_identity_bindings WHERE sa_id = ?", vec![text(&sa.id)]);
                db.run("DELETE FROM iam_bindings WHERE org_id = ? AND principal = ?", vec![text(&org.id), text(&sa.principal)]);
                db.run("DELETE FROM service_accounts WHERE id = ?", vec![text(&sa.id)]);
                let epoch = bump_policy_epoch(db, &org.id);
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "sa.delete", &sa.id, "allow", &format!("revoked={revoked}"));
                let plan = (!crate::tenancy::enqueue_tenant_member_removed_kids(
                    db, &tenant, &kids,
                )
                .is_empty())
                .then_some(tenant);
                (
                    (
                        Reply::ok(json!({ "deleted": sa.id, "revoked_credentials": revoked, "policy_epoch": epoch })),
                        plan,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = revoke_plan {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // -------------------------------------------------------------------
        // Service Account RFC 9964 ML-DSA-87 Keys (Client-Generated Only)
        // -------------------------------------------------------------------
        (Method::Get, ["service-accounts", sa_slug, "keys"]) => {
            let sa_slug = (*sa_slug).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.list", false) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                Reply::ok(json!({ "keys": list_sa_keys(db, &sa.id) }))
            })
        }

        (Method::Post, ["service-accounts", sa_slug, "keys"]) => {
            let sa_slug = (*sa_slug).to_owned();
            let raw = match read_bounded_request_bytes(req, MAX_JWKS_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let now = auth::now();
            let validated = match parse_sa_key_request_bytes(&raw, now) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            api::run(state, move |db| {
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                    expected_uid,
                ) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(
                    db,
                    &org.id,
                    &org.slug,
                    &org.id,
                    &caller,
                    "iam.serviceAccounts.manage",
                    true,
                ) {
                    return r;
                }
                if get_org_security_policy(db, &org.id).disable_sa_key_creation {
                    return Reply::error(
                        "Organization policy prohibits creating static Service Account keys; use actAs impersonation or Workload Identity",
                        403,
                    );
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &sa.principal,
                    true,
                ) {
                    return r;
                }
                if sa.disabled {
                    return Reply::error("Service account is disabled", 403);
                }
                if get_sa_key_by_kid(db, &validated.kid).is_some() {
                    return Reply::error("Service account key with this kid already exists", 409);
                }
                let now = auth::now();
                let actor = caller_actor_principal(&caller);
                db.run(
                    "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, kem_public_key_b64, label, created_by, created_at, expires_at, revoked) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
                    vec![
                        text(&validated.kid),
                        text(&sa.id),
                        text(&org.id),
                        text(JWT_ALG_ML_DSA_87),
                        text(&validated.public_jwk_str),
                        text(&validated.kem_public_key_b64),
                        validated.label.as_deref().into(),
                        int(caller.uid),
                        int(now),
                        validated.expires_at.map(int).unwrap_or(SqlStorageValue::Null),
                    ],
                );
                record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "sa.key.create",
                    &sa.id,
                    "allow",
                    &format!("kid={}", validated.kid),
                );
                let rec = ServiceAccountKeyRecord {
                    kid: validated.kid,
                    sa_id: sa.id.clone(),
                    org_id: org.id,
                    algorithm: JWT_ALG_ML_DSA_87.into(),
                    public_jwk: validated.public_jwk,
                    kem_public_key_b64: validated.kem_public_key_b64,
                    label: validated.label,
                    created_by: caller.uid,
                    created_at: now,
                    expires_at: validated.expires_at,
                    revoked: false,
                };
                let mut reply = Reply::ok(json!({
                    "key": rec,
                    "sa_email": sa.email,
                    "sa_id": sa.id,
                }));
                reply.status = 201;
                reply
            })
        }

        (Method::Delete, ["service-accounts", sa_slug, "keys", kid]) => {
            let sa_slug = (*sa_slug).to_owned();
            let kid = (*kid).to_owned();
            let (reply, revoke_plan) = crate::db::transact(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.manage", true) {
                    return ((r, None), false);
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return ((Reply::error("Service account not found", 404), None), false);
                };
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &sa.principal,
                    true,
                ) {
                    return ((r, None), false);
                }
                let tenant = os_cloud_iam::tenancy::org_tenant_name(&org.slug);
                let plan = crate::tenancy::sa_pqc_key_by_kid(db, &sa.id, &kid).and_then(|k| {
                    crate::tenancy::record_granter_key_history(
                        db,
                        &tenant,
                        Some(k.uid),
                        &k.user_id,
                        k.principal_kind,
                        &k.ml_dsa_87_pk_b64,
                        &k.dsa_kid_hex,
                    );
                    (!crate::tenancy::enqueue_tenant_member_removed_kids(
                        db,
                        &tenant,
                        &[k.kem_kid_hex],
                    )
                    .is_empty())
                    .then_some(tenant)
                });
                db.run(
                    "UPDATE service_account_keys SET revoked = 1 WHERE kid = ? AND sa_id = ?",
                    vec![text(&kid), text(&sa.id)],
                );
                let revoked = revoke_sa_credentials(db, &sa.id);
                let epoch = bump_policy_epoch(db, &org.id);
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "sa.key.revoke", &sa.id, "allow", &format!("kid={kid} revoked={revoked}"));
                (
                    (
                        Reply::ok(json!({ "revoked_kid": kid, "revoked_credentials": revoked, "policy_epoch": epoch })),
                        plan,
                    ),
                    true,
                )
            })?;
            if let Some(tenant) = revoke_plan {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // -------------------------------------------------------------------
        // Service Account Impersonation (`iam.serviceAccounts.actAs`)
        // -------------------------------------------------------------------
        (Method::Post, ["service-accounts", sa_slug, "token"]) => {
            let sa_slug = (*sa_slug).to_owned();
            let raw_body = match read_bounded_request_bytes(req, MAX_AUTH_BODY_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let body = match parse_impersonate_sa_req(&raw_body) {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            // Resolve parent credential's live Machine DO `io.max` pacing limits (if caller uses a
            // process token) so `actAs` impersonation never resets parent I/O pacing.
            let parent_token_info = if let Some(ref raw_tok) = proc_token {
                let raw_tok_c = raw_tok.clone();
                let inst_c = instance_id.clone();
                let key_c = key.clone();
                let guest_c = guest.clone();
                crate::db::transact(state, move |db| {
                    let info = resolve_api_caller_checked(
                        db,
                        Some(&raw_tok_c),
                        inst_c.as_deref(),
                        key_c.as_deref(),
                        guest_c.as_deref(),
                        expected_uid,
                    )
                    .ok()
                    .flatten()
                    .and_then(|c| c.cred)
                    .map(|c| {
                        let (r, w) = c.sa_io_limits();
                        (c.ns, c.token, r, w)
                    });
                    (info, false)
                })?
            } else {
                None
            };
            let (parent_rbps, parent_wbps) = match parent_token_info {
                Some((p_ns, p_hash, cred_r, cred_w)) => {
                    let (m_r, m_w) = fetch_parent_io_quota(env, &p_ns, &p_hash).await;
                    let min_opt = |a: Option<u64>, b: Option<u64>| match (a, b) {
                        (Some(x), Some(y)) => Some(x.min(y)),
                        (Some(x), None) | (None, Some(x)) => Some(x),
                        (None, None) => None,
                    };
                    (min_opt(cred_r, m_r), min_opt(cred_w, m_w))
                }
                None => (None, None),
            };
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.actAs", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &sa.principal,
                    true,
                ) {
                    return r;
                }
                let req_scope = body.scope.unwrap_or_else(default_sa_scope);
                if !crate::creds::valid_scope_ro_volume_ids(&req_scope) {
                    return Reply::error("Invalid ro_volume_ids in scope", 400);
                }
                if caller
                    .cred
                    .as_ref()
                    .is_some_and(|c| !c.has_pin_provenance_v2())
                {
                    return Reply::error(
                        "Legacy credential lacks pin provenance; re-authenticate to impersonate",
                        403,
                    );
                }
                let scope = act_as_scope(caller.scope.as_ref(), Some(req_scope.clone()));
                if let Some(parent_scope) = caller.scope.as_ref()
                    && !crate::creds::attenuated_preserves_pins(parent_scope, &req_scope, &scope)
                {
                    return Reply::error(
                        "Derived scope conflicts with parent tenant or volume pin",
                        403,
                    );
                }
                if let Some(parent_scope) = caller.scope.as_ref()
                    && !crate::creds::derived_companion_volumes_allowed(db, parent_scope, &scope)
                {
                    return Reply::error(
                        "Companion RO volume must already be explicitly listed read-only in parent scope",
                        403,
                    );
                }
                if !crate::creds::valid_scope_ro_volume_ids(&scope) {
                    return Reply::error(
                        "Effective ro_volume_ids exceeds maximum allowed entries",
                        400,
                    );
                }
                let volume_pin_restricted = caller
                    .cred
                    .as_ref()
                    .is_some_and(|c| c.volume_pin_restricted())
                    || caller
                        .scope
                        .as_ref()
                        .is_some_and(|ps| !ps.volume_ids.is_empty() && scope.volume_ids.is_empty());
                let mut ttl = body.ttl_secs.unwrap_or(SA_TOKEN_DEFAULT_TTL_SECS);
                if let Some(cred) = caller.cred.as_ref() {
                    #[derive(Deserialize)]
                    struct Deadline {
                        expires: u64,
                    }
                    let Some(parent) = db
                        .rows::<Deadline>(
                            "SELECT expires FROM credentials WHERE token=?",
                            vec![text(&cred.token)],
                        )
                        .pop()
                    else {
                        return Reply::error("Parent credential expired", 401);
                    };
                    ttl = ttl.min(parent.expires.saturating_sub(auth::now()));
                }
                match mint_sa_credential_with_io_and_pin(
                    db,
                    &sa,
                    Some(scope),
                    body.instance_id,
                    Some(ttl),
                    parent_rbps,
                    parent_wbps,
                    volume_pin_restricted,
                ) {
                    Ok(v) => {
                        let actor = caller_actor_principal(&caller);
                        record_audit(
                            db,
                            &org.id,
                            caller.uid,
                            &actor,
                            "sa.token.impersonate_actAs",
                            &sa.id,
                            "allow",
                            &format!("impersonated={}", sa.principal),
                        );
                        Reply::ok(v)
                    }
                    Err(r) => r,
                }
            })
        }

        // -------------------------------------------------------------------
        // Workload Identity Bindings
        // -------------------------------------------------------------------
        (Method::Get, ["service-accounts", sa_slug, "workload-identities"]) => {
            let sa_slug = (*sa_slug).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.list", false) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                let items: Vec<WorkloadIdentityBindingRecord> =
                    list_wi_bindings_raw(db, &sa.id).into_iter().map(WiRow::into_record).collect();
                Reply::ok(json!({ "workload_identities": items }))
            })
        }

        (Method::Post, ["service-accounts", sa_slug, "workload-identities"]) => {
            let sa_slug = (*sa_slug).to_owned();
            let raw = match read_bounded_request_bytes(req, MAX_JWKS_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let (body, static_json) = match parse_workload_identity_request_bytes(&raw) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.manage", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &sa.principal,
                    true,
                ) {
                    return r;
                }
                let id = format!("wi-{}", &auth::random_token()[..16]);
                let now = auth::now();
                db.run(
                    "INSERT INTO workload_identity_bindings(id, org_id, sa_id, provider_kind, issuer, subject_pattern, audience, jwks_url, static_jwks_json, allow_classical_rsa, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    vec![
                        text(&id),
                        text(&org.id),
                        text(&sa.id),
                        text(&body.provider_kind),
                        text(&body.issuer),
                        text(&body.subject_pattern),
                        text(&body.audience),
                        body.jwks_url.as_deref().into(),
                        static_json.as_deref().into(),
                        int(u8::from(body.allow_classical_rsa)),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let actor = caller_actor_principal(&caller);
                record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "sa.workload_identity.bind",
                    &sa.id,
                    "allow",
                    &format!(
                        "kind={} sub={} allow_rsa={}",
                        body.provider_kind, body.subject_pattern, body.allow_classical_rsa
                    ),
                );
                let rec = WorkloadIdentityBindingRecord {
                    id,
                    org_id: org.id,
                    sa_id: sa.id,
                    provider_kind: body.provider_kind,
                    issuer: body.issuer,
                    subject_pattern: body.subject_pattern,
                    audience: body.audience,
                    jwks_url: body.jwks_url,
                    has_static_jwks: static_json.is_some(),
                    allow_classical_rsa: body.allow_classical_rsa,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({ "workload_identity": rec }));
                reply.status = 201;
                reply
            })
        }

        (Method::Delete, ["service-accounts", sa_slug, "workload-identities", wi_id]) => {
            let sa_slug = (*sa_slug).to_owned();
            let wi_id = (*wi_id).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.serviceAccounts.manage", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                if let Err(r) = crate::iam::require_owners_manage_for_principal(
                    db,
                    &org.id,
                    &org.slug,
                    &caller,
                    &sa.principal,
                    true,
                ) {
                    return r;
                }
                db.run(
                    "DELETE FROM workload_identity_bindings WHERE id = ? AND sa_id = ?",
                    vec![text(&wi_id), text(&sa.id)],
                );
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "sa.workload_identity.unbind", &sa.id, "allow", &wi_id);
                Reply::ok(json!({ "deleted": wi_id }))
            })
        }

        // -------------------------------------------------------------------
        // Org Security Policy (`disable_sa_key_creation`, `sso_only`)
        // -------------------------------------------------------------------
        (Method::Get, ["security-policy"]) => api::run(state, move |db| {
            let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "org.get", false) {
                return r;
            }
            Reply::ok(json!({ "security_policy": get_org_security_policy(db, &org.id) }))
        }),

        (Method::Put, ["security-policy"]) => {
            let body = match read_bounded_json::<UpdateOrgSecurityPolicyReq>(
                req,
                MAX_AUTH_BODY_BYTES,
                "Invalid org security policy request",
            )
            .await?
            {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "org.members.manage", true) {
                    return r;
                }
                let mut cur = get_org_security_policy(db, &org.id);
                if let Some(v) = body.disable_sa_key_creation {
                    cur.disable_sa_key_creation = v;
                }
                if let Some(v) = body.sso_only {
                    if v && !list_org_oidc_raw(db, &org.id).iter().any(|p| p.enabled != 0) {
                        return Reply::error(
                            "Configure at least one enabled org OIDC provider before enabling sso_only",
                            409,
                        );
                    }
                    cur.sso_only = v;
                }
                cur.updated_at = auth::now();
                db.run(
                    "INSERT INTO org_security_policies(org_id, disable_sa_key_creation, sso_only, updated_at) VALUES(?, ?, ?, ?) \
                     ON CONFLICT(org_id) DO UPDATE SET disable_sa_key_creation = excluded.disable_sa_key_creation, sso_only = excluded.sso_only, updated_at = excluded.updated_at",
                    vec![
                        text(&org.id),
                        int(u8::from(cur.disable_sa_key_creation)),
                        int(u8::from(cur.sso_only)),
                        int(cur.updated_at),
                    ],
                );
                let epoch = bump_policy_epoch(db, &org.id);
                let revoked = if cur.sso_only {
                    revoke_stale_org_credentials(db, &org.id, epoch, None)
                } else {
                    0
                };
                let actor = caller_actor_principal(&caller);
                record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "org.security_policy.update",
                    &org.id,
                    "allow",
                    &format!("disable_sa_keys={} sso_only={}", cur.disable_sa_key_creation, cur.sso_only),
                );
                Reply::ok(json!({
                    "security_policy": cur,
                    "policy_epoch": epoch,
                    "revoked_credentials": revoked,
                }))
            })
        }

        // -------------------------------------------------------------------
        // Org Custom OIDC Identity Providers (Layer 2)
        // -------------------------------------------------------------------
        (Method::Get, ["oidc", "providers"]) => api::run(state, move |db| {
            let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "org.get", false) {
                return r;
            }
            let items: Vec<OrgOidcProviderRecord> =
                list_org_oidc_raw(db, &org.id).into_iter().map(OrgOidcRow::into_record).collect();
            Reply::ok(json!({ "providers": items }))
        }),

        (Method::Post, ["oidc", "providers"]) => {
            let raw = match read_bounded_request_bytes(req, MAX_JWKS_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let parsed = match parse_oidc_provider_request_bytes(&raw) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org_view) = crate::tenancy::get_org_view_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                let org = org_view.org;
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "org.members.manage", true) {
                    return ((r, None), false);
                }
                if org_view.is_personal && parsed.auto_provision {
                    return (
                        (
                            Reply::error(
                                "Personal workspaces do not allow OIDC auto-provisioning",
                                403,
                            ),
                            None,
                        ),
                        false,
                    );
                }
                let (rec, rotated) = upsert_org_oidc_provider_db(
                    db,
                    &org.id,
                    &org.slug,
                    caller.uid,
                    &parsed.slug,
                    &parsed.display_name,
                    &parsed.issuer,
                    &parsed.client_id,
                    &parsed.audience,
                    parsed.jwks_url.as_deref(),
                    parsed.static_json.as_deref(),
                    parsed.verified_domain.as_deref(),
                    &parsed.group_claim,
                    parsed.sync_groups,
                    parsed.auto_provision,
                    parsed.allow_classical_rsa,
                    parsed.enabled,
                );
                let tenant = os_cloud_iam::tenancy::org_tenant_name(&org.slug);
                let drain = (!crate::tenancy::list_pending_volume_revocations(db, &tenant, None)
                    .is_empty())
                .then_some(tenant);
                let actor = caller_actor_principal(&caller);
                record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "oidc.provider.upsert",
                    &rec.id,
                    "allow",
                    &format!("issuer={} rotated={rotated}", parsed.issuer),
                );
                let mut reply = Reply::ok(json!({ "provider": rec }));
                reply.status = 201;
                ((reply, drain), true)
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Patch, ["oidc", "providers", prov_slug]) => {
            let prov_slug = (*prov_slug).to_owned();
            let raw = match read_bounded_request_bytes(req, MAX_JWKS_BYTES).await? {
                Ok(b) => b,
                Err(r) => return Ok(Some(r)),
            };
            let (patch, static_json_patch) = match parse_patch_oidc_provider_request_bytes(&raw) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org_view) = crate::tenancy::get_org_view_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                let org = org_view.org;
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "org.members.manage", true) {
                    return ((r, None), false);
                }
                if org_view.is_personal && patch.auto_provision == Some(true) {
                    return (
                        (
                            Reply::error(
                                "Personal workspaces do not allow OIDC auto-provisioning",
                                403,
                            ),
                            None,
                        ),
                        false,
                    );
                }
                let (rec, rotated) = match patch_org_oidc_provider_db(
                    db,
                    &org.id,
                    &org.slug,
                    caller.uid,
                    &prov_slug,
                    &patch,
                    static_json_patch,
                ) {
                    Ok(v) => v,
                    Err(r) => return ((r, None), false),
                };
                let tenant = os_cloud_iam::tenancy::org_tenant_name(&org.slug);
                let drain = (!crate::tenancy::list_pending_volume_revocations(db, &tenant, None)
                    .is_empty())
                .then_some(tenant);
                let actor = caller_actor_principal(&caller);
                record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "oidc.provider.update",
                    &rec.id,
                    "allow",
                    &format!(
                        "slug={} allow_rsa={} rotated={rotated}",
                        rec.slug, rec.allow_classical_rsa
                    ),
                );
                ((Reply::ok(json!({ "provider": rec })), drain), true)
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        (Method::Delete, ["oidc", "providers", prov_slug]) => {
            let prov_slug = (*prov_slug).to_owned();
            let (reply, drain_tenant) = crate::db::transact(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return ((r, None), false),
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return ((Reply::error("Organization not found", 404), None), false);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "org.members.manage", true) {
                    return ((r, None), false);
                }
                let Some(provider) = get_org_oidc_raw(db, &org.id, &prov_slug) else {
                    return ((Reply::error("Organization OIDC provider not found", 404), None), false);
                };
                let id = provider.id;
                let before_snap = crate::tenancy::snapshot_org_volume_access(
                    db,
                    &org.id,
                    &org.slug,
                    None,
                    &["*".to_owned()],
                );
                revoke_oidc_provider_sessions(db, &id);
                db.run(
                    "DELETE FROM org_group_members WHERE source_kind='oidc' AND provider_id=?",
                    vec![text(&id)],
                );
                db.run(
                    "DELETE FROM user_oidc_links WHERE provider_scope=?",
                    vec![text(&id)],
                );
                db.run("DELETE FROM org_oidc_providers WHERE id=?", vec![text(&id)]);
                let epoch = bump_policy_epoch(db, &org.id);
                revoke_stale_org_credentials(db, &org.id, epoch, None);
                let lost = crate::tenancy::diff_and_enqueue_volume_revocations(db, before_snap);
                let drain = (!lost.is_empty())
                    .then(|| os_cloud_iam::tenancy::org_tenant_name(&org.slug));
                let actor = caller_actor_principal(&caller);
                record_audit(
                    db,
                    &org.id,
                    caller.uid,
                    &actor,
                    "oidc.provider.delete",
                    &id,
                    "allow",
                    "",
                );
                ((Reply::ok(json!({ "deleted": id })), drain), true)
            })?;
            if let Some(tenant) = drain_tenant {
                crate::tenancy::try_deliver_pending_revocations(env, state, &tenant).await;
            }
            Ok(reply)
        }

        // -------------------------------------------------------------------
        // Immutable Append-Only IAM Audit Log (Read-Only!)
        // -------------------------------------------------------------------
        (Method::Get, ["audit"]) => {
            let limit = query_param(&url, "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(AUDIT_DEFAULT_LIMIT);
            let action_filter = query_param(&url, "action");
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref(), expected_uid) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, "iam.audit.read", false) {
                    return r;
                }
                let events = list_audit_events(db, &org.id, limit, action_filter.as_deref());
                Reply::ok(json!({
                    "org_id": org.id,
                    "policy_epoch": org_policy_epoch(db, &org.id),
                    "events": events,
                }))
            })
        }

        _ => return Ok(None),
    }?;
    Ok(Some(reply))
}

#[cfg(all(test, unix))]
mod security_tests {
    use super::*;
    use crate::test_sql;

    fn claims(issuer: &str) -> os_cloud_iam::identity::ValidatedJwtClaims {
        validate_jwt_claims(
            &json!({"iss":issuer,"sub":"sa","aud":"gateway","exp":400,"iat":100,"jti":"assertion"}),
            Some(issuer),
            Some("gateway"),
            None,
            200,
        )
        .unwrap()
    }

    #[test]
    fn jwt_claims_replay_rollback_and_verified_domain() {
        let mut db = Db::test_authority();
        let a = claims("issuer-a");
        db.run("BEGIN", vec![]);
        assert!(consume_assertion(&mut db, "td-a", &a, 200).is_ok());
        db.run("ROLLBACK", vec![]);
        assert!(consume_assertion(&mut db, "td-a", &a, 200).is_ok());
        assert!(consume_assertion(&mut db, "td-a", &a, 201).is_err());
        // Independent trust domains using the same issuer + jti do not consume each other's jti.
        assert!(consume_assertion(&mut db, "td-b", &a, 201).is_ok());
        assert!(consume_assertion(&mut db, "td-b", &a, 202).is_err());
        assert!(consume_assertion(&mut db, "td-a", &claims("issuer-b"), 201).is_ok());
        assert!(consume_assertion(&mut db, "td-a", &claims("issuer-c"), 400).is_err());
        for key in ["iat", "nbf", "exp"] {
            let mut c = json!({"iss":"i","sub":"s","aud":"gateway","exp":400});
            for bad in [json!("250"), json!(1.2), json!(null)] {
                c[key] = bad;
                assert!(validate_jwt_claims(&c, None, Some("gateway"), None, 200).is_err());
            }
        }
        assert!(
            validate_jwt_claims(
                &json!({"iss":"i","sub":"s","exp":400}),
                None,
                Some("gateway"),
                None,
                200
            )
            .is_err()
        );
        for flag in [json!(false), json!("true"), json!(null)] {
            assert!(!verified_domain(
                &json!({"email_verified":flag}),
                Some("sam@example.com"),
                "example.com"
            ));
        }
        assert!(verified_domain(
            &json!({"email_verified":true}),
            Some("sam@example.com"),
            "example.com"
        ));
    }

    #[test]
    fn oidc_links_and_sso_sessions_belong_to_the_verified_provider_and_org() {
        let mut db = Db::test_authority();
        for org in ["org:a", "org:b"] {
            db.run(
                "INSERT INTO org_security_policies(org_id,sso_only,updated_at) VALUES(?,1,0)",
                vec![text(org)],
            );
            db.run("INSERT INTO org_oidc_providers(id,org_id,slug,display_name,issuer,client_id,audience,created_by,created_at) VALUES(?,?,'corp','corp','https://sso.example','client','aud',0,0)",vec![text(org),text(org)]);
        }
        for (uid, provider) in [(7, "org:a"), (8, "org:b")] {
            db.run("INSERT INTO user_oidc_links(id,uid,provider_scope,issuer,subject,linked_at) VALUES(?,?,?,'https://sso.example','shared',0)",vec![text(provider),int(uid),text(provider)]);
        }
        db.run(
            "INSERT INTO session_auth_meta VALUES('session','oidc','org:a','org:a',0)",
            vec![],
        );
        assert!(org_login_allowed(
            &db,
            "org:a",
            "a",
            7,
            None,
            false,
            Some("session")
        ));
        assert!(!org_login_allowed(
            &db,
            "org:b",
            "b",
            7,
            None,
            false,
            Some("session")
        ));
        db.run(
            "UPDATE org_oidc_providers SET enabled=0 WHERE id='org:a'",
            vec![],
        );
        assert!(!org_login_allowed(
            &db,
            "org:a",
            "a",
            7,
            None,
            false,
            Some("session")
        ));
        assert!(org_login_allowed(&db, "org:a", "a", 7, None, true, None));
        test_sql::user(&mut db, 0, "root");
        crate::tenancy::set_break_glass_disabled(&mut db, true);
        assert!(org_login_allowed(
            &db,
            "org:default",
            "default",
            0,
            None,
            true,
            None
        ));
        assert!(!org_login_allowed(
            &db,
            "org:default",
            "default",
            0,
            None,
            false,
            None
        ));
    }

    #[test]
    fn account_links_require_a_live_unlocked_browser_session() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 7, "human");
        test_sql::browser(&mut db, 7, &RemoteScope::full());
        assert!(creds::resolve_service_cred(&db, "secret", true, "session.sid").is_some());
        for token in ["secret", ""] {
            for key in [Some("sid"), None] {
                assert!(
                    matches!(interactive_link_uid(&db,Some(token),key), Err(r) if r.status == 403)
                );
            }
        }
        assert_eq!(interactive_link_uid(&db, None, Some("sid")).ok(), Some(7));
        db.run("UPDATE users SET locked=1 WHERE id=7", vec![]);
        assert!(interactive_link_uid(&db, None, Some("sid")).is_err());
        db.run("UPDATE users SET locked=0 WHERE id=7", vec![]);
        db.run("UPDATE sessions SET expires=0", vec![]);
        assert!(interactive_link_uid(&db, None, Some("sid")).is_err());
        assert!(interactive_link_uid(&db, None, None).is_err());
    }

    #[test]
    fn sa_uid_high_water_mark_survives_deletion_and_checks_exhaustion() {
        let mut db = Db::test_authority();
        let uid = next_sa_posix_uid(&mut db).unwrap();
        db.run("INSERT INTO service_accounts(id,org_id,slug,display_name,posix_uid,created_by,created_at) VALUES('sa-1','org:a','ci','ci',?,0,0)",vec![int(uid)]);
        db.run("DELETE FROM service_accounts WHERE id='sa-1'", vec![]);
        assert_eq!(next_sa_posix_uid(&mut db), Some(uid + 1));
        db.run("INSERT INTO service_accounts(id,org_id,slug,display_name,posix_uid,created_by,created_at) VALUES('sa-2','org:b','ci','ci',999998,0,0)",vec![]);
        assert_eq!(next_sa_posix_uid(&mut db), Some(999999));
        assert_eq!(next_sa_posix_uid(&mut db), None);
    }

    #[test]
    fn group_sync_only_changes_one_providers_memberships_and_gids_never_recycle() {
        let mut db = Db::test_authority();
        let add = |db: &mut Db| {
            db.run("INSERT INTO org_groups(id,org_id,slug,display_name,created_at) VALUES('ops','org:default','ops','ops',0)",vec![])
        };
        add(&mut db);
        db.run(
            "INSERT INTO org_group_members(group_id,uid) VALUES('ops',7)",
            vec![],
        );
        let before = crate::iam::caller_org_group_gids(&db, "org:default", 7);
        for provider in ["a", "a", "b"] {
            assert!(
                !reconcile_provider_groups(&mut db, "org:default", 7, provider, &["ops".into()]).0
            );
        }
        assert!(!reconcile_provider_groups(&mut db, "org:default", 7, "a", &[]).0);
        assert!(reconcile_provider_groups(&mut db, "org:default", 8, "a", &["ops".into()]).0);
        assert!(!reconcile_provider_groups(&mut db, "org:default", 8, "a", &["ops".into()]).0);
        assert!(reconcile_provider_groups(&mut db, "org:default", 8, "a", &[]).0);
        assert_eq!(
            db.rows::<Value>(
                "SELECT * FROM org_group_members WHERE group_id='ops' AND provider_id IN ('','b')",
                vec![]
            )
            .len(),
            2
        );
        db.run("DELETE FROM org_group_members", vec![]);
        db.run("DELETE FROM org_groups WHERE id='ops'", vec![]);
        add(&mut db);
        db.run(
            "INSERT INTO org_group_members(group_id,uid) VALUES('ops',7)",
            vec![],
        );
        assert!(crate::iam::caller_org_group_gids(&db, "org:default", 7)[0] > before[0]);
    }

    fn seed_test_org_fixture(db: &mut Db) {
        db.run(
            "INSERT OR IGNORE INTO orgs(id,slug,display_name,created_at) VALUES('org:default','default','Test Org',0)",
            vec![],
        );
        db.run(
            "INSERT OR IGNORE INTO namespaces(id,org_id,slug,display_name,created_at) VALUES('ns:default:default','org:default','default','default',0)",
            vec![],
        );
    }

    #[test]
    fn exchange_rechecks_live_key_account_and_policy_and_sa_revocation() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        db.run("INSERT INTO service_accounts(id,org_id,slug,display_name,posix_uid,created_by,created_at) VALUES('sa-ci','org:default','ci','ci',200001,0,0)",vec![]);
        db.run("INSERT INTO service_account_keys(kid,sa_id,org_id,algorithm,public_jwk,created_by,created_at,expires_at) VALUES('k','sa-ci','org:default','ML-DSA-87','{}',0,0,300)",vec![]);
        let sa = get_service_account_by_id(&db, "sa-ci").unwrap();
        let key = get_sa_key_by_kid(&db, "k").unwrap();
        assert!(key_is_current(&db, &key, 200));
        assert!(!key_is_current(&db, &key, 300));
        assert!(sa_is_current(&db, &sa, 1));
        db.run("UPDATE service_account_keys SET revoked=1", vec![]);
        assert!(!key_is_current(&db, &key, 200));
        let result = mint_sa_credential(&mut db, &sa, None, Some("inst".into()), Some(30))
            .ok()
            .unwrap();
        let raw = result["access_token"].as_str().unwrap();
        assert_eq!(result["expires_in"], 30);
        assert!(crate::creds::resolve_service_cred(&db, raw, false, "").is_some());
        bump_policy_epoch(&mut db, "org:default");
        assert!(!sa_is_current(&db, &sa, 1));
        assert!(crate::creds::resolve_service_cred(&db, raw, false, "").is_none());
        let fresh = mint_sa_credential(&mut db, &sa, None, Some("next".into()), Some(30))
            .ok()
            .unwrap();
        let token = fresh["access_token"].as_str().unwrap();
        let credential = crate::creds::resolve_service_cred(&db, token, false, "").unwrap();
        let sid = credential.session();
        let fd = db.add_fd(&sid, None, "/pending", 0, false, auth::now());
        db.run("UPDATE service_accounts SET disabled=1", vec![]);
        assert!(!sa_is_current(&db, &sa, 2));
        assert_eq!(revoke_sa_credentials(&mut db, &sa.id), 2);
        assert!(db.fd(&sid, fd).is_none());
        assert!(crate::creds::resolve_service_cred(&db, token, false, "").is_none());
        assert!(
            db.rows::<Value>("SELECT token FROM credentials WHERE ns LIKE 'sa.%'", vec![])
                .is_empty()
        );
    }

    #[test]
    fn jwks_egress_and_body_size_are_checked_before_parsing() {
        for bad in [
            "http://example.com",
            "https://localhost",
            "https://169.254.169.254/keys",
            "https://[::1]",
            "https://metadata.google.internal",
            "https://user@id.example",
        ] {
            assert!(!public_jwks_url(bad), "{bad}");
        }
        assert!(public_jwks_url("https://id.example/keys"));
        let mut bytes = vec![0; MAX_JWKS_BYTES - 1];
        assert!(append_jwks_chunk(&mut bytes, &[1]).is_some());
        assert!(append_jwks_chunk(&mut bytes, &[2]).is_none());
        assert_eq!(bytes.len(), MAX_JWKS_BYTES);
    }

    #[test]
    fn act_as_retains_parent_resource_and_action_restrictions() {
        let parent = RemoteScope {
            registry_pull: true,
            registry_repos: vec!["one".into()],
            sysroot_ro: true,
            ..Default::default()
        };
        for request in [None, Some(RemoteScope::full())] {
            let effective = act_as_scope(Some(&parent), request);
            assert!(effective.registry_pull && effective.sysroot_ro);
            assert!(!effective.registry_push && !effective.cluster_read);
            assert_eq!(effective.registry_repos, ["one"]);
        }
        // Malformed actAs JSON body returns 400 instead of falling back to broad defaults.
        assert!(parse_impersonate_sa_req(b"").is_ok());
        assert!(parse_impersonate_sa_req(b"   \n ").is_ok());
        assert!(matches!(parse_impersonate_sa_req(b"{bad json"), Err(r) if r.status == 400));
        assert!(matches!(parse_impersonate_sa_req(b"{\"ttl_secs\":\"bad\"}"), Err(r) if r.status == 400));
    }

    #[test]
    fn replacing_org_idp_trust_material_rotates_id_and_invalidates_links_sessions_and_groups() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        db.run(
            "INSERT INTO org_security_policies(org_id,sso_only,updated_at) VALUES('org:default',1,0)",
            vec![],
        );
        db.run(
            "INSERT INTO org_groups(id,org_id,slug,display_name,created_at) VALUES('grp-ops','org:default','ops','ops',0)",
            vec![],
        );
        let (p1, rotated1) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp",
            "Corp SSO",
            "https://idp-1.example.com",
            "client-1",
            "client-1",
            None,
            Some("{\"keys\":[]}"),
            None,
            "groups",
            true,
            true,
            false,
            true,
        );
        assert!(!rotated1);
        db.run(
            "INSERT INTO user_oidc_links(id,uid,provider_scope,issuer,subject,linked_at) VALUES('lnk-1',7,?,'https://idp-1.example.com','sub-1',0)",
            vec![text(&p1.id)],
        );
        record_session_auth_meta(&mut db, "sess-old", "oidc", Some(&p1.id), Some("org:default"));
        assert!(reconcile_provider_groups(&mut db, "org:default", 7, &p1.id, &["ops".into()]).0);
        assert!(org_login_allowed(&db, "org:default", "default", 7, None, false, Some("sess-old")));
        let epoch_before = org_policy_epoch(&db, "org:default");

        // Swapping static_jwks_json must rotate provider ID, drop old links/sessions/groups, and bump epoch.
        let (p2, rotated2) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp",
            "Corp SSO",
            "https://idp-1.example.com",
            "client-1",
            "client-1",
            None,
            Some("{\"keys\":[{\"kty\":\"AKP\"}]}"),
            None,
            "groups",
            true,
            true,
            false,
            true,
        );
        assert!(rotated2);
        assert_ne!(p1.id, p2.id);
        assert!(org_policy_epoch(&db, "org:default") > epoch_before);
        assert!(!org_login_allowed(&db, "org:default", "default", 7, None, false, Some("sess-old")));
        assert!(
            db.rows::<Value>(
                "SELECT id FROM user_oidc_links WHERE provider_scope = ?",
                vec![text(&p1.id)]
            )
            .is_empty()
        );
        assert!(
            crate::iam::caller_org_group_slugs(&db, "org:default", 7).is_empty()
        );

        // Changing allow_classical_rsa also counts as a trust policy change and rotates the provider ID.
        let (p3, rotated3) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp",
            "Corp SSO",
            "https://idp-1.example.com",
            "client-1",
            "client-1",
            None,
            Some("{\"keys\":[{\"kty\":\"AKP\"}]}"),
            None,
            "groups",
            true,
            true,
            true,
            true,
        );
        assert!(rotated3);
        assert_ne!(p2.id, p3.id);
        assert!(p3.allow_classical_rsa);
    }

    #[test]
    fn client_generated_sa_key_validation_rejects_private_material_and_verifies_ml_dsa_87_jws() {
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let pub_val = serde_json::to_value(&kp.public_jwk).unwrap();
        let now = 1_700_000_000u64;

        // Valid client-generated RFC 9964 public JWK + ML-KEM-1024 PK succeeds.
        let valid_req = CreateSaKeyReq {
            public_jwk: pub_val.clone(),
            kem_public_key_b64: kp.kem_public_key_b64.clone(),
            label: Some("deploy-bot".into()),
            expires_at: Some(now + 3600),
            ttl_secs: None,
        };
        let validated = validate_create_sa_key_req(&valid_req, now)
            .expect("valid RFC 9964 SA key");
        assert_eq!(validated.kid, kp.public_jwk.kid);
        assert_eq!(validated.label.as_deref(), Some("deploy-bot"));

        // Uploading private_jwk (`priv` field) MUST be rejected with 400!
        let priv_req = CreateSaKeyReq {
            public_jwk: serde_json::to_value(&kp.private_jwk).unwrap(),
            kem_public_key_b64: kp.kem_public_key_b64.clone(),
            label: None,
            expires_at: None,
            ttl_secs: None,
        };
        assert!(matches!(validate_create_sa_key_req(&priv_req, now), Err(r) if r.status == 400));

        // Classical private field `d` MUST be rejected with 400!
        let mut with_d = pub_val.clone();
        with_d["d"] = json!("secret");
        let d_req = CreateSaKeyReq {
            public_jwk: with_d,
            kem_public_key_b64: kp.kem_public_key_b64.clone(),
            label: None,
            expires_at: None,
            ttl_secs: None,
        };
        assert!(matches!(validate_create_sa_key_req(&d_req, now), Err(r) if r.status == 400));

        // Mismatched kid MUST be rejected with 400!
        let mut bad_kid = pub_val.clone();
        bad_kid["kid"] = json!("0".repeat(96));
        let bad_kid_req = CreateSaKeyReq {
            public_jwk: bad_kid,
            kem_public_key_b64: kp.kem_public_key_b64.clone(),
            label: None,
            expires_at: None,
            ttl_secs: None,
        };
        assert!(matches!(validate_create_sa_key_req(&bad_kid_req, now), Err(r) if r.status == 400));

        // Wrong ML-KEM-1024 PK length MUST be rejected with 400!
        let bad_kem_req = CreateSaKeyReq {
            public_jwk: pub_val.clone(),
            kem_public_key_b64: "AAAA".into(),
            label: None,
            expires_at: None,
            ttl_secs: None,
        };
        assert!(matches!(validate_create_sa_key_req(&bad_kem_req, now), Err(r) if r.status == 400));

        // Sign a real RFC 9964 ML-DSA-87 JWS and verify end-to-end!
        let payload = json!({
            "iss": "ci@default.sa.os",
            "sub": "ci@default.sa.os",
            "aud": "https://os.example.test",
            "iat": now,
            "exp": now + 300,
            "jti": "jti-ml-dsa-1",
        });
        let jwt = pqc_auth::sign_sa_jwt(&kp.private_jwk, &payload.to_string()).unwrap();
        let parsed = parse_jwt_unverified(&jwt).unwrap();
        assert_eq!(parsed.header.alg, JWT_ALG_ML_DSA_87);
        assert_eq!(parsed.header.kid.as_deref(), Some(kp.public_jwk.kid.as_str()));
        assert!(verify_ml_dsa_87_jwk(
            &validated.public_jwk,
            &parsed.signing_input,
            &parsed.signature_b64,
        ));

        // Tampered signing input must fail verification.
        assert!(!verify_ml_dsa_87_jwk(
            &validated.public_jwk,
            &format!("{}x", parsed.signing_input),
            &parsed.signature_b64,
        ));

        // JWKS candidate selection + ML-DSA-87 verification matches exact kid only.
        let jwks = json!({ "keys": [validated.public_jwk.clone()] });
        let candidates =
            select_jwks_candidates(&jwks, parsed.header.kid.as_deref(), &parsed.header.alg);
        assert_eq!(candidates.len(), 1);
        assert!(verify_ml_dsa_87_jwk(
            &candidates[0],
            &parsed.signing_input,
            &parsed.signature_b64,
        ));

        // Direct verify_ml_dsa_87_jwk rejects AKP missing `alg` or with `key_ops` lacking `"verify"`.
        let mut no_alg = validated.public_jwk.clone();
        no_alg.as_object_mut().unwrap().remove("alg");
        assert!(!verify_ml_dsa_87_jwk(
            &no_alg,
            &parsed.signing_input,
            &parsed.signature_b64,
        ));
        let mut sign_only = validated.public_jwk.clone();
        sign_only["key_ops"] = json!(["sign"]);
        assert!(!verify_ml_dsa_87_jwk(
            &sign_only,
            &parsed.signing_input,
            &parsed.signature_b64,
        ));
        // Low-1: Duplicate `key_ops` values MUST be rejected per RFC 7517 §4.3.
        let mut dup_ops = validated.public_jwk.clone();
        dup_ops["key_ops"] = json!(["verify", "verify"]);
        assert!(!verify_ml_dsa_87_jwk(
            &dup_ops,
            &parsed.signing_input,
            &parsed.signature_b64,
        ));
    }

    #[test]
    fn m6_raw_body_bounds_duplicate_members_private_static_jwks_and_m7_oidc_patch() {
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let now = 1_700_000_000u64;
        let valid_pub = kp.public_jwk.pub_b64.clone();

        // 1. Raw body > 128 KiB MUST be rejected with 413 BEFORE JSON parsing on ALL static JWKS & SA key endpoints.
        let oversized = vec![b' '; MAX_JWKS_BYTES + 1];
        assert!(matches!(parse_sa_key_request_bytes(&oversized, now), Err(r) if r.status == 413));
        assert!(matches!(parse_workload_identity_request_bytes(&oversized), Err(r) if r.status == 413));
        assert!(matches!(parse_oidc_provider_request_bytes(&oversized), Err(r) if r.status == 413));
        assert!(matches!(parse_patch_oidc_provider_request_bytes(&oversized), Err(r) if r.status == 413));

        // 2. Duplicate JSON object members in original raw request bytes MUST be rejected with 400!
        let dup_sa_key = format!(
            r#"{{"public_jwk":{{"kty":"AKP","alg":"ML-DSA-87","kid":"{}","pub":"{}","pub":"{}"}},"kem_public_key_b64":"{}"}}"#,
            kp.public_jwk.kid, kp.public_jwk.pub_b64, kp.public_jwk.pub_b64, kp.kem_public_key_b64
        );
        assert!(matches!(
            parse_sa_key_request_bytes(dup_sa_key.as_bytes(), now),
            Err(r) if r.status == 400
        ));

        let dup_wi = format!(
            r#"{{"provider_kind":"oidc","issuer":"https://idp.example.com","subject_pattern":"sub:*","audience":"aud","static_jwks":{{"keys":[{{"kty":"AKP","alg":"ML-DSA-87","pub":"{valid_pub}","pub":"{valid_pub}"}}]}}}}"#
        );
        assert!(matches!(
            parse_workload_identity_request_bytes(dup_wi.as_bytes()),
            Err(r) if r.status == 400
        ));

        let dup_oidc = br#"{"slug":"corp","issuer":"https://idp.example.com","client_id":"cid","client_id":"cid2","static_jwks":{"keys":[]}}"#;
        assert!(matches!(
            parse_oidc_provider_request_bytes(dup_oidc),
            Err(r) if r.status == 400
        ));

        let dup_patch = br#"{"allow_classical_rsa":true,"allow_classical_rsa":false}"#;
        assert!(matches!(
            parse_patch_oidc_provider_request_bytes(dup_patch),
            Err(r) if r.status == 400
        ));

        // 3. Private/secret JWK fields rejected recursively with 400 BEFORE SQLite, including OS SA export bundles!
        for field in [
            "d",
            "p",
            "q",
            "dp",
            "dq",
            "qi",
            "oth",
            "priv",
            "k",
            "private_jwk",
            "kem_seed_b64",
            "ml_kem_1024_seed_b64",
            "ml_dsa_87_seed_b64",
            "ml_dsa_87_seed",
            "ml_kem_1024_seed",
            "seed",
            "private_key",
        ] {
            let mut sa_jwk = serde_json::to_value(&kp.public_jwk).unwrap();
            sa_jwk[field] = json!("SECRET");
            let sa_raw = serde_json::to_vec(&json!({
                "public_jwk": sa_jwk,
                "kem_public_key_b64": kp.kem_public_key_b64,
            }))
            .unwrap();
            assert!(
                matches!(parse_sa_key_request_bytes(&sa_raw, now), Err(r) if r.status == 400),
                "SA key with private field {field} must return 400"
            );

            let mut jwk_entry = json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub});
            jwk_entry[field] = json!("SECRET");
            let wi_raw = serde_json::to_vec(&json!({
                "provider_kind": "oidc",
                "issuer": "https://idp.example.com",
                "subject_pattern": "sub:*",
                "audience": "aud",
                "static_jwks": { "keys": [jwk_entry.clone()] }
            }))
            .unwrap();
            assert!(
                matches!(parse_workload_identity_request_bytes(&wi_raw), Err(r) if r.status == 400),
                "WI static_jwks with private field {field} must return 400"
            );

            let oidc_raw = serde_json::to_vec(&json!({
                "slug": "corp",
                "issuer": "https://idp.example.com",
                "client_id": "cid",
                "static_jwks": { "keys": [jwk_entry.clone()] }
            }))
            .unwrap();
            assert!(
                matches!(parse_oidc_provider_request_bytes(&oidc_raw), Err(r) if r.status == 400),
                "OIDC static_jwks with private field {field} must return 400"
            );

            let patch_raw = serde_json::to_vec(&json!({
                "static_jwks": { "keys": [jwk_entry] }
            }))
            .unwrap();
            assert!(
                matches!(parse_patch_oidc_provider_request_bytes(&patch_raw), Err(r) if r.status == 400),
                "OIDC PATCH static_jwks with private field {field} must return 400"
            );
        }

        // Uploading an SA private-key export bundle (`private_jwk` + `kem_seed_b64`) or extra
        // top-level wrapper fields as static_jwks MUST be rejected with 400!
        let sa_export_bundle = json!({
            "sa_id": "sa:default:bot",
            "sa_email": "bot@default.sa.os",
            "kid": kp.kid,
            "public_jwk": kp.public_jwk,
            "private_jwk": kp.private_jwk,
            "kem_public_key_b64": kp.kem_public_key_b64,
            "kem_seed_b64": kp.kem_seed_b64,
        });
        let export_oidc_raw = serde_json::to_vec(&json!({
            "slug": "corp",
            "issuer": "https://idp.example.com",
            "client_id": "cid",
            "static_jwks": sa_export_bundle,
        }))
        .unwrap();
        assert!(matches!(
            parse_oidc_provider_request_bytes(&export_oidc_raw),
            Err(r) if r.status == 400
        ));

        // 4. M7: PATCH /oidc/providers/:slug preserves valid static_jwks_json & custom audience while toggling allow_classical_rsa!
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let static_str = serde_json::to_string(&json!({
            "keys": [{"kty": "AKP", "alg": "ML-DSA-87", "kid": "k1", "pub": valid_pub}]
        }))
        .unwrap();
        let (created, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp",
            "Corp SSO",
            "https://sso.example.com",
            "client-1",
            "custom-aud-1",
            None,
            Some(&static_str),
            Some("example.com"),
            "roles",
            true,
            false,
            false,
            true,
        );
        let (patch_req, patch_jwks) =
            parse_patch_oidc_provider_request_bytes(br#"{"allow_classical_rsa":true}"#)
                .ok()
                .unwrap();
        let (updated, rotated) = patch_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp",
            &patch_req,
            patch_jwks,
        )
        .ok()
        .unwrap();
        assert!(rotated, "toggling allow_classical_rsa must rotate provider ID");
        assert_ne!(updated.id, created.id);
        assert!(updated.allow_classical_rsa);
        assert!(updated.has_static_jwks);
        assert_eq!(updated.audience, "custom-aud-1");
        assert_eq!(updated.verified_domain.as_deref(), Some("example.com"));
        assert_eq!(updated.group_claim, "roles");
        assert!(!updated.auto_provision);
        let stored_row = get_org_oidc_raw(&db, "org:default", "corp").unwrap();
        assert_eq!(stored_row.static_jwks_json.as_deref(), Some(static_str.as_str()));

        // 5. M6: PATCH preserving an unvalidated legacy `static_jwks_json` containing private/wrapper
        //    fields MUST fail closed with 400 instead of rewriting legacy JSON!
        let legacy_bad = serde_json::to_string(&sa_export_bundle).unwrap();
        db.run(
            "UPDATE org_oidc_providers SET static_jwks_json = ? WHERE org_id = 'org:default' AND slug = 'corp'",
            vec![text(&legacy_bad)],
        );
        let (patch_name, patch_none) =
            parse_patch_oidc_provider_request_bytes(br#"{"display_name":"Renamed"}"#)
                .ok()
                .unwrap();
        assert!(matches!(
            patch_org_oidc_provider_db(
                &mut db,
                "org:default",
                "default",
                0,
                "corp",
                &patch_name,
                patch_none,
            ),
            Err(r) if r.status == 400
        ));
    }

    #[test]
    fn oidc_trust_change_and_disable_immediately_revoke_browser_sessions_and_pat_access() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let static_str = serde_json::to_string(&json!({
            "keys": [{"kty": "AKP", "alg": "ML-DSA-87", "kid": kp.kid, "pub": kp.public_jwk.pub_b64}]
        }))
        .unwrap();

        // Create a non-guest OIDC user (uid 42).
        db.set_group("ssoalice", 42);
        db.set_user(
            "ssoalice",
            &User {
                id: 42,
                group: 42,
                groups: BTreeSet::new(),
                home: "/home/ssoalice".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );

        let (prov1, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp-sso",
            "Corp SSO",
            "https://sso.example.com",
            "client-1",
            "client-1",
            None,
            Some(&static_str),
            None,
            "groups",
            false,
            true,
            false,
            true,
        );

        // Issue a real OIDC browser session (`sessions` + `unlock_share` + `session_auth_meta`).
        let (_, tok1) = auth::issue(&mut db, None, 42);
        let key1 = auth::token_hash(&tok1);
        let now = auth::now();
        assert!(db.ensure_session_unlock_share(&key1, now).is_some());
        record_session_auth_meta(&mut db, &key1, "oidc", Some(&prov1.id), Some("org:default"));

        // Before revocation: `auth::identity` resolves uid 42 and `/api/cloud-auth/pats` works!
        assert_eq!(auth::identity(&db, Some(&key1)).id, 42);
        assert!(db.session_unlock_share(&key1, now).is_some());
        let pat_ok = crate::api::pat_create_reply(
            &mut db,
            None,
            None,
            Some(&key1),
            os_cloud_iam::identity::CreatePatReq {
                label: "before-revoke".into(),
                ttl_secs: Some(300),
                scope: None,
            },
        );
        assert_eq!(pat_ok.status, 201);

        // Case A: Disabling the OIDC provider via PATCH MUST immediately delete `sessions` +
        // `unlock_share` + `session_auth_meta`, rejecting `auth::identity` and `/api/cloud-auth/pats`!
        let (disable_patch, no_jwks) =
            parse_patch_oidc_provider_request_bytes(br#"{"enabled":false}"#)
                .ok()
                .unwrap();
        let (prov_disabled, _) = patch_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp-sso",
            &disable_patch,
            no_jwks,
        )
        .ok()
        .unwrap();
        assert!(!prov_disabled.enabled);
        assert!(db.session(&key1).is_none());
        assert!(db.session_unlock_share(&key1, now).is_none());
        assert_eq!(auth::identity(&db, Some(&key1)).id, GUEST);
        let pat_after_disable = crate::api::pat_create_reply(
            &mut db,
            None,
            None,
            Some(&key1),
            os_cloud_iam::identity::CreatePatReq {
                label: "after-disable".into(),
                ttl_secs: Some(300),
                scope: None,
            },
        );
        assert_eq!(pat_after_disable.status, 401);
        assert_eq!(
            crate::api::pat_list_reply(&db, None, None, Some(&key1)).status,
            401
        );

        // Re-enable provider and issue a second OIDC browser session.
        let (enable_patch, no_jwks2) =
            parse_patch_oidc_provider_request_bytes(br#"{"enabled":true}"#)
                .ok()
                .unwrap();
        let (prov2, _) = patch_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp-sso",
            &enable_patch,
            no_jwks2,
        )
        .ok()
        .unwrap();
        let (_, tok2) = auth::issue(&mut db, None, 42);
        let key2 = auth::token_hash(&tok2);
        assert!(db.ensure_session_unlock_share(&key2, now).is_some());
        record_session_auth_meta(&mut db, &key2, "oidc", Some(&prov2.id), Some("org:default"));
        assert_eq!(auth::identity(&db, Some(&key2)).id, 42);
        assert_eq!(
            crate::api::pat_list_reply(&db, None, None, Some(&key2)).status,
            200
        );

        // Case B: Trust change (`PATCH {"allow_classical_rsa": true}`) MUST immediately delete
        // `sessions` + `unlock_share` + `session_auth_meta`, rejecting `auth::identity` and PAT endpoints!
        let (rsa_patch, no_jwks3) =
            parse_patch_oidc_provider_request_bytes(br#"{"allow_classical_rsa":true}"#)
                .ok()
                .unwrap();
        let (prov3, rotated) = patch_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "corp-sso",
            &rsa_patch,
            no_jwks3,
        )
        .ok()
        .unwrap();
        assert!(rotated);
        assert_ne!(prov3.id, prov2.id);
        assert!(db.session(&key2).is_none());
        assert!(db.session_unlock_share(&key2, now).is_none());
        assert_eq!(auth::identity(&db, Some(&key2)).id, GUEST);
        assert_eq!(
            crate::api::pat_create_reply(
                &mut db,
                None,
                None,
                Some(&key2),
                os_cloud_iam::identity::CreatePatReq {
                    label: "after-rsa-toggle".into(),
                    ttl_secs: Some(300),
                    scope: None,
                },
            )
            .status,
            401
        );
        assert_eq!(
            crate::api::pat_list_reply(&db, None, None, Some(&key2)).status,
            401
        );
    }

    #[test]
    fn high4_orphaned_keyless_oidc_sessions_revoked_and_legacy_malformed_jwks_can_be_disabled() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let now = auth::now();

        // Create keyless OIDC-provisioned user (uid 43).
        db.set_group("legacyoidc", 43);
        db.set_user(
            "legacyoidc",
            &User {
                id: 43,
                group: 43,
                groups: BTreeSet::new(),
                home: "/guest/legacyoidc".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        db.init_keyless_pqc_user(43, &auth::new_user_id(), now);

        // Insert a provider with an inherited standalone JWK (not canonical `{"keys":[...]}`)!
        let standalone_jwk_str = serde_json::to_string(&kp.public_jwk).unwrap();
        let (prov, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "legacy-idp",
            "Legacy IdP",
            "https://legacy.example.com",
            "cid-legacy",
            "cid-legacy",
            None,
            Some(&standalone_jwk_str),
            None,
            "groups",
            false,
            true,
            false,
            true,
        );
        // Standalone JWK MUST NOT verify tokens (`select_jwks_candidates` returns empty).
        let standalone_val: Value = serde_json::from_str(&standalone_jwk_str).unwrap();
        assert!(
            select_jwks_candidates(&standalone_val, Some(&kp.kid), "ML-DSA-87").is_empty(),
            "inherited standalone JWK must never produce verification candidates"
        );

        // Link keyless user 43 to `prov.id` and simulate an ORPHANED live session row in `sessions`
        // whose `session_auth_meta` row was already deleted by a pre-upgrade revocation!
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('lnk-legacy-1', 43, ?, 'https://legacy.example.com', 'sub-43', ?)",
            vec![text(&prov.id), int(now)],
        );
        let (_, orphaned_tok) = auth::issue(&mut db, None, 43);
        let orphaned_key = auth::token_hash(&orphaned_tok);
        assert!(db.ensure_session_unlock_share(&orphaned_key, now).is_some());
        // Verify no `session_auth_meta` and no `oidc_provider_id` exist on this legacy session.
        assert_eq!(auth::identity(&db, Some(&orphaned_key)).id, 43);

        // 1. Editing display_name while still enabled MUST still fail 400 (M6)!
        let (rename_patch, rename_jwks) =
            parse_patch_oidc_provider_request_bytes(br#"{"display_name":"Renamed Legacy"}"#)
                .ok()
                .unwrap();
        assert!(matches!(
            patch_org_oidc_provider_db(
                &mut db,
                "org:default",
                "default",
                0,
                "legacy-idp",
                &rename_patch,
                rename_jwks,
            ),
            Err(r) if r.status == 400
        ));

        // 2. Disable-only PATCH (`{"enabled":false}`, no `static_jwks`) MUST SUCCEED even with
        //    malformed/standalone legacy `static_jwks_json` AND immediately revoke the orphaned
        //    keyless OIDC session!
        let (disable_patch, no_jwks) =
            parse_patch_oidc_provider_request_bytes(br#"{"enabled":false}"#)
                .ok()
                .unwrap();
        let (disabled, _) = patch_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "legacy-idp",
            &disable_patch,
            no_jwks,
        )
        .ok()
        .unwrap();
        assert!(!disabled.enabled);
        assert!(
            db.session(&orphaned_key).is_none(),
            "orphaned keyless OIDC session without session_auth_meta must be revoked on disable"
        );
        assert!(db.session_unlock_share(&orphaned_key, now).is_none());
        assert_eq!(auth::identity(&db, Some(&orphaned_key)).id, GUEST);

        // 3. Re-enabling without fixing legacy `static_jwks_json` MUST still fail 400!
        let (reenable_patch, no_jwks2) =
            parse_patch_oidc_provider_request_bytes(br#"{"enabled":true}"#)
                .ok()
                .unwrap();
        assert!(matches!(
            patch_org_oidc_provider_db(
                &mut db,
                "org:default",
                "default",
                0,
                "legacy-idp",
                &reenable_patch,
                no_jwks2,
            ),
            Err(r) if r.status == 400
        ));

        // 4. Existing-store lookup check (`db.rs::session`): even if an orphaned keyless session row
        //    was ALREADY left behind in SQLite before upgrade (with provider disabled or deleted and
        //    `session_auth_meta` gone), ordinary `db.session()` & `auth::identity()` MUST fail closed!
        let (_, pre_upgrade_tok) = auth::issue(&mut db, None, 43);
        let pre_upgrade_key = auth::token_hash(&pre_upgrade_tok);
        assert!(
            db.session(&pre_upgrade_key).is_none(),
            "existing-store orphaned keyless OIDC session must fail closed on db.session()"
        );
        assert_eq!(auth::identity(&db, Some(&pre_upgrade_key)).id, GUEST);
        assert_eq!(
            crate::api::pat_list_reply(&db, None, None, Some(&pre_upgrade_key)).status,
            401
        );

        // 5. Provider deletion ALSO deletes orphaned keyless OIDC sessions on a clean store,
        //    and M6 scrubs malformed/private legacy `static_jwks_json` to NULL on disable!
        let mut clean_db = Db::test_authority();
        seed_test_org_fixture(&mut clean_db);
        clean_db.set_group("deloidc", 44);
        clean_db.set_user(
            "deloidc",
            &User {
                id: 44,
                group: 44,
                groups: BTreeSet::new(),
                home: "/guest/deloidc".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        clean_db.init_keyless_pqc_user(44, &auth::new_user_id(), now);
        let valid_jwks = serde_json::to_string(&json!({ "keys": [kp.public_jwk] })).unwrap();
        let (prov2, _) = upsert_org_oidc_provider_db(
            &mut clean_db,
            "org:default",
            "default",
            0,
            "del-idp",
            "Delete Me",
            "https://del.example.com",
            "cid-del",
            "cid-del",
            None,
            Some(&valid_jwks),
            None,
            "groups",
            false,
            true,
            false,
            true,
        );
        clean_db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('lnk-del-1', 44, ?, 'https://del.example.com', 'sub-del-44', ?)",
            vec![text(&prov2.id), int(now)],
        );
        let (_, del_orphan_tok) = auth::issue(&mut clean_db, None, 44);
        let del_orphan_key = auth::token_hash(&del_orphan_tok);
        // No revocation history exists yet and active link exists, so session is initially visible.
        assert_eq!(auth::identity(&clean_db, Some(&del_orphan_key)).id, 44);
        // Revoke + delete provider (mirrors DELETE /oidc/providers/:slug order).
        revoke_oidc_provider_sessions(&mut clean_db, &prov2.id);
        clean_db.run(
            "DELETE FROM user_oidc_links WHERE provider_scope = ?",
            vec![text(&prov2.id)],
        );
        clean_db.run(
            "DELETE FROM org_oidc_providers WHERE id = ?",
            vec![text(&prov2.id)],
        );
        assert!(clean_db.session(&del_orphan_key).is_none());
        assert_eq!(auth::identity(&clean_db, Some(&del_orphan_key)).id, GUEST);
    }

    #[test]
    fn high4_m6_r4_vault_enrolled_and_multi_provider_revocation_and_disabled_jwks_scrub() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        let now = auth::now();

        // Keyless user 50 linked to BOTH prov_a and prov_b.
        db.set_group("multi_keyless", 50);
        db.set_user(
            "multi_keyless",
            &User {
                id: 50,
                group: 50,
                groups: BTreeSet::new(),
                home: "/guest/multi_keyless".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        db.init_keyless_pqc_user(50, &auth::new_user_id(), now);

        // Vault-enrolled user 51 (`keyless = false`).
        db.set_group("vault_user", 51);
        db.set_user(
            "vault_user",
            &User {
                id: 51,
                group: 51,
                groups: BTreeSet::new(),
                home: "/guest/vault_user".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        let enrolled_uid = auth::new_user_id();
        let enroll = pqc_auth::generate_enrollment_with_params(
            &enrolled_uid,
            "Vault-User-Pass-1!",
            pqc_auth::default_kdf_params([0x51; 32]),
        )
        .unwrap();
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid: 51,
            user_id: enrolled_uid,
            key_version: 1,
            kdf_json: Some(serde_json::to_string(&enroll.kdf_params).unwrap()),
            recovery_salt_b64: Some(enroll.recovery_salt_b64.clone()),
            auth_pk_b64: Some(enroll.auth_pk_b64.clone()),
            recovery_pk_b64: Some(enroll.recovery_pk_b64.clone()),
            ml_kem_1024_pk_b64: Some(enroll.ml_kem_1024_pk_b64.clone()),
            ml_dsa_87_pk_b64: Some(enroll.ml_dsa_87_pk_b64.clone()),
            pw_wrapped_at_rest: None,
            recovery_wrapped_at_rest: None,
            keyless: false,
            updated_at: now,
        });

        let valid_jwks = serde_json::to_string(&json!({ "keys": [kp.public_jwk] })).unwrap();
        // Legacy provider A has a PRIVATE JWK (`private_jwk` with `"priv"`) stored raw in SQLite!
        let private_jwks = serde_json::to_string(&json!({ "keys": [kp.private_jwk] })).unwrap();
        let (prov_a, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "idp-a",
            "IdP A",
            "https://idp-a.example.com",
            "cid-a",
            "cid-a",
            None,
            Some(&private_jwks),
            None,
            "groups",
            false,
            true,
            false,
            true,
        );
        let (prov_b, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "idp-b",
            "IdP B",
            "https://idp-b.example.com",
            "cid-b",
            "cid-b",
            None,
            Some(&valid_jwks),
            None,
            "groups",
            false,
            true,
            false,
            true,
        );
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('lnk-50-a', 50, ?, 'https://idp-a.example.com', 'sub-50-a', ?)",
            vec![text(&prov_a.id), int(now)],
        );
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('lnk-50-b', 50, ?, 'https://idp-b.example.com', 'sub-50-b', ?)",
            vec![text(&prov_b.id), int(now)],
        );
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, linked_at) \
             VALUES('lnk-51-a', 51, ?, 'https://idp-a.example.com', 'sub-51-a', ?)",
            vec![text(&prov_a.id), int(now)],
        );

        // Issue sessions BEFORE disabling prov_a:
        // 1. Keyless user 50 session explicitly issued by prov_b (MUST SURVIVE prov_a revocation!)
        let (_, tok_50_b) = auth::issue(&mut db, None, 50);
        let key_50_b = auth::token_hash(&tok_50_b);
        record_session_auth_meta(&mut db, &key_50_b, "oidc", Some(&prov_b.id), Some("org:default"));
        // 2. Keyless user 50 session explicitly issued by prov_a (MUST BE REVOKED!)
        let (_, tok_50_a) = auth::issue(&mut db, None, 50);
        let key_50_a = auth::token_hash(&tok_50_a);
        record_session_auth_meta(&mut db, &key_50_a, "oidc", Some(&prov_a.id), Some("org:default"));
        // 3. Keyless user 50 legacy metadata-less cookie (MUST BE REVOKED!)
        let (_, tok_50_legacy) = auth::issue(&mut db, None, 50);
        let key_50_legacy = auth::token_hash(&tok_50_legacy);
        // 4. Vault-enrolled user 51 explicit PQC session (MUST SURVIVE prov_a revocation!)
        let (_, tok_51_pqc) = auth::issue(&mut db, None, 51);
        let key_51_pqc = auth::token_hash(&tok_51_pqc);
        record_session_auth_meta(&mut db, &key_51_pqc, "pqc", None, None);
        // 5. Vault-enrolled user 51 legacy metadata-less cookie (MUST BE REVOKED!)
        let (_, tok_51_legacy) = auth::issue(&mut db, None, 51);
        let key_51_legacy = auth::token_hash(&tok_51_legacy);

        // Disable prov_a via PATCH (`{"enabled": false}`, omitted `static_jwks`).
        let (disable_patch, no_jwks) =
            parse_patch_oidc_provider_request_bytes(br#"{"enabled":false}"#)
                .ok()
                .unwrap();
        let (disabled_a, _) = patch_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "idp-a",
            &disable_patch,
            no_jwks,
        )
        .ok()
        .unwrap();
        assert!(!disabled_a.enabled);

        // M6: Private legacy `static_jwks_json` MUST be scrubbed to NULL on disabled PATCH (never written back!).
        #[derive(Deserialize)]
        struct RawJwksRow {
            static_jwks_json: Option<String>,
        }
        let stored_a = db
            .rows::<RawJwksRow>(
                "SELECT static_jwks_json FROM org_oidc_providers WHERE id = ?",
                vec![text(&disabled_a.id)],
            )
            .pop()
            .unwrap();
        assert!(
            stored_a.static_jwks_json.is_none(),
            "M6: disabled PATCH with inherited private/malformed static_jwks MUST scrub static_jwks_json to NULL"
        );

        // Additional High 4 sweep checks:
        assert!(db.session(&key_50_a).is_none(), "prov_a session must be revoked");
        assert!(db.session(&key_50_legacy).is_none(), "keyless legacy metadata-less session must be revoked");
        assert!(db.session(&key_51_legacy).is_none(), "vault-enrolled legacy metadata-less session must be revoked");
        assert_eq!(
            auth::identity(&db, Some(&key_50_b)).id,
            50,
            "Additional High 4: revoking prov_a MUST NOT delete keyless user's session explicitly issued by prov_b!"
        );
        assert_eq!(
            auth::identity(&db, Some(&key_51_pqc)).id,
            51,
            "Additional High 4: revoking prov_a MUST NOT delete vault-enrolled user's explicit PQC session!"
        );

        // Additional High 4 lookup checks (`db.rs:2389` & `db.rs:2414`):
        // Simulate pre-upgrade orphaned metadata-less cookies ALREADY sitting in SQLite AFTER prov_a was disabled:
        // 1. Keyless user 50 who STILL has enabled prov_b link -> MUST FAIL CLOSED!
        let (_, pre_50_tok) = auth::issue(&mut db, None, 50);
        let pre_50_key = auth::token_hash(&pre_50_tok);
        assert!(
            db.session(&pre_50_key).is_none(),
            "db.rs:2414: keyless user with another enabled link MUST still fail closed on metadata-less legacy cookie"
        );
        // 2. Vault-enrolled user 51 (even after deleting their prov_a link!) -> MUST FAIL CLOSED!
        db.run("DELETE FROM user_oidc_links WHERE uid = 51", vec![]);
        let (_, pre_51_tok) = auth::issue(&mut db, None, 51);
        let pre_51_key = auth::token_hash(&pre_51_tok);
        assert!(
            db.session(&pre_51_key).is_none(),
            "db.rs:2389: vault-enrolled user MUST fail closed on metadata-less legacy cookie after OIDC revocation"
        );
        // Meanwhile, explicit PQC session and explicit prov_b session STILL work!
        assert_eq!(auth::identity(&db, Some(&key_51_pqc)).id, 51);
        assert_eq!(auth::identity(&db, Some(&key_50_b)).id, 50);

        // M6: Patching a disabled provider with VALID canonical `static_jwks` preserves canonical JSON!
        let (disabled_b, _) = patch_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            0,
            "idp-b",
            &disable_patch,
            None,
        )
        .ok()
        .unwrap();
        let stored_b = db
            .rows::<RawJwksRow>(
                "SELECT static_jwks_json FROM org_oidc_providers WHERE id = ?",
                vec![text(&disabled_b.id)],
            )
            .pop()
            .unwrap();
        assert!(
            stored_b.static_jwks_json.is_some(),
            "valid canonical static_jwks_json should remain preserved when disabling a valid provider"
        );

        // Additional High 4 (Round 5): `oidc.provider.upsert` trust-rotation audit record in a
        // clean store MUST ALSO cause unattributed legacy metadata-less cookies to fail closed on
        // `db.session()` while explicit PQC and live OIDC sessions remain valid!
        let mut upsert_db = Db::test_authority();
        seed_test_org_fixture(&mut upsert_db);
        upsert_db.set_group("upsert_user", 52);
        upsert_db.set_user(
            "upsert_user",
            &User {
                id: 52,
                group: 52,
                groups: BTreeSet::new(),
                home: "/guest/upsert_user".into(),
                locked: false,
                salt: String::new(),
                hash: String::new(),
            },
        );
        upsert_db.init_keyless_pqc_user(52, &auth::new_user_id(), now);
        let (prov_u, _) = upsert_org_oidc_provider_db(
            &mut upsert_db,
            "org:default",
            "default",
            0,
            "upsert-idp",
            "Upsert IdP",
            "https://upsert.example.com",
            "cid-u",
            "cid-u",
            None,
            Some(&valid_jwks),
            None,
            "groups",
            false,
            true,
            false,
            true,
        );
        record_audit(
            &mut upsert_db,
            "org:default",
            0,
            "user:root",
            "oidc.provider.upsert",
            &prov_u.id,
            "allow",
            "issuer=https://upsert.example.com rotated=true",
        );
        let (_, legacy_u_tok) = auth::issue(&mut upsert_db, None, 52);
        let legacy_u_key = auth::token_hash(&legacy_u_tok);
        assert!(
            upsert_db.session(&legacy_u_key).is_none(),
            "db.rs:2425: unattributed legacy cookie MUST fail closed after oidc.provider.upsert rotation"
        );
        assert!(
            !crate::creds::cred_ns_alive(&upsert_db, &format!("session.{legacy_u_key}"), now),
            "creds.rs:603: cred_ns_alive MUST fail closed on an orphaned OIDC session rejected by oidc_session_revoked"
        );
        let (_, explicit_oidc_tok) = auth::issue(&mut upsert_db, None, 52);
        let explicit_oidc_key = auth::token_hash(&explicit_oidc_tok);
        record_session_auth_meta(
            &mut upsert_db,
            &explicit_oidc_key,
            "oidc",
            Some(&prov_u.id),
            Some("org:default"),
        );
        assert_eq!(auth::identity(&upsert_db, Some(&explicit_oidc_key)).id, 52);
        assert!(crate::creds::cred_ns_alive(
            &upsert_db,
            &format!("session.{explicit_oidc_key}"),
            now
        ));
        let (_, explicit_pqc_tok) = auth::issue(&mut upsert_db, None, 52);
        let explicit_pqc_key = auth::token_hash(&explicit_pqc_tok);
        record_session_auth_meta(&mut upsert_db, &explicit_pqc_key, "pqc", None, None);
        assert_eq!(auth::identity(&upsert_db, Some(&explicit_pqc_key)).id, 52);
        assert!(crate::creds::cred_ns_alive(
            &upsert_db,
            &format!("session.{explicit_pqc_key}"),
            now
        ));
    }

    #[test]
    fn h3_oidc_group_sync_removal_and_provider_policy_change_enqueue_revocation() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let now = auth::now();
        crate::test_sql::user(&mut db, 3001, "owner_o");
        crate::test_sql::user(&mut db, 3002, "alice_o");
        let kp_alice = pqc_auth::generate_sa_keypair().unwrap();
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid: 3002,
            user_id: "u-alice-o".into(),
            key_version: 1,
            kdf_json: None,
            recovery_salt_b64: None,
            auth_pk_b64: None,
            recovery_pk_b64: None,
            ml_kem_1024_pk_b64: Some(kp_alice.kem_public_key_b64.clone()),
            ml_dsa_87_pk_b64: Some(kp_alice.public_jwk.pub_b64.clone()),
            pw_wrapped_at_rest: None,
            recovery_wrapped_at_rest: None,
            keyless: false,
            updated_at: now,
        });
        let alice_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &kp_alice.kem_public_key_b64,
            "alice_kem",
        )
        .unwrap();
        let alice_kem = pqc_auth::volume_key_id_hex(&alice_pk);
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) VALUES('org:default', 3001, 'owner', ?), ('org:default', 3002, 'viewer', ?)",
            vec![int(now), int(now)],
        );
        db.run(
            "INSERT INTO org_groups(id, org_id, slug, display_name, created_at) VALUES('grp:default:eng', 'org:default', 'eng', 'Eng', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, created_by, created_at, state) \
             VALUES('sr:default:default:engvol', 'org:default', 'ns:default:default', 'engvol', 'EngVol', 'cowfs', 'org-default', 'sr_default_default_engvol', 3001, ?, 'ready')",
            vec![int(now)],
        );
        // Restrict `engvol` so only `group:default:eng` members have access (denying other org viewers).
        let deny_rules = serde_json::json!([{
            "denied_principals": ["allOrgMembers"],
            "exception_principals": ["group:default:eng"],
            "denied_permissions": ["volume.read", "volume.write"],
            "condition": null
        }])
        .to_string();
        db.run(
            "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
             VALUES('dp-eng-only', 'org:default', 'sr:default:default:engvol', 'Eng only', ?, 3001, ?)",
            vec![text(&deny_rules), int(now)],
        );
        let (prov, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            3001,
            "idp",
            "IDP",
            "https://idp.example.test",
            "cid",
            "aud",
            None,
            Some(r#"{"keys":[]}"#),
            None,
            "groups",
            true,
            false,
            false,
            true,
        );

        // 1. First OIDC login grants `eng` group -> no revocation.
        let (synced1, drain1) = sync_oidc_login_org_membership_db(
            &mut db,
            "org:default",
            "default",
            3002,
            &prov.id,
            true,
            false,
            &["eng".into()],
        )
        .unwrap();
        assert_eq!(synced1, vec!["eng".to_string()]);
        assert!(drain1.is_none());
        assert!(
            crate::tenancy::list_pending_volume_revocations(&db, "org-default", None).is_empty()
        );

        // 2. Subsequent OIDC login drops `eng` group claim -> MUST enqueue durable revocation!
        let (synced2, drain2) = sync_oidc_login_org_membership_db(
            &mut db,
            "org:default",
            "default",
            3002,
            &prov.id,
            true,
            false,
            &[],
        )
        .unwrap();
        assert!(synced2.is_empty());
        assert_eq!(drain2.as_deref(), Some("org-default"));
        let rows = crate::tenancy::list_pending_volume_revocations(&db, "org-default", None);
        assert_eq!(rows.len(), 1);
        let cmd: crate::storage_do::RevokeMemberKeysCmd =
            serde_json::from_str(&rows[0].payload_json).unwrap();
        assert_eq!(
            cmd.volume_id.as_ref().map(|v| v.0.as_str()),
            Some("sr_default_default_engvol")
        );
        assert_eq!(cmd.revoked_recipient_kids, vec![alice_kem.clone()]);
        crate::tenancy::delete_pending_volume_revocation(&mut db, &rows[0].id);

        // 3. Re-add `eng` via login, then disable `sync_groups` on the OIDC provider -> MUST enqueue revocation!
        let _ = sync_oidc_login_org_membership_db(
            &mut db,
            "org:default",
            "default",
            3002,
            &prov.id,
            true,
            false,
            &["eng".into()],
        )
        .unwrap();
        let _ = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            3001,
            "idp",
            "IDP",
            "https://idp.example.test",
            "cid",
            "aud",
            None,
            Some(r#"{"keys":[]}"#),
            None,
            "groups",
            false,
            false,
            false,
            true,
        );
        let rows2 = crate::tenancy::list_pending_volume_revocations(&db, "org-default", None);
        assert_eq!(rows2.len(), 1);
        let cmd2: crate::storage_do::RevokeMemberKeysCmd =
            serde_json::from_str(&rows2[0].payload_json).unwrap();
        assert_eq!(cmd2.revoked_recipient_kids, vec![alice_kem]);
    }

    #[test]
    fn phase2_break_glass_only_restricts_root_and_oidc_never_joins_personal_org() {
        let mut db = Db::test_authority();
        test_sql::user(&mut db, 0, "root");
        test_sql::user(&mut db, 701, "owner");
        test_sql::user(&mut db, 702, "outsider");

        // Create a non-personal SSO-only org owned by non-root user 701.
        db.run(
            "INSERT INTO orgs(id, slug, display_name, created_at, is_personal, owner_uid, discoverable) \
             VALUES('org:sso', 'sso', 'SSO Org', 1, 0, 701, 0)",
            vec![],
        );
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:sso', 701, 'owner', 1)",
            vec![],
        );
        db.run(
            "INSERT INTO org_members(org_id, uid, role, joined_at) VALUES('org:sso', 0, 'owner', 1)",
            vec![],
        );
        db.run(
            "INSERT INTO org_security_policies(org_id, sso_only, updated_at) VALUES('org:sso', 1, 1)",
            vec![],
        );
        crate::tenancy::set_break_glass_disabled(&mut db, true);
        // Root (uid 0) without an org OIDC session is denied.
        assert!(!org_login_allowed(&db, "org:sso", "sso", 0, None, false, None));
        // Non-root owner (uid 701) of unrelated SSO-only org keeps owner fallback!
        assert!(org_login_allowed(&db, "org:sso", "sso", 701, None, false, None));
        assert!(!user_has_active_org_oidc_binding(&db, "org:sso", 0));

        // Medium #2: OIDC login membership sync MUST NOT add external user 702 to `org:personal-701`.
        let err = sync_oidc_login_org_membership_db(
            &mut db,
            "org:personal-701",
            "personal-701",
            702,
            "prov-personal",
            false,
            true,
            &[],
        )
        .unwrap_err();
        assert_eq!(err.status, 403);
        assert!(member_role(&db, "org:personal-701", 702).is_none());
    }

    #[test]
    fn h4_oidc_auto_provision_false_replay_ttl_and_member_removal_cleanup() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let now = auth::now();
        test_sql::user(&mut db, 6101, "owner_h4");
        test_sql::user(&mut db, 6102, "outsider_h4");
        test_sql::user(&mut db, 6103, "member_h4");
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) \
             VALUES('org:default', 6101, 'owner', ?), ('org:default', 6103, 'viewer', ?)",
            vec![int(now), int(now)],
        );
        let (prov, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            6101,
            "strict-idp",
            "Strict IDP",
            "https://strict.idp.example",
            "cid",
            "aud",
            None,
            Some(r#"{"keys":[]}"#),
            None,
            "groups",
            true,
            false, // auto_provision = false!
            false,
            true,
        );

        // 1. Mode A (`link_to_current_user: true`) MUST reject non-member when `auto_provision: false`!
        let err_a = validate_oidc_mode_a_link_db(&db, Some("org:default"), false, 6102).unwrap_err();
        assert_eq!(err_a.status, 403, "non-member cannot link Mode A when auto_provision=false");
        assert!(validate_oidc_mode_a_link_db(&db, Some("org:default"), false, 6103).is_ok());

        // 2. Mode B (`sync_oidc_login_org_membership_db`) MUST reject non-member when `auto_provision: false`!
        let err_b = sync_oidc_login_org_membership_db(
            &mut db,
            "org:default",
            "default",
            6102,
            &prov.id,
            true,
            false,
            &[],
        )
        .unwrap_err();
        assert_eq!(err_b.status, 403, "Mode B must not auto-add non-member when auto_provision=false");
        assert!(member_role(&db, "org:default", 6102).is_none());

        // 3. OIDC ID token replay protection (BOTH with explicit `jti` AND without `jti` via sha256 hash)
        //    and bounded TTL enforcement!
        assert!(
            validate_oidc_token_ttl(&json!({"iat": now}), now + 300, now).is_ok()
        );
        assert!(
            validate_oidc_token_ttl(&json!({"iat": now}), now + OIDC_ID_TOKEN_MAX_TTL_SECS + 3600, now).is_err(),
            "excessive OIDC exp must be rejected"
        );
        assert!(
            validate_oidc_token_ttl(&json!({"iat": now.saturating_sub(OIDC_ID_TOKEN_MAX_TTL_SECS + 3600)}), now + 300, now).is_err(),
            "stale OIDC iat must be rejected"
        );
        assert!(
            consume_oidc_id_token_db(
                &mut db,
                &prov.id,
                "https://strict.idp.example",
                Some("oidc-jti-1"),
                "hdr.pay.sig1",
                now + 300,
                now,
            )
            .is_ok()
        );
        assert_eq!(
            consume_oidc_id_token_db(
                &mut db,
                &prov.id,
                "https://strict.idp.example",
                Some("oidc-jti-1"),
                "hdr.pay.sig1",
                now + 300,
                now,
            )
            .unwrap_err()
            .status,
            401,
            "replayed OIDC ID token with jti must fail 401"
        );
        // Without `jti` -> falls back to `sha256:<token_hash>` and STILL blocks replay!
        assert!(
            consume_oidc_id_token_db(
                &mut db,
                &prov.id,
                "https://strict.idp.example",
                None,
                "hdr.pay.no-jti-token",
                now + 300,
                now,
            )
            .is_ok()
        );
        assert_eq!(
            consume_oidc_id_token_db(
                &mut db,
                &prov.id,
                "https://strict.idp.example",
                None,
                "hdr.pay.no-jti-token",
                now + 300,
                now,
            )
            .unwrap_err()
            .status,
            401,
            "replayed OIDC ID token without jti must fail 401"
        );

        // 4. Removing an org member MUST delete stale `user_oidc_links` & revoke org OIDC sessions!
        db.run(
            "INSERT INTO user_oidc_links(id, uid, provider_scope, issuer, subject, email, linked_at) \
             VALUES('lnk-h4', 6103, ?, 'https://strict.idp.example', 'sub-6103', 'm@acme.example', ?)",
            vec![text(&prov.id), int(now)],
        );
        let (_, sess_tok) = auth::issue(&mut db, None, 6103);
        let sess_key = auth::token_hash(&sess_tok);
        record_session_auth_meta(&mut db, &sess_key, "oidc", Some(&prov.id), Some("org:default"));
        assert!(db.session(&sess_key).is_some());

        let owner_caller = ApiCaller {
            uid: 6101,
            username: "owner_h4".into(),
            sa_principal: None,
            scope: None,
            cred: None,
            session_key: None,
        };
        let (rem_reply, _) =
            crate::tenancy::remove_member_db(&mut db, &owner_caller, "default", "member_h4");
        assert_eq!(rem_reply.status, 200, "{:?}", rem_reply.body);
        assert!(
            db.rows::<Value>(
                "SELECT id FROM user_oidc_links WHERE uid = 6103 AND provider_scope = ?",
                vec![text(&prov.id)],
            )
            .is_empty(),
            "removing org member must delete org user_oidc_links"
        );
        assert!(
            db.session(&sess_key).is_none(),
            "removing org member must revoke org-scoped OIDC browser session"
        );
    }

    #[test]
    fn h8_m9_h2_auth_exchange_body_bounds_varlink_separation_and_ttl_caps() {
        // 1. H8: `MAX_AUTH_BODY_BYTES = 64 KiB` enforced BEFORE serde_json::from_slice.
        assert_eq!(MAX_AUTH_BODY_BYTES, 64 * 1024);
        let oversized = vec![b' '; MAX_AUTH_BODY_BYTES + 1];
        assert_eq!(
            parse_bounded_auth_json::<SaTokenExchangeReq>(&oversized, "bad")
                .unwrap_err()
                .status,
            413
        );
        assert_eq!(
            parse_bounded_auth_json::<WorkloadTokenExchangeReq>(&oversized, "bad")
                .unwrap_err()
                .status,
            413
        );
        assert_eq!(
            parse_bounded_auth_json::<OidcExchangeReq>(&oversized, "bad")
                .unwrap_err()
                .status,
            413
        );

        // 2. H2: `is_varlink_scoped_jwt` flags `typ: "varlink+jwt"`, `varlink_scopes`, `varlink_targets`.
        let mk_jwt = |hdr: Value, claims: Value| {
            use base64::Engine as _;
            let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hdr.to_string().as_bytes());
            let p = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
            parse_jwt_unverified(&format!("{h}.{p}.AAAA")).unwrap()
        };
        assert!(is_varlink_scoped_jwt(&mk_jwt(
            json!({"alg":"ML-DSA-87","typ":"varlink+jwt"}),
            json!({"iss":"a","sub":"a","exp":100})
        )));
        assert!(is_varlink_scoped_jwt(&mk_jwt(
            json!({"alg":"ML-DSA-87","typ":"JWT"}),
            json!({"iss":"a","sub":"a","exp":100,"varlink_scopes":["varlink.boot.read"]})
        )));
        assert!(is_varlink_scoped_jwt(&mk_jwt(
            json!({"alg":"ML-DSA-87","typ":"JWT"}),
            json!({"iss":"a","sub":"a","exp":100,"varlink_targets":{"hosts":["n1"]}})
        )));
        assert!(!is_varlink_scoped_jwt(&mk_jwt(
            json!({"alg":"ML-DSA-87","typ":"JWT"}),
            json!({"iss":"a","sub":"a","exp":100})
        )));

        // 3. M9: Excessive `exp` lifetime rejected for SA and Workload tokens.
        let now = 1_700_000_000u64;
        let huge_claims = validate_jwt_claims(
            &json!({"iss":"a","sub":"a","aud":"gw","iat":now,"exp":i64::MAX as u64,"jti":"j1"}),
            None,
            Some("gw"),
            None,
            now,
        )
        .unwrap();
        assert!(validate_jwt_bounded_lifetime(&huge_claims, SA_TOKEN_MAX_TTL_SECS, now).is_err());
        assert!(validate_jwt_bounded_lifetime(&huge_claims, WORKLOAD_JWT_MAX_TTL_SECS, now).is_err());
    }

    #[test]
    fn h9_disable_org_oidc_provider_clears_synced_groups_and_enqueues_volume_revocation() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let now = auth::now();
        test_sql::user(&mut db, 6201, "owner_h9");
        test_sql::user(&mut db, 6202, "alice_h9");
        let kp = pqc_auth::generate_sa_keypair().unwrap();
        db.set_user_pqc_keys(&crate::db::UserPqcKeys {
            uid: 6202,
            user_id: "u-alice-h9".into(),
            key_version: 1,
            kdf_json: None,
            recovery_salt_b64: None,
            auth_pk_b64: None,
            recovery_pk_b64: None,
            ml_kem_1024_pk_b64: Some(kp.kem_public_key_b64.clone()),
            ml_dsa_87_pk_b64: Some(kp.public_jwk.pub_b64.clone()),
            pw_wrapped_at_rest: None,
            recovery_wrapped_at_rest: None,
            keyless: false,
            updated_at: now,
        });
        let alice_pk = auth::decode_b64url_exact::<{ pqc_auth::ML_KEM_1024_PUBLIC_KEY_LEN }>(
            &kp.kem_public_key_b64,
            "alice_h9_kem",
        )
        .unwrap();
        let alice_kem = pqc_auth::volume_key_id_hex(&alice_pk);
        db.run(
            "INSERT OR REPLACE INTO org_members(org_id, uid, role, joined_at) \
             VALUES('org:default', 6201, 'owner', ?), ('org:default', 6202, 'viewer', ?)",
            vec![int(now), int(now)],
        );
        db.run(
            "INSERT INTO org_groups(id, org_id, slug, display_name, created_at) \
             VALUES('grp:default:sec', 'org:default', 'sec', 'Sec', ?)",
            vec![int(now)],
        );
        db.run(
            "INSERT INTO sysroots(id, org_id, namespace_id, slug, display_name, backing, tenant, volume_id, created_by, created_at, state) \
             VALUES('sr:default:default:secvol', 'org:default', 'ns:default:default', 'secvol', 'SecVol', 'cowfs', 'org-default', 'sr_default_default_secvol', 6201, ?, 'ready')",
            vec![int(now)],
        );
        let deny_rules = json!([{
            "denied_principals": ["allOrgMembers"],
            "exception_principals": ["group:default:sec"],
            "denied_permissions": ["volume.read", "volume.write"],
            "condition": null
        }])
        .to_string();
        db.run(
            "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
             VALUES('dp-sec-only', 'org:default', 'sr:default:default:secvol', 'Sec only', ?, 6201, ?)",
            vec![text(&deny_rules), int(now)],
        );
        let (prov, _) = upsert_org_oidc_provider_db(
            &mut db,
            "org:default",
            "default",
            6201,
            "corp-h9",
            "Corp H9",
            "https://h9.idp.example",
            "cid",
            "aud",
            None,
            Some(r#"{"keys":[]}"#),
            None,
            "groups",
            true,
            false,
            false,
            true,
        );
        let (synced, _) = sync_oidc_login_org_membership_db(
            &mut db,
            "org:default",
            "default",
            6202,
            &prov.id,
            true,
            false,
            &["sec".into()],
        )
        .unwrap();
        assert_eq!(synced, vec!["sec".to_owned()]);

        // PATCH {"enabled": false} (ONLY disabling provider; sync_groups stays true & trust unchanged!)
        let patch = PatchOrgOidcProviderReq {
            display_name: None,
            issuer: None,
            client_id: None,
            audience: None,
            jwks_url: None,
            static_jwks: None,
            verified_domain: None,
            group_claim: None,
            sync_groups: None,
            auto_provision: None,
            allow_classical_rsa: None,
            enabled: Some(false),
        };
        let (updated, rotated) =
            patch_org_oidc_provider_db(&mut db, "org:default", "default", 6201, "corp-h9", &patch, None)
                .unwrap();
        assert!(!updated.enabled);
        assert!(!rotated);
        // Synced `org_group_members` MUST be cleared and encrypted volume revocation enqueued!
        assert!(
            db.rows::<Value>(
                "SELECT group_id FROM org_group_members WHERE source_kind = 'oidc' AND provider_id = ?",
                vec![text(&prov.id)],
            )
            .is_empty(),
            "disabling org OIDC provider MUST clear synced org_group_members"
        );
        let rev_rows = crate::tenancy::list_pending_volume_revocations(&db, "org-default", None);
        assert_eq!(rev_rows.len(), 1, "disabling OIDC provider must enqueue volume revocation");
        let cmd: crate::storage_do::RevokeMemberKeysCmd =
            serde_json::from_str(&rev_rows[0].payload_json).unwrap();
        assert_eq!(cmd.revoked_recipient_kids, vec![alice_kem]);
    }

    #[test]
    fn h5_oidc_group_sync_never_adds_user_to_owner_privileged_group() {
        let mut db = Db::test_authority();
        seed_test_org_fixture(&mut db);
        let now = auth::now();
        test_sql::user(&mut db, 6301, "user_h5_oidc");
        db.run(
            "INSERT INTO org_groups(id, org_id, slug, display_name, created_at) \
             VALUES('grp:default:owners', 'org:default', 'owners', 'Owners', ?), \
                   ('grp:default:devs', 'org:default', 'devs', 'Devs', ?)",
            vec![int(now), int(now)],
        );
        db.run(
            "INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at) \
             VALUES('b-owners-grp', 'org:default', 'org:default', 'roles/owner', 'group:default:owners', NULL, 0, ?)",
            vec![int(now)],
        );
        let (_, synced) = reconcile_provider_groups(
            &mut db,
            "org:default",
            6301,
            "idp-test",
            &["owners".into(), "devs".into()],
        );
        assert_eq!(
            synced,
            vec!["devs".to_owned()],
            "OIDC group sync MUST skip owner-privileged groups"
        );
        assert!(
            db.rows::<Value>(
                "SELECT 1 FROM org_group_members WHERE group_id = 'grp:default:owners' AND uid = 6301",
                vec![],
            )
            .is_empty()
        );
    }
}
