//! Service Accounts (Ed25519 JWT exchange + `actAs` impersonation), Workload Identity
//! (`k8s` / Cloudflare Containers / OIDC), Two-Layer OIDC/SSO, Org Security Policies,
//! and Immutable Append-Only IAM Audit Log (`#116` Track B Phase B3).
use crate::{
    api::{self, Reply},
    auth,
    creds::{self, Credential},
    db::{Db, int, text},
    iam::{
        bump_policy_epoch, check_permission, org_policy_epoch, revoke_stale_org_credentials,
    },
    tenancy::{
        ApiCaller, add_default_org_member, clean_display_name, get_org_by_slug, member_role,
        resolve_api_caller,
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
        InstanceOidcProviderConfig, LinkedOidcIdentityRecord, MAX_JWKS_BYTES, OidcExchangeReq,
        OrgOidcProviderRecord, OrgSecurityPolicyRecord, PatchServiceAccountReq,
        PublicOidcProviderInfo, SA_TOKEN_DEFAULT_TTL_SECS, SA_TOKEN_MAX_TTL_SECS,
        SaTokenExchangeReq, ServiceAccountKeyRecord, ServiceAccountRecord,
        UpdateOrgSecurityPolicyReq, UpsertOrgOidcProviderReq, WorkloadIdentityBindingRecord,
        WorkloadTokenExchangeReq, clamp_audit_detail, email_matches_domain, parse_jwt_unverified,
        sa_email_for, sa_id_for, sa_posix_uid_for, sa_principal_for, sanitize_oidc_username,
        select_jwks_candidates, valid_domain, valid_issuer_url, valid_subject_pattern,
        valid_workload_provider_kind, validate_jwt_claims, workload_subject_matches,
    },
};
use os_core::permissions::{GUEST, Id, Node, Store, User};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;
use worker::*;

// ---------------------------------------------------------------------------
// Native WebCrypto Ed25519 / ES256 / RS256 Helpers
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(inline_js = "
export async function generateEd25519Keypair() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pubJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  return JSON.stringify({ public_jwk: pubJwk, private_jwk: privJwk });
}
export async function verifyJwtJwk(jwkJson, alg, signingInput, sigB64Url) {
  try {
    const jwk = JSON.parse(jwkJson);
    const b64 = sigB64Url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
    const bin = atob(b64 + pad);
    const sig = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) sig[i] = bin.charCodeAt(i);
    const data = new TextEncoder().encode(signingInput);
    let keyAlg, verifyAlg;
    if (alg === 'EdDSA') {
      keyAlg = { name: 'Ed25519' };
      verifyAlg = { name: 'Ed25519' };
    } else if (alg === 'ES256') {
      keyAlg = { name: 'ECDSA', namedCurve: 'P-256' };
      verifyAlg = { name: 'ECDSA', hash: 'SHA-256' };
    } else if (alg === 'RS256') {
      keyAlg = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
      verifyAlg = { name: 'RSASSA-PKCS1-v1_5' };
    } else {
      return false;
    }
    const key = await crypto.subtle.importKey('jwk', jwk, keyAlg, false, ['verify']);
    return Boolean(await crypto.subtle.verify(verifyAlg, key, sig, data));
  } catch (_) {
    return false;
  }
}
")]
extern "C" {
    #[wasm_bindgen(catch, js_name = generateEd25519Keypair)]
    async fn generate_ed25519_keypair_js() -> std::result::Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_name = verifyJwtJwk)]
    async fn verify_jwt_jwk_js(
        jwk_json: &str,
        alg: &str,
        signing_input: &str,
        sig_b64url: &str,
    ) -> std::result::Result<JsValue, JsValue>;
}

async fn generate_ed25519_keypair() -> std::result::Result<(Value, Value), Reply> {
    #[cfg(target_arch = "wasm32")]
    {
        let js = generate_ed25519_keypair_js()
            .await
            .map_err(|_| Reply::error("Ed25519 key generation failed", 500))?;
        let raw = js
            .as_string()
            .ok_or_else(|| Reply::error("Invalid WebCrypto keypair output", 500))?;
        let parsed: Value =
            serde_json::from_str(&raw).map_err(|_| Reply::error("Malformed keypair JSON", 500))?;
        let pub_jwk = parsed
            .get("public_jwk")
            .cloned()
            .ok_or_else(|| Reply::error("Missing public_jwk", 500))?;
        let priv_jwk = parsed
            .get("private_jwk")
            .cloned()
            .ok_or_else(|| Reply::error("Missing private_jwk", 500))?;
        Ok((pub_jwk, priv_jwk))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        Err(Reply::error("WebCrypto Ed25519 unavailable on native target", 500))
    }
}

async fn verify_jwt_signature_against_jwk(
    jwk: &Value,
    alg: &str,
    signing_input: &str,
    sig_b64: &str,
) -> bool {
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
        let _ = (jwk, alg, signing_input, sig_b64);
        false
    }
}

async fn resolve_jwks(static_jwks: Option<&str>, jwks_url: Option<&str>) -> Option<Value> {
    if let Some(raw) = static_jwks.filter(|s| !s.trim().is_empty())
        && let Ok(v) = serde_json::from_str::<Value>(raw)
    {
        return Some(v);
    }
    if let Some(url) = jwks_url.filter(|u| valid_issuer_url(u))
        && let Ok(parsed_url) = Url::parse(url)
        && let Ok(mut resp) = Fetch::Url(parsed_url).send().await
        && resp.status_code() == 200
        && let Ok(text) = resp.text().await
        && text.len() <= MAX_JWKS_BYTES
        && let Ok(v) = serde_json::from_str::<Value>(&text)
    {
        return Some(v);
    }
    None
}

async fn verify_jwt_with_jwks(
    jwks: &Value,
    parsed: &os_cloud_iam::identity::ParsedJwt,
) -> bool {
    let candidates = select_jwks_candidates(jwks, parsed.header.kid.as_deref(), &parsed.header.alg);
    for jwk in candidates.iter().take(16) {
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
// Idempotent SQLite Schema (preserves `SCHEMA_VERSION = "10"`)
// ---------------------------------------------------------------------------

pub fn schema(sql: &SqlStorage) -> Result<()> {
    for stmt in [
        "CREATE TABLE IF NOT EXISTS service_accounts(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', posix_uid INTEGER NOT NULL UNIQUE, disabled INTEGER NOT NULL DEFAULT 0, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
        "CREATE INDEX IF NOT EXISTS service_accounts_org ON service_accounts(org_id)",
        "CREATE TABLE IF NOT EXISTS service_account_keys(kid TEXT PRIMARY KEY, sa_id TEXT NOT NULL, org_id TEXT NOT NULL, algorithm TEXT NOT NULL, public_jwk TEXT NOT NULL, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER, revoked INTEGER NOT NULL DEFAULT 0)",
        "CREATE INDEX IF NOT EXISTS service_account_keys_sa ON service_account_keys(sa_id)",
        "CREATE TABLE IF NOT EXISTS workload_identity_bindings(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, sa_id TEXT NOT NULL, provider_kind TEXT NOT NULL, issuer TEXT NOT NULL, subject_pattern TEXT NOT NULL, audience TEXT NOT NULL DEFAULT '', jwks_url TEXT, static_jwks_json TEXT, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS wi_bindings_sa ON workload_identity_bindings(sa_id)",
        "CREATE TABLE IF NOT EXISTS org_security_policies(org_id TEXT PRIMARY KEY, disable_sa_key_creation INTEGER NOT NULL DEFAULT 0, sso_only INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS org_oidc_providers(id TEXT PRIMARY KEY, org_id TEXT NOT NULL, slug TEXT NOT NULL, display_name TEXT NOT NULL, issuer TEXT NOT NULL, client_id TEXT NOT NULL, audience TEXT NOT NULL, jwks_url TEXT, static_jwks_json TEXT, verified_domain TEXT, group_claim TEXT NOT NULL DEFAULT 'groups', sync_groups INTEGER NOT NULL DEFAULT 1, auto_provision INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL, UNIQUE(org_id, slug))",
        "CREATE INDEX IF NOT EXISTS org_oidc_providers_org ON org_oidc_providers(org_id)",
        "CREATE TABLE IF NOT EXISTS user_oidc_links(id TEXT PRIMARY KEY, uid INTEGER NOT NULL, provider_scope TEXT NOT NULL, issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT, linked_at INTEGER NOT NULL, UNIQUE(issuer, subject))",
        "CREATE INDEX IF NOT EXISTS user_oidc_links_uid ON user_oidc_links(uid)",
        "CREATE TABLE IF NOT EXISTS jwt_replay_jti(jti TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS session_auth_meta(session_key TEXT PRIMARY KEY, auth_method TEXT NOT NULL, provider TEXT, org_id TEXT, created_at INTEGER NOT NULL)",
        "CREATE TABLE IF NOT EXISTS iam_audit_events(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL, actor_uid INTEGER NOT NULL, actor_principal TEXT NOT NULL, action TEXT NOT NULL, resource_id TEXT NOT NULL, decision TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL)",
        "CREATE INDEX IF NOT EXISTS iam_audit_org_seq ON iam_audit_events(org_id, seq DESC)",
    ] {
        sql.exec(stmt, None)?;
    }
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

/// Returns true iff `sa_id` exists and is not disabled (used by `creds::credential_of`).
pub fn is_service_account_active(db: &Db, sa_id: &str) -> bool {
    get_service_account_by_id(db, sa_id).is_some_and(|sa| !sa.disabled)
}

fn next_sa_posix_uid(db: &Db) -> u32 {
    #[derive(Deserialize)]
    struct MaxUid {
        m: Option<u64>,
    }
    let current = db
        .rows::<MaxUid>("SELECT MAX(posix_uid) AS m FROM service_accounts", vec![])
        .pop()
        .and_then(|r| r.m)
        .unwrap_or(u64::from(OSLOGIN_SA_UID_BASE));
    let next = (current + 1).max(u64::from(OSLOGIN_SA_UID_BASE) + 1);
    sa_posix_uid_for(next.saturating_sub(u64::from(OSLOGIN_SA_UID_BASE)))
}

#[derive(Deserialize)]
struct SaKeyRow {
    kid: String,
    sa_id: String,
    org_id: String,
    algorithm: String,
    public_jwk: String,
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
            created_by: r.created_by,
            created_at: r.created_at,
            expires_at: r.expires_at,
            revoked: r.revoked != 0,
        }
    }
}

fn list_sa_keys(db: &Db, sa_id: &str) -> Vec<ServiceAccountKeyRecord> {
    db.rows::<SaKeyRow>(
        "SELECT kid, sa_id, org_id, algorithm, public_jwk, created_by, created_at, expires_at, revoked \
         FROM service_account_keys WHERE sa_id = ? ORDER BY created_at DESC",
        vec![text(sa_id)],
    )
    .into_iter()
    .map(Into::into)
    .collect()
}

fn get_sa_key_by_kid(db: &Db, kid: &str) -> Option<ServiceAccountKeyRecord> {
    db.rows::<SaKeyRow>(
        "SELECT kid, sa_id, org_id, algorithm, public_jwk, created_by, created_at, expires_at, revoked \
         FROM service_account_keys WHERE kid = ?",
        vec![text(kid)],
    )
    .pop()
    .map(Into::into)
}

#[derive(Deserialize)]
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
            created_by: self.created_by,
            created_at: self.created_at,
        }
    }
}

fn list_wi_bindings_raw(db: &Db, sa_id: &str) -> Vec<WiRow> {
    db.rows::<WiRow>(
        "SELECT id, org_id, sa_id, provider_kind, issuer, subject_pattern, audience, jwks_url, static_jwks_json, created_by, created_at \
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

/// Mint a short-lived `ServiceAuth v2` token bound strictly to `sa` (`org_id` + `policy_epoch`).
fn mint_sa_credential(
    db: &mut Db,
    sa: &ServiceAccountRecord,
    requested_scope: Option<RemoteScope>,
    instance_id: Option<String>,
    ttl_secs: Option<u64>,
) -> std::result::Result<Value, Reply> {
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
        .clamp(60, SA_TOKEN_MAX_TTL_SECS);
    let now = auth::now();
    let expires = now.saturating_add(ttl);
    let epoch = org_policy_epoch(db, &sa.org_id);
    // Default SA scope permits cloud_fs + volumes + registry + cluster (all gated by live IAM!).
    let mut scope = requested_scope.unwrap_or_else(|| RemoteScope {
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
    });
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
    let placement = json!({
        "kind": "service_account",
        "instance_id": inst,
        "sa_id": sa.id,
        "sa_principal": sa.principal,
        "org_id": sa.org_id,
        "cgroup": "/services/sa",
        "scope": scope,
    });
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
}

pub fn session_is_sso(db: &Db, session_key: Option<&str>) -> bool {
    let Some(sk) = session_key else {
        return false;
    };
    db.rows::<SessionMetaRow>(
        "SELECT auth_method, provider, org_id FROM session_auth_meta WHERE session_key = ?",
        vec![text(sk)],
    )
    .pop()
    .is_some_and(|r| r.auth_method == "oidc")
}

/// Enforce org `sso_only` policy on human cookie sessions (Service Accounts and Org Owners
/// with `org.owners.manage` break-glass are exempt).
pub fn check_org_sso_policy(
    db: &Db,
    org_id: &str,
    org_slug: &str,
    caller: &ApiCaller,
    session_key: Option<&str>,
) -> std::result::Result<(), Reply> {
    if caller.sa_principal.is_some() {
        return Ok(());
    }
    let policy = get_org_security_policy(db, org_id);
    if !policy.sso_only {
        return Ok(());
    }
    if session_is_sso(db, session_key) {
        return Ok(());
    }
    // Check session key derived from credential namespace (`session.<key>`).
    if let Some(ref cred) = caller.cred
        && let Some(sk) = cred.ns.strip_prefix("session.")
        && session_is_sso(db, Some(sk))
    {
        return Ok(());
    }
    // Org Owners retain break-glass access so an org can never lock itself out completely.
    if check_permission(
        db,
        org_id,
        org_slug,
        org_id,
        Some("org"),
        None,
        caller.uid,
        "org.owners.manage",
    )
    .allowed
    {
        return Ok(());
    }
    Err(Reply::error(
        "This organization enforces SSO-only authentication; sign in via an organization OIDC provider",
        403,
    ))
}

#[derive(Deserialize)]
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
         p.sync_groups, p.auto_provision, p.enabled, p.created_by, p.created_at \
         FROM org_oidc_providers p JOIN orgs o ON o.id = p.org_id \
         WHERE p.org_id = ? ORDER BY p.slug",
        vec![text(org_id)],
    )
}

fn get_org_oidc_raw(db: &Db, org_id: &str, slug: &str) -> Option<OrgOidcRow> {
    db.rows::<OrgOidcRow>(
        "SELECT p.id, p.org_id, o.slug AS org_slug, p.slug, p.display_name, p.issuer, p.client_id, \
         p.audience, p.jwks_url, p.static_jwks_json, p.verified_domain, p.group_claim, \
         p.sync_groups, p.auto_provision, p.enabled, p.created_by, p.created_at \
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
) -> std::result::Result<ApiCaller, Reply> {
    match resolve_api_caller(db, proc_token, instance_id, key, guest) {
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
    session_key: Option<&str>,
    permission: &str,
    write: bool,
) -> std::result::Result<(), Reply> {
    if !caller.allows_org(org_id) {
        return Err(Reply::error("Credential scope cannot access this organization", 403));
    }
    check_org_sso_policy(db, org_id, org_slug, caller, session_key)?;
    if write && caller.forced_ro() {
        return Err(Reply::error("Read-only credential cannot modify cloud identity state", 403));
    }
    let eval = if let Some(ref sa_p) = caller.sa_principal {
        let principals = BTreeSet::from([sa_p.clone(), "allUsers".to_owned()]);
        crate::iam::check_permission_for_principals(
            db,
            org_id,
            resource_id,
            None,
            None,
            &principals,
            permission,
        )
    } else {
        check_permission(db, org_id, org_slug, resource_id, None, None, caller.uid, permission)
    };
    if !eval.allowed {
        return Err(Reply::error(
            &format!("IAM denied '{permission}' on {resource_id}: {}", eval.reason),
            403,
        ));
    }
    Ok(())
}

fn query_param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .filter(|v| !v.is_empty())
}

// ---------------------------------------------------------------------------
// Public / Top-Level `/api/cloud/auth/*` & `/api/cloud/oidc/*` Router
// ---------------------------------------------------------------------------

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
    let method = req.method();
    let url = req.url()?;
    let https = url.scheme() == "https";

    match (method, segs) {
        // POST /api/cloud/auth/sa-token — Ed25519 JWT assertion -> short-lived ServiceAuth v2 token
        (Method::Post, ["auth", "sa-token"]) => {
            let Ok(body) = req.json::<SaTokenExchangeReq>().await else {
                return Ok(Some(Reply::error("Invalid service account token exchange request", 400)));
            };
            if body.grant_type != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
                return Ok(Some(Reply::error("Unsupported grant_type", 400)));
            }
            let parsed = match parse_jwt_unverified(&body.assertion) {
                Ok(p) => p,
                Err(e) => return Ok(Some(Reply::error(&e, 400))),
            };
            if parsed.header.alg != "EdDSA" {
                return Ok(Some(Reply::error("Service account assertions must use EdDSA (Ed25519)", 400)));
            }
            let Some(kid) = parsed.header.kid.clone().filter(|s| !s.is_empty()) else {
                return Ok(Some(Reply::error("JWT header missing 'kid'", 400)));
            };
            let now = auth::now();
            let claims = match validate_jwt_claims(&parsed.claims, None, None, None, now) {
                Ok(c) => c,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };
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
                        return (Err(Reply::error("JWT iss/sub does not match service account key owner", 401)), false);
                    }
                    (Ok((sa, krec.public_jwk)), false)
                }
            })?;
            let (sa, pub_jwk) = match lookup {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };

            // Step 2: Verify Ed25519 signature via WebCrypto (async, outside SQLite txn).
            let sig_ok = verify_jwt_signature_against_jwk(
                &pub_jwk,
                "EdDSA",
                &parsed.signing_input,
                &parsed.signature_b64,
            )
            .await;
            if !sig_ok {
                return Ok(Some(Reply::error("Invalid Ed25519 JWT signature", 401)));
            }

            // Step 3: Enforce JTI replay protection, mint ServiceAuth v2 token, record audit log.
            let ttl = claims.exp.saturating_sub(now).clamp(60, SA_TOKEN_MAX_TTL_SECS);
            let reply = api::run(state, move |db| {
                let now = auth::now();
                db.run("DELETE FROM jwt_replay_jti WHERE expires_at <= ?", vec![int(now)]);
                if let Some(ref jti) = claims.jti {
                    #[derive(Deserialize)]
                    struct Seen {
                        #[serde(rename = "n")]
                        _n: u8,
                    }
                    let replay_key = format!("sa:{}:{jti}", sa.id);
                    if !db
                        .rows::<Seen>("SELECT 1 AS n FROM jwt_replay_jti WHERE jti = ?", vec![text(&replay_key)])
                        .is_empty()
                    {
                        return Reply::error("Replayed JWT assertion (duplicate jti)", 401);
                    }
                    db.run(
                        "INSERT INTO jwt_replay_jti(jti, expires_at) VALUES(?, ?)",
                        vec![text(&replay_key), int(claims.exp.saturating_add(60))],
                    );
                }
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
            let Ok(body) = req.json::<WorkloadTokenExchangeReq>().await else {
                return Ok(Some(Reply::error("Invalid workload token exchange request", 400)));
            };
            if !valid_slug(&body.org_slug) || !valid_slug(&body.sa_slug) {
                return Ok(Some(Reply::error("Invalid org_slug or sa_slug", 400)));
            }
            let parsed = match parse_jwt_unverified(&body.subject_token) {
                Ok(p) => p,
                Err(e) => return Ok(Some(Reply::error(&e, 400))),
            };
            let now = auth::now();
            let claims = match validate_jwt_claims(&parsed.claims, None, None, None, now) {
                Ok(c) => c,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };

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
                    (Ok((sa, matched)), false)
                }
            })?;
            let (sa, bindings) = match lookup {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };

            let mut verified_binding_id: Option<String> = None;
            for b in &bindings {
                if !b.audience.is_empty()
                    && validate_jwt_claims(&parsed.claims, Some(&b.issuer), Some(&b.audience), None, now).is_err()
                {
                    continue;
                }
                if let Some(jwks) =
                    resolve_jwks(b.static_jwks_json.as_deref(), b.jwks_url.as_deref()).await
                    && verify_jwt_with_jwks(&jwks, &parsed).await
                {
                    verified_binding_id = Some(b.id.clone());
                    break;
                }
            }
            let Some(binding_id) = verified_binding_id else {
                return Ok(Some(Reply::error("Workload Identity JWT signature or audience verification failed", 401)));
            };

            let reply = api::run(state, move |db| {
                match mint_sa_credential(db, &sa, body.scope, body.instance_id, Some(SA_TOKEN_DEFAULT_TTL_SECS)) {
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
                let caller = match require_caller(
                    db,
                    proc_token.as_deref(),
                    instance_id.as_deref(),
                    key.as_deref(),
                    guest.as_deref(),
                ) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                db.run(
                    "DELETE FROM user_oidc_links WHERE id = ? AND uid = ?",
                    vec![text(&link_id), int(caller.uid)],
                );
                Reply::ok(json!({ "unlinked": link_id }))
            })?;
            Ok(Some(reply))
        }

        // POST /api/cloud/oidc/exchange — Layer 1 (Instance) or Layer 2 (Org) OIDC JWT verification,
        // account linking, SSO login cookie issuance, and OIDC group-claim -> Org group sync!
        (Method::Post, ["oidc", "exchange"]) => {
            let Ok(body) = req.json::<OidcExchangeReq>().await else {
                return Ok(Some(Reply::error("Invalid OIDC exchange request", 400)));
            };
            if !valid_slug(&body.provider_slug) {
                return Ok(Some(Reply::error("Invalid provider_slug", 400)));
            }
            let parsed = match parse_jwt_unverified(&body.id_token) {
                Ok(p) => p,
                Err(e) => return Ok(Some(Reply::error(&e, 400))),
            };

            struct ResolvedProvider {
                scope_label: String,
                org_id: Option<String>,
                org_slug: Option<String>,
                issuer: String,
                audience: String,
                jwks_url: Option<String>,
                static_jwks_json: Option<String>,
                verified_domain: Option<String>,
                group_claim: Option<String>,
                sync_groups: bool,
                auto_provision: bool,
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
                    (
                        Ok(ResolvedProvider {
                            scope_label: format!("org:{}:{}", org.slug, p.slug),
                            org_id: Some(org.id),
                            org_slug: Some(org.slug),
                            issuer: p.issuer,
                            audience: p.audience,
                            jwks_url: p.jwks_url,
                            static_jwks_json: p.static_jwks_json,
                            verified_domain: p.verified_domain,
                            group_claim: Some(p.group_claim),
                            sync_groups: p.sync_groups != 0,
                            auto_provision: p.auto_provision != 0,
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
                let aud = inst_p.audience.unwrap_or_else(|| inst_p.client_id.clone());
                let static_str = inst_p
                    .static_jwks
                    .as_ref()
                    .and_then(|v| serde_json::to_string(v).ok());
                ResolvedProvider {
                    scope_label: format!("instance:{}", inst_p.slug),
                    org_id: None,
                    org_slug: None,
                    issuer: inst_p.issuer,
                    audience: aud,
                    jwks_url: inst_p.jwks_url,
                    static_jwks_json: static_str,
                    verified_domain: None,
                    group_claim: None,
                    sync_groups: false,
                    auto_provision: inst_p.auto_provision,
                }
            };

            let now = auth::now();
            let claims = match validate_jwt_claims(
                &parsed.claims,
                Some(&resolved.issuer),
                Some(&resolved.audience),
                resolved.group_claim.as_deref(),
                now,
            ) {
                Ok(c) => c,
                Err(e) => return Ok(Some(Reply::error(&e, 401))),
            };
            if let Some(ref req_dom) = resolved.verified_domain {
                let ok = claims
                    .email
                    .as_deref()
                    .is_some_and(|em| email_matches_domain(em, req_dom));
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
            if !verify_jwt_with_jwks(&jwks, &parsed).await {
                return Ok(Some(Reply::error("OIDC ID token signature verification failed", 401)));
            }

            let reply = api::run(state, move |db| {
                let existing_link = db
                    .rows::<OidcLinkRow>(
                        "SELECT id, uid, provider_scope, issuer, subject, email, linked_at \
                         FROM user_oidc_links WHERE issuer = ? AND subject = ?",
                        vec![text(&claims.iss), text(&claims.sub)],
                    )
                    .pop();

                // Mode A: Link this verified OIDC subject to the currently signed-in global user!
                if body.link_to_current_user {
                    let caller = match require_caller(
                        db,
                        proc_token.as_deref(),
                        instance_id.as_deref(),
                        key.as_deref(),
                        guest.as_deref(),
                    ) {
                        Ok(c) => c,
                        Err(r) => return r,
                    };
                    if caller.sa_principal.is_some() {
                        return Reply::error("Service accounts cannot link human OIDC identities", 400);
                    }
                    if let Some(ref ex) = existing_link
                        && ex.uid != caller.uid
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
                         ON CONFLICT(issuer, subject) DO UPDATE SET email = excluded.email, provider_scope = excluded.provider_scope",
                        vec![
                            text(&link_id),
                            int(caller.uid),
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
                            caller.uid,
                            &format!("user:{}", caller.username),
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
                            uid: caller.uid,
                            provider_scope: resolved.scope_label,
                            issuer: claims.iss,
                            subject: claims.sub,
                            email: claims.email,
                            linked_at: now,
                        },
                    }));
                }

                // Mode B: Sign in (or auto-provision global user + link), sync org groups, issue SSO cookie!
                let (uid, provisioned) = if let Some(link) = existing_link {
                    let Some((_, u)) = db.user_by_id(link.uid) else {
                        return Reply::error("Linked cloud account no longer exists", 403);
                    };
                    if u.locked {
                        return Reply::error("Cloud account is locked", 403);
                    }
                    (link.uid, false)
                } else {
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
                    // Unusable random password hash (SSO-only provisioned account until user sets password).
                    let salt = auth::random_token();
                    let hash = format!("!oidc:{}", auth::random_token());
                    db.set_user(
                        &chosen,
                        &User {
                            id: new_uid,
                            group: gid,
                            groups: [GUEST].into(),
                            home: home.clone(),
                            locked: false,
                            salt,
                            hash,
                        },
                    );
                    if db.node("/guest").is_some_and(|nd| nd.directory) && db.node(&home).is_none() {
                        db.set_node(&home, &Node::directory(new_uid, gid, 0o700));
                    }
                    add_default_org_member(db, new_uid);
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

                // Ensure org membership & optional OIDC group-claim -> Org group sync!
                let mut synced_groups = Vec::new();
                if let (Some(org_id), Some(org_slug)) = (resolved.org_id.as_deref(), resolved.org_slug.as_deref()) {
                    let now = auth::now();
                    if member_role(db, org_id, uid).is_none() {
                        db.run(
                            "INSERT OR IGNORE INTO org_members(org_id, uid, role, joined_at) VALUES(?, ?, 'viewer', ?)",
                            vec![text(org_id), int(uid), int(now)],
                        );
                    }
                    if resolved.sync_groups {
                        // Synchronize user's membership in existing org groups matching OIDC claim!
                        let existing_groups = crate::tenancy::list_org_groups(db, org_id);
                        let claim_set: BTreeSet<&str> = claims.groups.iter().map(String::as_str).collect();
                        for grp in &existing_groups {
                            if claim_set.contains(grp.slug.as_str()) {
                                db.run(
                                    "INSERT OR IGNORE INTO org_group_members(group_id, uid) VALUES(?, ?)",
                                    vec![text(&grp.id), int(uid)],
                                );
                                synced_groups.push(grp.slug.clone());
                            } else {
                                db.run(
                                    "DELETE FROM org_group_members WHERE group_id = ? AND uid = ?",
                                    vec![text(&grp.id), int(uid)],
                                );
                            }
                        }
                        let _ = bump_policy_epoch(db, org_id);
                    }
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
                Reply::ok(sess_body).cookie(auth::cookie(https, &session_token, auth::TTL))
            })?;
            Ok(Some(reply))
        }

        _ => Ok(None),
    }
}

// ---------------------------------------------------------------------------
// Org-Scoped `/api/cloud/orgs/:org/{service-accounts,security-policy,oidc,audit}` Router
// ---------------------------------------------------------------------------

pub async fn handle_org_route(
    req: &mut Request,
    state: &State,
    org_slug: &str,
    segs: &[&str],
    proc_token: Option<String>,
    instance_id: Option<String>,
    key: Option<String>,
    guest: Option<String>,
) -> Result<Option<Reply>> {
    let method = req.method();
    let url = req.url()?;
    let org_slug_owned = org_slug.to_owned();

    let reply = match (method, segs) {
        // -------------------------------------------------------------------
        // Service Accounts CRUD
        // -------------------------------------------------------------------
        (Method::Get, ["service-accounts"]) => api::run(state, move |db| {
            let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.list", false)
                && require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "org.get", false).is_err()
            {
                return r;
            }
            Reply::ok(json!({
                "service_accounts": list_service_accounts(db, &org.id),
                "security_policy": get_org_security_policy(db, &org.id),
            }))
        }),

        (Method::Post, ["service-accounts"]) => {
            let Ok(body) = req.json::<CreateServiceAccountReq>().await else {
                return Ok(Some(Reply::error("Invalid service account request", 400)));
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
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.manage", true) {
                    return r;
                }
                if get_service_account(db, &org.id, &body.slug).is_some() {
                    return Reply::error("Service account already exists", 409);
                }
                let now = auth::now();
                let sa_id = sa_id_for(&org.slug, &body.slug);
                let posix_uid = next_sa_posix_uid(db);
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
            let Ok(body) = req.json::<PatchServiceAccountReq>().await else {
                return Ok(Some(Reply::error("Invalid patch service account request", 400)));
            };
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.manage", true) {
                    return r;
                }
                let Some(mut sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                if let Some(d) = body.disabled {
                    sa.disabled = d;
                }
                if let Some(ref dn) = body.display_name {
                    match clean_display_name(dn, &sa.slug) {
                        Ok(v) => sa.display_name = v,
                        Err(r) => return r,
                    }
                }
                if let Some(ref desc) = body.description {
                    let t = desc.trim();
                    if t.len() > MAX_DESCRIPTION_LEN || t.chars().any(|c| c.is_control()) {
                        return Reply::error("Invalid description", 400);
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
                if sa.disabled {
                    revoked = revoke_sa_credentials(db, &sa.id);
                    let _ = bump_policy_epoch(db, &org.id);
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
                Reply::ok(json!({ "service_account": sa, "revoked_credentials": revoked }))
            })
        }

        (Method::Delete, ["service-accounts", sa_slug]) => {
            let sa_slug = (*sa_slug).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.manage", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                let revoked = revoke_sa_credentials(db, &sa.id);
                db.run("DELETE FROM service_account_keys WHERE sa_id = ?", vec![text(&sa.id)]);
                db.run("DELETE FROM workload_identity_bindings WHERE sa_id = ?", vec![text(&sa.id)]);
                db.run("DELETE FROM iam_bindings WHERE org_id = ? AND principal = ?", vec![text(&org.id), text(&sa.principal)]);
                db.run("DELETE FROM service_accounts WHERE id = ?", vec![text(&sa.id)]);
                let epoch = bump_policy_epoch(db, &org.id);
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "sa.delete", &sa.id, "allow", &format!("revoked={revoked}"));
                Reply::ok(json!({ "deleted": sa.id, "revoked_credentials": revoked, "policy_epoch": epoch }))
            })
        }

        // -------------------------------------------------------------------
        // Service Account Ed25519 Keys
        // -------------------------------------------------------------------
        (Method::Get, ["service-accounts", sa_slug, "keys"]) => {
            let sa_slug = (*sa_slug).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.list", false) {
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
            let body = req
                .json::<CreateSaKeyReq>()
                .await
                .unwrap_or(CreateSaKeyReq { ttl_secs: None });
            // Pre-check permissions & org policy before async WebCrypto keygen!
            let pre = crate::db::transact(state, {
                let org_slug_owned = org_slug_owned.clone();
                let sa_slug = sa_slug.clone();
                let proc_token = proc_token.clone();
                let instance_id = instance_id.clone();
                let key = key.clone();
                let guest = guest.clone();
                move |db| {
                    let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                        Ok(c) => c,
                        Err(r) => return (Err(r), false),
                    };
                    let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                        return (Err(Reply::error("Organization not found", 404)), false);
                    };
                    if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.manage", true) {
                        return (Err(r), false);
                    }
                    let sec = get_org_security_policy(db, &org.id);
                    if sec.disable_sa_key_creation {
                        return (
                            Err(Reply::error(
                                "Organization policy prohibits creating static Service Account keys; use actAs impersonation or Workload Identity",
                                403,
                            )),
                            false,
                        );
                    }
                    let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                        return (Err(Reply::error("Service account not found", 404)), false);
                    };
                    if sa.disabled {
                        return (Err(Reply::error("Service account is disabled", 403)), false);
                    }
                    (Ok((caller.uid, caller_actor_principal(&caller), org.id, sa)), false)
                }
            })?;
            let (caller_uid, actor, org_id, sa) = match pre {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };

            let (mut pub_jwk, mut priv_jwk) = match generate_ed25519_keypair().await {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let kid = format!("sak-{}", &auth::random_token()[..16]);
            if let Some(obj) = pub_jwk.as_object_mut() {
                obj.insert("kid".into(), json!(kid));
                obj.insert("alg".into(), json!("EdDSA"));
                obj.insert("use".into(), json!("sig"));
            }
            if let Some(obj) = priv_jwk.as_object_mut() {
                obj.insert("kid".into(), json!(kid));
                obj.insert("alg".into(), json!("EdDSA"));
                obj.insert("use".into(), json!("sig"));
            }

            api::run(state, move |db| {
                let now = auth::now();
                let expires_at = body
                    .ttl_secs
                    .map(|t| now.saturating_add(t.clamp(60, 365 * 86_400)));
                let pub_str = serde_json::to_string(&pub_jwk).unwrap_or_else(|_| "{}".into());
                db.run(
                    "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, created_by, created_at, expires_at, revoked) \
                     VALUES(?, ?, ?, 'EdDSA', ?, ?, ?, ?, 0)",
                    vec![
                        text(&kid),
                        text(&sa.id),
                        text(&org_id),
                        text(&pub_str),
                        int(caller_uid),
                        int(now),
                        expires_at.map(int).unwrap_or(SqlStorageValue::Null),
                    ],
                );
                record_audit(db, &org_id, caller_uid, &actor, "sa.key.create", &sa.id, "allow", &format!("kid={kid}"));
                let rec = ServiceAccountKeyRecord {
                    kid: kid.clone(),
                    sa_id: sa.id.clone(),
                    org_id,
                    algorithm: "EdDSA".into(),
                    public_jwk: pub_jwk,
                    created_by: caller_uid,
                    created_at: now,
                    expires_at,
                    revoked: false,
                };
                let mut reply = Reply::ok(json!({
                    "key": rec,
                    "private_jwk": priv_jwk,
                    "sa_email": sa.email,
                    "sa_id": sa.id,
                    "note": "Save private_jwk now; it is never stored on the server and cannot be retrieved again.",
                }));
                reply.status = 201;
                reply
            })
        }

        (Method::Delete, ["service-accounts", sa_slug, "keys", kid]) => {
            let sa_slug = (*sa_slug).to_owned();
            let kid = (*kid).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.manage", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                db.run(
                    "UPDATE service_account_keys SET revoked = 1 WHERE kid = ? AND sa_id = ?",
                    vec![text(&kid), text(&sa.id)],
                );
                let revoked = revoke_sa_credentials(db, &sa.id);
                let epoch = bump_policy_epoch(db, &org.id);
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "sa.key.revoke", &sa.id, "allow", &format!("kid={kid} revoked={revoked}"));
                Reply::ok(json!({ "revoked_kid": kid, "revoked_credentials": revoked, "policy_epoch": epoch }))
            })
        }

        // -------------------------------------------------------------------
        // Service Account Impersonation (`iam.serviceAccounts.actAs`)
        // -------------------------------------------------------------------
        (Method::Post, ["service-accounts", sa_slug, "token"]) => {
            let sa_slug = (*sa_slug).to_owned();
            let body = req
                .json::<ImpersonateSaReq>()
                .await
                .unwrap_or(ImpersonateSaReq {
                    ttl_secs: None,
                    instance_id: None,
                    scope: None,
                });
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.actAs", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                match mint_sa_credential(db, &sa, body.scope, body.instance_id, body.ttl_secs) {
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
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.list", false) {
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
            let Ok(body) = req.json::<CreateWorkloadIdentityReq>().await else {
                return Ok(Some(Reply::error("Invalid workload identity binding request", 400)));
            };
            if !valid_workload_provider_kind(&body.provider_kind) {
                return Ok(Some(Reply::error("provider_kind must be k8s, cf_container, or oidc", 400)));
            }
            if !valid_issuer_url(&body.issuer) {
                return Ok(Some(Reply::error("Invalid workload identity issuer URL", 400)));
            }
            if !valid_subject_pattern(&body.subject_pattern) {
                return Ok(Some(Reply::error("Invalid subject_pattern", 400)));
            }
            if let Some(ref u) = body.jwks_url
                && !valid_issuer_url(u)
            {
                return Ok(Some(Reply::error("Invalid jwks_url", 400)));
            }
            if body.jwks_url.is_none() && body.static_jwks.is_none() {
                return Ok(Some(Reply::error("Provide jwks_url or static_jwks", 400)));
            }
            let static_json = match &body.static_jwks {
                Some(v) => {
                    let s = serde_json::to_string(v).unwrap_or_default();
                    if s.len() > MAX_JWKS_BYTES {
                        return Ok(Some(Reply::error("static_jwks exceeds 32 KiB limit", 400)));
                    }
                    Some(s)
                }
                None => None,
            };
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.manage", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
                let id = format!("wi-{}", &auth::random_token()[..16]);
                let now = auth::now();
                db.run(
                    "INSERT INTO workload_identity_bindings(id, org_id, sa_id, provider_kind, issuer, subject_pattern, audience, jwks_url, static_jwks_json, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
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
                    &format!("kind={} sub={}", body.provider_kind, body.subject_pattern),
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
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.serviceAccounts.manage", true) {
                    return r;
                }
                let Some(sa) = get_service_account(db, &org.id, &sa_slug) else {
                    return Reply::error("Service account not found", 404);
                };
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
            let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "org.get", false) {
                return r;
            }
            Reply::ok(json!({ "security_policy": get_org_security_policy(db, &org.id) }))
        }),

        (Method::Put, ["security-policy"]) => {
            let Ok(body) = req.json::<UpdateOrgSecurityPolicyReq>().await else {
                return Ok(Some(Reply::error("Invalid org security policy request", 400)));
            };
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "org.members.manage", true) {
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
            let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                return Reply::error("Organization not found", 404);
            };
            if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "org.get", false) {
                return r;
            }
            let items: Vec<OrgOidcProviderRecord> =
                list_org_oidc_raw(db, &org.id).into_iter().map(OrgOidcRow::into_record).collect();
            Reply::ok(json!({ "providers": items }))
        }),

        (Method::Post, ["oidc", "providers"]) => {
            let Ok(body) = req.json::<UpsertOrgOidcProviderReq>().await else {
                return Ok(Some(Reply::error("Invalid OIDC provider request", 400)));
            };
            if !valid_slug(&body.slug) {
                return Ok(Some(Reply::error("Invalid OIDC provider slug", 400)));
            }
            if !valid_issuer_url(&body.issuer) {
                return Ok(Some(Reply::error("Invalid issuer URL", 400)));
            }
            let client_id = body.client_id.trim().to_owned();
            if client_id.is_empty() || client_id.len() > 160 {
                return Ok(Some(Reply::error("Invalid client_id", 400)));
            }
            let audience = body
                .audience
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&client_id)
                .to_owned();
            if let Some(ref u) = body.jwks_url
                && !valid_issuer_url(u)
            {
                return Ok(Some(Reply::error("Invalid jwks_url", 400)));
            }
            if body.jwks_url.is_none() && body.static_jwks.is_none() {
                return Ok(Some(Reply::error("Provide jwks_url or static_jwks", 400)));
            }
            if let Some(ref dom) = body.verified_domain
                && !valid_domain(dom)
            {
                return Ok(Some(Reply::error("Invalid verified_domain", 400)));
            }
            let display_name = match clean_display_name(&body.display_name, &body.slug) {
                Ok(v) => v,
                Err(r) => return Ok(Some(r)),
            };
            let group_claim = body
                .group_claim
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .unwrap_or("groups")
                .to_owned();
            let static_json = match &body.static_jwks {
                Some(v) => {
                    let s = serde_json::to_string(v).unwrap_or_default();
                    if s.len() > MAX_JWKS_BYTES {
                        return Ok(Some(Reply::error("static_jwks exceeds 32 KiB limit", 400)));
                    }
                    Some(s)
                }
                None => None,
            };
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "org.members.manage", true) {
                    return r;
                }
                let id = format!("idp:{}:{}", org.slug, body.slug);
                let now = auth::now();
                db.run(
                    "INSERT INTO org_oidc_providers(id, org_id, slug, display_name, issuer, client_id, audience, jwks_url, static_jwks_json, verified_domain, group_claim, sync_groups, auto_provision, enabled, created_by, created_at) \
                     VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                     ON CONFLICT(org_id, slug) DO UPDATE SET display_name=excluded.display_name, issuer=excluded.issuer, client_id=excluded.client_id, audience=excluded.audience, jwks_url=excluded.jwks_url, static_jwks_json=excluded.static_jwks_json, verified_domain=excluded.verified_domain, group_claim=excluded.group_claim, sync_groups=excluded.sync_groups, auto_provision=excluded.auto_provision, enabled=excluded.enabled",
                    vec![
                        text(&id),
                        text(&org.id),
                        text(&body.slug),
                        text(&display_name),
                        text(&body.issuer),
                        text(&client_id),
                        text(&audience),
                        body.jwks_url.as_deref().into(),
                        static_json.as_deref().into(),
                        body.verified_domain.as_deref().into(),
                        text(&group_claim),
                        int(u8::from(body.sync_groups)),
                        int(u8::from(body.auto_provision)),
                        int(u8::from(body.enabled)),
                        int(caller.uid),
                        int(now),
                    ],
                );
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "oidc.provider.upsert", &id, "allow", &body.issuer);
                let rec = OrgOidcProviderRecord {
                    id,
                    org_id: org.id,
                    org_slug: org.slug,
                    slug: body.slug,
                    display_name,
                    issuer: body.issuer,
                    client_id,
                    audience,
                    jwks_url: body.jwks_url,
                    has_static_jwks: static_json.is_some(),
                    verified_domain: body.verified_domain,
                    group_claim,
                    sync_groups: body.sync_groups,
                    auto_provision: body.auto_provision,
                    enabled: body.enabled,
                    created_by: caller.uid,
                    created_at: now,
                };
                let mut reply = Reply::ok(json!({ "provider": rec }));
                reply.status = 201;
                reply
            })
        }

        (Method::Delete, ["oidc", "providers", prov_slug]) => {
            let prov_slug = (*prov_slug).to_owned();
            api::run(state, move |db| {
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "org.members.manage", true) {
                    return r;
                }
                let id = format!("idp:{}:{prov_slug}", org.slug);
                db.run("DELETE FROM org_oidc_providers WHERE org_id = ? AND slug = ?", vec![text(&org.id), text(&prov_slug)]);
                let actor = caller_actor_principal(&caller);
                record_audit(db, &org.id, caller.uid, &actor, "oidc.provider.delete", &id, "allow", "");
                Reply::ok(json!({ "deleted": id }))
            })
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
                let caller = match require_caller(db, proc_token.as_deref(), instance_id.as_deref(), key.as_deref(), guest.as_deref()) {
                    Ok(c) => c,
                    Err(r) => return r,
                };
                let Some(org) = get_org_by_slug(db, &org_slug_owned) else {
                    return Reply::error("Organization not found", 404);
                };
                if let Err(r) = require_perm(db, &org.id, &org.slug, &org.id, &caller, key.as_deref(), "iam.audit.read", false) {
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
