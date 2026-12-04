//! Service Accounts, Workload Identity, Two-Layer OIDC/SSO, JWT Claim Validation,
//! and Immutable Audit Log domain types (`#116` Track B Phase B3).
//!
//! Pure, runtime-agnostic types and validators living in `crates/cloud-iam` (never `crates/abi`).
use crate::iam::{MAX_DESCRIPTION_LEN, OSLOGIN_SA_UID_BASE};
use abi::auth_v2::RemoteScope;
use abi::sysroot::valid_slug;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_JWT_BYTES: usize = 16 * 1024;
pub const JWT_CLOCK_SKEW_SECS: u64 = 60;
pub const SA_TOKEN_DEFAULT_TTL_SECS: u64 = 600;
pub const SA_TOKEN_MAX_TTL_SECS: u64 = 3600;
pub const MAX_ISSUER_LEN: usize = 256;
pub const MAX_SUBJECT_PATTERN_LEN: usize = 256;
pub const MAX_JWKS_BYTES: usize = 32 * 1024;
pub const AUDIT_DEFAULT_LIMIT: usize = 50;
pub const AUDIT_MAX_LIMIT: usize = 200;

/// Canonical Service Account ID (`sa:<org_slug>:<sa_slug>`).
pub fn sa_id_for(org_slug: &str, sa_slug: &str) -> String {
    format!("sa:{org_slug}:{sa_slug}")
}

/// Canonical IAM principal string for a Service Account (`serviceAccount:<org_slug>:<sa_slug>`).
pub fn sa_principal_for(org_slug: &str, sa_slug: &str) -> String {
    format!("serviceAccount:{org_slug}:{sa_slug}")
}

/// Canonical Service Account email identifier (`<sa_slug>@<org_slug>.sa.os`).
pub fn sa_email_for(org_slug: &str, sa_slug: &str) -> String {
    format!("{sa_slug}@{org_slug}.sa.os")
}

/// Deterministic disjoint POSIX UID (`200_000+`) for a Service Account from its SQLite sequence.
pub fn checked_sa_posix_uid(seq: u64) -> Option<u32> {
    OSLOGIN_SA_UID_BASE
        .checked_add(u32::try_from(seq).ok()?)
        .filter(|&id| id < 1_000_000)
}

/// Validate an HTTPS endpoint for OIDC or workload identity.
pub fn valid_issuer_url(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > MAX_ISSUER_LEN
        || s.contains(['#', '\\'])
        || s.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    s.strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|authority| {
            !authority.is_empty() && !authority.contains(['@', '#', '?', '\\'])
        })
}

/// Validate a Workload Identity provider kind (`"k8s"`, `"cf_container"`, or `"oidc"`).
pub fn valid_workload_provider_kind(raw: &str) -> bool {
    matches!(raw, "k8s" | "cf_container" | "oidc")
}

/// Validate a Workload Identity subject pattern (exact match or trailing `*` prefix wildcard, zero regex).
pub fn valid_subject_pattern(pat: &str) -> bool {
    let s = pat.trim();
    if s.is_empty() || s.len() > MAX_SUBJECT_PATTERN_LEN || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    if let Some(prefix) = s.strip_suffix('*') {
        !prefix.is_empty() && !prefix.contains('*')
    } else {
        !s.contains('*')
    }
}

/// Match a Workload Identity JWT `sub` claim against a validated `subject_pattern`.
pub fn workload_subject_matches(pattern: &str, subject: &str) -> bool {
    if !valid_subject_pattern(pattern) || subject.is_empty() || subject.len() > MAX_SUBJECT_PATTERN_LEN {
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        subject.starts_with(prefix)
    } else {
        pattern == subject
    }
}

/// Validate a DNS domain for org OIDC `verified_domain` (e.g. `acme.example.com`).
pub fn valid_domain(raw: &str) -> bool {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() < 3 || s.len() > 128 || !s.contains('.') {
        return false;
    }
    s.split('.').all(valid_slug)
}

/// Check whether `email` matches `verified_domain` (case-insensitive exact domain suffix after `@`).
pub fn email_matches_domain(email: &str, verified_domain: &str) -> bool {
    let Some((_, domain)) = email.trim().rsplit_once('@') else {
        return false;
    };
    domain.eq_ignore_ascii_case(verified_domain.trim())
}

// ---------------------------------------------------------------------------
// Service Accounts & Keys & Impersonation & Workload Identity DTOs
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccountRecord {
    pub id: String,
    pub org_id: String,
    pub org_slug: String,
    pub slug: String,
    pub email: String,
    pub principal: String,
    pub display_name: String,
    pub description: String,
    pub posix_uid: u32,
    pub disabled: bool,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccountKeyRecord {
    pub kid: String,
    pub sa_id: String,
    pub org_id: String,
    pub algorithm: String,
    pub public_jwk: Value,
    pub created_by: u32,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateServiceAccountReq {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchServiceAccountReq {
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSaKeyReq {
    /// Optional lifetime in seconds (capped at 365 days; `None` = non-expiring until revoked).
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImpersonateSaReq {
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub scope: Option<RemoteScope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SaTokenExchangeReq {
    /// RFC 7523 grant type (`"urn:ietf:params:oauth:grant-type:jwt-bearer"`).
    #[serde(default = "default_jwt_bearer_grant")]
    pub grant_type: String,
    /// Compact Ed25519-signed JWT (`alg: "EdDSA"`, `kid`, `iss` = SA email/id, `sub` = SA email/id, `aud`, `exp`, `iat`, `jti`).
    pub assertion: String,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub scope: Option<RemoteScope>,
}

fn default_jwt_bearer_grant() -> String {
    "urn:ietf:params:oauth:grant-type:jwt-bearer".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadIdentityBindingRecord {
    pub id: String,
    pub org_id: String,
    pub sa_id: String,
    pub provider_kind: String,
    pub issuer: String,
    pub subject_pattern: String,
    pub audience: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    pub has_static_jwks: bool,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateWorkloadIdentityReq {
    pub provider_kind: String,
    pub issuer: String,
    pub subject_pattern: String,
    #[serde(default)]
    pub audience: String,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub static_jwks: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadTokenExchangeReq {
    pub org_slug: String,
    pub sa_slug: String,
    pub subject_token: String,
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default)]
    pub scope: Option<RemoteScope>,
}

// ---------------------------------------------------------------------------
// Two-Layer OIDC / SSO & Org Security Policies
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgSecurityPolicyRecord {
    pub org_id: String,
    pub disable_sa_key_creation: bool,
    pub sso_only: bool,
    pub updated_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateOrgSecurityPolicyReq {
    #[serde(default)]
    pub disable_sa_key_creation: Option<bool>,
    #[serde(default)]
    pub sso_only: Option<bool>,
}

/// Layer-1 instance-level OIDC provider configured via deployment env (`OIDC_PROVIDERS_JSON`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceOidcProviderConfig {
    pub slug: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub static_jwks: Option<Value>,
    #[serde(default = "default_true")]
    pub auto_provision: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicOidcProviderInfo {
    pub layer: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_slug: Option<String>,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_domain: Option<String>,
}

/// Layer-2 org-level custom OIDC IdP record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgOidcProviderRecord {
    pub id: String,
    pub org_id: String,
    pub org_slug: String,
    pub slug: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub audience: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    pub has_static_jwks: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_domain: Option<String>,
    pub group_claim: String,
    pub sync_groups: bool,
    pub auto_provision: bool,
    pub enabled: bool,
    pub created_by: u32,
    pub created_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertOrgOidcProviderReq {
    pub slug: String,
    #[serde(default)]
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub static_jwks: Option<Value>,
    #[serde(default)]
    pub verified_domain: Option<String>,
    #[serde(default)]
    pub group_claim: Option<String>,
    #[serde(default = "default_true")]
    pub sync_groups: bool,
    #[serde(default = "default_true")]
    pub auto_provision: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedOidcIdentityRecord {
    pub id: String,
    pub uid: u32,
    pub provider_scope: String,
    pub issuer: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub linked_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcExchangeReq {
    pub provider_slug: String,
    #[serde(default)]
    pub org_slug: Option<String>,
    pub id_token: String,
    /// When true and caller has an active cloud session, links this OIDC subject to the caller's global account.
    #[serde(default)]
    pub link_to_current_user: bool,
}

// ---------------------------------------------------------------------------
// Immutable Append-Only IAM Audit Log
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub seq: u64,
    pub id: String,
    pub org_id: String,
    pub actor_uid: u32,
    pub actor_principal: String,
    pub action: String,
    pub resource_id: String,
    pub decision: String,
    pub detail: String,
    pub created_at: u64,
}

pub fn clamp_audit_detail(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= MAX_DESCRIPTION_LEN {
        trimmed.to_owned()
    } else {
        trimmed.chars().take(MAX_DESCRIPTION_LEN).collect()
    }
}

// ---------------------------------------------------------------------------
// Pure JWT Parser & Claim Validator (Zero Regex, Fails Closed)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub typ: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedJwt {
    pub header: JwtHeader,
    pub claims: Value,
    pub signing_input: String,
    pub signature_b64: String,
}

pub fn parse_jwt_unverified(token: &str) -> Result<ParsedJwt, String> {
    if token.is_empty() || token.len() > MAX_JWT_BYTES {
        return Err("JWT missing or exceeds maximum size".into());
    }
    let mut parts = token.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed compact JWT (expected 3 dot-separated segments)".into());
    };
    if hdr_b64.is_empty() || pay_b64.is_empty() || sig_b64.is_empty() {
        return Err("malformed compact JWT (empty segment)".into());
    }
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|_| "invalid base64url JWT header")?;
    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64)
        .map_err(|_| "invalid base64url JWT payload")?;
    let header: JwtHeader =
        serde_json::from_slice(&hdr_bytes).map_err(|_| "invalid JSON in JWT header")?;
    if !matches!(header.alg.as_str(), "EdDSA" | "ES256" | "RS256") {
        return Err(format!(
            "unsupported or insecure JWT algorithm '{}' (allowed: EdDSA, ES256, RS256)",
            header.alg
        ));
    }
    let claims: Value =
        serde_json::from_slice(&pay_bytes).map_err(|_| "invalid JSON in JWT payload")?;
    if !claims.is_object() {
        return Err("JWT payload must be a JSON object".into());
    }
    Ok(ParsedJwt {
        header,
        claims,
        signing_input: format!("{hdr_b64}.{pay_b64}"),
        signature_b64: sig_b64.to_owned(),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedJwtClaims {
    pub iss: String,
    pub sub: String,
    pub exp: u64,
    pub iat: Option<u64>,
    pub jti: Option<String>,
    pub email: Option<String>,
    pub preferred_username: Option<String>,
    pub groups: Vec<String>,
}

/// Validate standard JWT claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`) with bounded clock skew.
/// Preserves exact untrimmed `iss`, `sub`, and `jti` strings so distinct signed identities never collapse.
pub fn validate_jwt_claims(
    claims: &Value,
    expected_iss: Option<&str>,
    expected_aud: Option<&str>,
    group_claim_name: Option<&str>,
    now_sec: u64,
) -> Result<ValidatedJwtClaims, String> {
    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("JWT missing 'iss' claim")?
        .to_owned();
    if let Some(exp_iss) = expected_iss
        && iss != exp_iss
    {
        return Err("JWT 'iss' claim does not match configured issuer".into());
    }
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("JWT missing 'sub' claim")?
        .to_owned();
    let exp = claims
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or("JWT missing numeric 'exp' claim")?;
    if now_sec > exp.saturating_add(JWT_CLOCK_SKEW_SECS) {
        return Err("JWT has expired".into());
    }
    let numeric = |k| {
        claims
            .get(k)
            .map(|v| {
                v.as_u64()
                    .ok_or_else(|| format!("JWT '{k}' must be an unsigned integer"))
            })
            .transpose()
    };
    if let Some(nbf) = numeric("nbf")?
        && now_sec.saturating_add(JWT_CLOCK_SKEW_SECS) < nbf
    {
        return Err("JWT is not yet valid ('nbf')".into());
    }
    let iat = numeric("iat")?;
    if let Some(issued_at) = iat
        && issued_at > now_sec.saturating_add(JWT_CLOCK_SKEW_SECS)
    {
        return Err("JWT 'iat' is in the future".into());
    }
    if let Some(req_aud) = expected_aud {
        if req_aud.trim().is_empty() {
            return Err("Empty configured audience".into());
        }
        let aud_ok = match claims.get("aud") {
            Some(Value::String(s)) => s == req_aud,
            Some(Value::Array(arr)) => {
                arr.iter().all(Value::is_string) && arr.iter().any(|v| v.as_str() == Some(req_aud))
            }
            _ => false,
        };
        if !aud_ok {
            return Err("JWT 'aud' claim does not match expected audience".into());
        }
    }
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .map(str::to_owned);
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 160)
        .map(str::to_owned);
    let preferred_username = claims
        .get("preferred_username")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(str::to_owned);
    let mut groups = Vec::new();
    if let Some(gc) = group_claim_name.filter(|s| !s.is_empty())
        && let Some(arr) = claims.get(gc).and_then(Value::as_array)
    {
        for item in arr.iter().take(64) {
            if let Some(g) = item.as_str().map(str::trim).filter(|s| valid_slug(s)) {
                groups.push(g.to_owned());
            }
        }
    }
    Ok(ValidatedJwtClaims {
        iss,
        sub,
        exp,
        iat,
        jti,
        email,
        preferred_username,
        groups,
    })
}

/// Validate OpenID Connect Core 1.0 §3.1.3.7 ID Token claims:
/// - Exact untrimmed `iss == expected_iss` and non-empty untrimmed `sub`.
/// - Required `exp` (unexpired) and required `iat` (not in future beyond skew), plus optional `nbf`.
/// - `aud` MUST contain `client_id`, and every additional audience MUST be in `trusted_extra_audiences`.
/// - If `aud` has multiple entries (or any entry != `client_id`), `azp` MUST be present and equal `client_id`.
/// - If `azp` is present at all, it MUST equal `client_id`.
pub fn validate_oidc_id_token_claims(
    claims: &Value,
    expected_iss: &str,
    client_id: &str,
    trusted_extra_audiences: &[&str],
    group_claim_name: Option<&str>,
    now_sec: u64,
) -> Result<ValidatedJwtClaims, String> {
    if expected_iss.is_empty() {
        return Err("Empty configured issuer".into());
    }
    if client_id.is_empty() {
        return Err("Empty configured OIDC client_id".into());
    }
    let validated = validate_jwt_claims(claims, Some(expected_iss), None, group_claim_name, now_sec)?;
    if validated.iat.is_none() {
        return Err("OIDC ID token missing required numeric 'iat' claim".into());
    }

    let aud_list: Vec<&str> = match claims.get("aud") {
        Some(Value::String(s)) if !s.is_empty() => vec![s.as_str()],
        Some(Value::Array(arr)) if !arr.is_empty() => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .ok_or("OIDC ID token 'aud' array must contain non-empty strings")?;
                out.push(s);
            }
            out
        }
        _ => return Err("OIDC ID token missing valid 'aud' claim".into()),
    };

    if !aud_list.contains(&client_id) {
        return Err("OIDC ID token 'aud' claim does not contain configured client_id".into());
    }
    for &aud in &aud_list {
        if aud != client_id && !trusted_extra_audiences.contains(&aud) {
            return Err("OIDC ID token 'aud' claim contains untrusted audience".into());
        }
    }

    let multi_aud = aud_list.len() > 1 || aud_list.iter().any(|&a| a != client_id);
    match claims.get("azp") {
        Some(Value::String(azp)) => {
            if azp != client_id {
                return Err("OIDC ID token 'azp' claim does not match configured client_id".into());
            }
        }
        Some(_) => return Err("OIDC ID token 'azp' claim must be a string".into()),
        None if multi_aud => {
            return Err(
                "OIDC ID token with multiple audiences requires 'azp' matching client_id".into(),
            );
        }
        None => {}
    }

    Ok(validated)
}

/// Select matching public JWK(s) from a JWKS document (`{ "keys": [...] }`) or single JWK object.
pub fn select_jwks_candidates(jwks: &Value, kid: Option<&str>, alg: &str) -> Vec<Value> {
    let list: Vec<Value> = if let Some(keys) = jwks.get("keys").and_then(Value::as_array) {
        keys.clone()
    } else if jwks.is_object() && jwks.get("kty").is_some() {
        vec![jwks.clone()]
    } else {
        return Vec::new();
    };
    let expected_kty = match alg {
        "EdDSA" => "OKP",
        "ES256" => "EC",
        "RS256" => "RSA",
        _ => return Vec::new(),
    };
    list.into_iter()
        .filter(|k| k.get("kty").and_then(Value::as_str) == Some(expected_kty))
        .filter(|k| {
            // Never allow private key material to sneak into public key selection as required; strip `d`.
            kid.is_none()
                || k.get("kid").and_then(Value::as_str).is_none()
                || k.get("kid").and_then(Value::as_str) == kid
        })
        .map(|mut k| {
            if let Some(obj) = k.as_object_mut() {
                obj.remove("d");
                obj.remove("p");
                obj.remove("q");
                obj.remove("dp");
                obj.remove("dq");
                obj.remove("qi");
            }
            k
        })
        .collect()
}

/// Sanitize a candidate username derived from OIDC `preferred_username`, `email`, or `sub`
/// into a valid OS cloud account username (`[a-z0-9._-]`, <= 32 chars).
pub fn sanitize_oidc_username(preferred: Option<&str>, email: Option<&str>, sub: &str) -> String {
    let raw = preferred
        .or_else(|| email.and_then(|e| e.split('@').next()))
        .unwrap_or(sub);
    let mut cleaned: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    cleaned = cleaned.trim_matches(|c| c == '-' || c == '.').to_owned();
    if cleaned.is_empty() || !cleaned.as_bytes()[0].is_ascii_alphanumeric() {
        cleaned = format!("sso-{cleaned}");
    }
    if cleaned.len() > 28 {
        cleaned.truncate(28);
    }
    if matches!(cleaned.as_str(), "root" | "guest" | "nobody" | "user") {
        cleaned = format!("sso-{cleaned}");
    }
    cleaned
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_jwt(hdr: Value, pay: Value) -> String {
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&pay).unwrap());
        format!("{h}.{p}.c2ln")
    }

    #[test]
    fn workload_subject_patterns_are_strict_and_redos_free() {
        assert!(valid_subject_pattern("system:serviceaccount:prod:api"));
        assert!(valid_subject_pattern("system:serviceaccount:prod:*"));
        assert!(!valid_subject_pattern("*"));
        assert!(!valid_subject_pattern("a*b"));
        assert!(!valid_subject_pattern("a**"));
        assert!(workload_subject_matches(
            "system:serviceaccount:prod:*",
            "system:serviceaccount:prod:web-1"
        ));
        assert!(!workload_subject_matches(
            "system:serviceaccount:prod:*",
            "system:serviceaccount:dev:web-1"
        ));
        assert!(workload_subject_matches("cf:container:c1", "cf:container:c1"));
        assert!(!workload_subject_matches("cf:container:c1", "cf:container:c2"));
    }

    #[test]
    fn jwt_parser_rejects_none_and_validates_claims() {
        let bad = make_jwt(json!({"alg":"none"}), json!({"iss":"a","sub":"b","exp":9999999999u64}));
        assert!(parse_jwt_unverified(&bad).is_err());

        let good = make_jwt(
            json!({"alg":"EdDSA","kid":"k1"}),
            json!({
                "iss": "https://idp.example.com",
                "sub": "user-42",
                "aud": "os-cloud",
                "exp": 1_700_001_000u64,
                "iat": 1_700_000_000u64,
                "email": "Alice@Acme.Example.Com",
                "groups": ["eng", "sre", "INVALID GROUP!"]
            }),
        );
        let parsed = parse_jwt_unverified(&good).unwrap();
        assert_eq!(parsed.header.alg, "EdDSA");
        assert_eq!(parsed.header.kid.as_deref(), Some("k1"));

        let claims = validate_jwt_claims(
            &parsed.claims,
            Some("https://idp.example.com"),
            Some("os-cloud"),
            Some("groups"),
            1_700_000_500,
        )
        .unwrap();
        assert_eq!(claims.sub, "user-42");
        assert_eq!(claims.groups, vec!["eng", "sre"]);
        assert!(email_matches_domain(
            claims.email.as_deref().unwrap(),
            "acme.example.com"
        ));
        assert!(!email_matches_domain(
            claims.email.as_deref().unwrap(),
            "evil.example.com"
        ));

        // Expired JWT fails closed.
        assert!(
            validate_jwt_claims(
                &parsed.claims,
                Some("https://idp.example.com"),
                Some("os-cloud"),
                None,
                1_700_002_000,
            )
            .is_err()
        );
        // Wrong audience fails closed.
        assert!(
            validate_jwt_claims(
                &parsed.claims,
                Some("https://idp.example.com"),
                Some("other-aud"),
                None,
                1_700_000_500,
            )
            .is_err()
        );
    }

    #[test]
    fn jwks_selection_strips_private_fields_and_filters_by_kid_and_kty() {
        let jwks = json!({
            "keys": [
                {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "x": "pub1", "d": "SECRET"},
                {"kty": "RSA", "kid": "k2", "n": "nnn", "e": "AQAB", "d": "D", "p": "P", "q": "Q", "dp": "DP", "dq": "DQ", "qi": "QI"},
                {"kty": "EC", "crv": "P-256", "kid": "k3", "x": "ex", "y": "ey", "d": "EC_SECRET"},
                {"kty": "OKP", "crv": "Ed25519", "x": "nokid-pub"}
            ]
        });
        let found = select_jwks_candidates(&jwks, Some("k1"), "EdDSA");
        assert_eq!(found.len(), 2); // k1 + keyless OKP fallback
        assert!(found[0].get("d").is_none());
        assert_eq!(found[0]["x"], "pub1");
        assert_eq!(select_jwks_candidates(&jwks, Some("k2"), "EdDSA").len(), 1); // only keyless OKP matches

        // RS256 selects RSA and strips all private components (d, p, q, dp, dq, qi).
        let rsa = select_jwks_candidates(&jwks, Some("k2"), "RS256");
        assert_eq!(rsa.len(), 1);
        for priv_key in ["d", "p", "q", "dp", "dq", "qi"] {
            assert!(rsa[0].get(priv_key).is_none(), "RSA private field {priv_key} leaked");
        }
        assert_eq!(rsa[0]["n"], "nnn");

        // ES256 selects EC and strips `d`.
        let ec = select_jwks_candidates(&jwks, Some("k3"), "ES256");
        assert_eq!(ec.len(), 1);
        assert!(ec[0].get("d").is_none());
        assert_eq!(ec[0]["x"], "ex");

        // Single standalone JWK object (not wrapped in `{ "keys": [...] }`).
        let single = json!({"kty": "EC", "crv": "P-256", "x": "sx", "y": "sy", "d": "PRIV"});
        let single_found = select_jwks_candidates(&single, None, "ES256");
        assert_eq!(single_found.len(), 1);
        assert!(single_found[0].get("d").is_none());
        assert!(select_jwks_candidates(&single, None, "RS256").is_empty());
        assert!(select_jwks_candidates(&single, None, "HS256").is_empty());
        assert!(select_jwks_candidates(&json!({}), None, "EdDSA").is_empty());
    }

    #[test]
    fn sanitize_oidc_username_handles_reserved_truncation_and_punctuation() {
        // Precedence: preferred_username > email local-part > sub.
        assert_eq!(
            sanitize_oidc_username(Some("Alice.Dev"), Some("bob@acme.com"), "sub-1"),
            "alice.dev"
        );
        assert_eq!(
            sanitize_oidc_username(None, Some("Bob+Tag@Acme.Example.Com"), "sub-1"),
            "bob-tag"
        );
        assert_eq!(sanitize_oidc_username(None, None, "Sub_99"), "sub_99");

        // Reserved system usernames are prefixed with `sso-`.
        for reserved in ["root", "ROOT", "guest", "Guest", "nobody", "user"] {
            assert_eq!(
                sanitize_oidc_username(Some(reserved), None, "x"),
                format!("sso-{}", reserved.to_ascii_lowercase())
            );
        }

        // >28B truncation.
        let long = "abcdefghijklmnopqrstuvwxyz0123456789";
        let truncated = sanitize_oidc_username(Some(long), None, "x");
        assert_eq!(truncated.len(), 28);
        assert_eq!(truncated, &long[..28]);

        // Empty / punctuation-only / leading underscore get `sso-` prefix; leading dots/hyphens trimmed.
        assert_eq!(sanitize_oidc_username(Some("...---"), None, "x"), "sso-");
        assert_eq!(sanitize_oidc_username(Some("!!!"), None, "x"), "sso-");
        assert_eq!(sanitize_oidc_username(Some("_admin"), None, "x"), "sso-_admin");
        assert_eq!(sanitize_oidc_username(Some("..alice--"), None, "x"), "alice");
    }

    #[test]
    fn issuer_url_domain_provider_kind_and_sa_helpers_validate_boundaries() {
        // Issuer URLs: HTTPS, loopback dev/test HTTP, and urn:os: accepted; plain HTTP & control/space rejected.
        assert!(valid_issuer_url("https://idp.example.com/tenant"));
        assert!(valid_issuer_url("  https://accounts.google.com  "));
        assert!(!valid_issuer_url("http://127.0.0.1:8080/oidc"));
        assert!(!valid_issuer_url("http://localhost:8787"));
        assert!(!valid_issuer_url("urn:os:workload:cluster-1"));
        assert!(valid_issuer_url(&format!(
            "https://{}",
            "a".repeat(MAX_ISSUER_LEN - 8)
        )));
        assert!(!valid_issuer_url(&format!(
            "https://{}",
            "a".repeat(MAX_ISSUER_LEN - 7)
        )));

        for bad in [
            "",
            "   ",
            "http://idp.example.com",
            "ftp://idp.example.com",
            "javascript:alert(1)",
            "https://idp.example.com/has space",
            "https://idp.example.com/\nnewline",
            "https://idp.example.com/\0nul",
        ] {
            assert!(!valid_issuer_url(bad), "expected invalid issuer {bad:?}");
        }

        // Verified domains.
        assert!(valid_domain("acme.example.com"));
        assert!(valid_domain("  ACME.Example.COM  "));
        assert!(valid_domain("a.b"));
        for bad in [
            "",
            "localhost",
            "a.",
            ".example.com",
            "a..b.com",
            "-bad.example.com",
            "bad_label.example.com",
            &format!("{}.example.com", "a".repeat(120)),
        ] {
            assert!(!valid_domain(bad), "expected invalid domain {bad:?}");
        }

        assert!(valid_workload_provider_kind("k8s"));
        assert!(valid_workload_provider_kind("cf_container"));
        assert!(valid_workload_provider_kind("oidc"));
        assert!(!valid_workload_provider_kind("aws"));

        assert_eq!(sa_id_for("acme", "ci"), "sa:acme:ci");
        assert_eq!(sa_principal_for("acme", "ci"), "serviceAccount:acme:ci");
        assert_eq!(sa_email_for("acme", "ci"), "ci@acme.sa.os");
        assert_eq!(checked_sa_posix_uid(7), Some(OSLOGIN_SA_UID_BASE + 7));
    }

    #[test]
    fn clamp_audit_detail_trims_and_preserves_utf8_boundaries() {
        assert_eq!(clamp_audit_detail("  created role  "), "created role");
        let exact = "x".repeat(MAX_DESCRIPTION_LEN);
        assert_eq!(clamp_audit_detail(&exact), exact);
        let over_ascii = "x".repeat(MAX_DESCRIPTION_LEN + 50);
        assert_eq!(clamp_audit_detail(&over_ascii).len(), MAX_DESCRIPTION_LEN);

        // Multi-byte UTF-8: byte length > 256 while char count <= 256 never panics.
        let cjk_100 = "界".repeat(100);
        assert!(cjk_100.len() > MAX_DESCRIPTION_LEN);
        assert_eq!(clamp_audit_detail(&cjk_100), cjk_100);

        // Multi-byte UTF-8 exceeding 256 chars clamps cleanly to 256 Unicode scalar values.
        let emoji_300 = "🚀".repeat(300);
        let clamped = clamp_audit_detail(&emoji_300);
        assert_eq!(clamped.chars().count(), MAX_DESCRIPTION_LEN);
        assert!(clamped.chars().all(|c| c == '🚀'));
    }

    #[test]
    fn jwt_parsing_and_claim_validation_cover_skew_nbf_iat_array_aud_and_errors() {
        // Parse rejections.
        assert!(parse_jwt_unverified("").is_err());
        assert!(parse_jwt_unverified(&"a".repeat(MAX_JWT_BYTES + 1)).is_err());
        assert!(parse_jwt_unverified("only.two").is_err());
        assert!(parse_jwt_unverified("a.b.c.d").is_err());
        assert!(parse_jwt_unverified("a..c").is_err());
        assert!(parse_jwt_unverified("!!!.bbb.ccc").is_err());

        let non_obj_pay = make_jwt(json!({"alg": "ES256"}), json!([1, 2, 3]));
        assert!(parse_jwt_unverified(&non_obj_pay).is_err());

        let hs256 = make_jwt(
            json!({"alg": "HS256"}),
            json!({"iss": "https://a", "sub": "u", "exp": 2000u64}),
        );
        assert!(parse_jwt_unverified(&hs256).is_err());

        for alg in ["EdDSA", "ES256", "RS256"] {
            let tok = make_jwt(
                json!({"alg": alg, "kid": "k"}),
                json!({"iss": "https://a", "sub": "u", "exp": 2000u64}),
            );
            assert_eq!(parse_jwt_unverified(&tok).unwrap().header.alg, alg);
        }

        let now = 1_700_000_000u64;
        // Exact ±60s clock skew boundaries for exp, nbf, iat, plus array `aud`.
        let edge_ok = json!({
            "iss": "https://idp.example.com",
            "sub": "u-1",
            "aud": ["other", "os-cloud"],
            "exp": now - JWT_CLOCK_SKEW_SECS,
            "nbf": now + JWT_CLOCK_SKEW_SECS,
            "iat": now + JWT_CLOCK_SKEW_SECS,
            "jti": "jti-123",
            "preferred_username": "alice",
        });
        let validated = validate_jwt_claims(
            &edge_ok,
            Some("https://idp.example.com"),
            Some("os-cloud"),
            None,
            now,
        )
        .expect("exact +/-60s skew boundaries should pass");
        assert_eq!(validated.jti.as_deref(), Some("jti-123"));
        assert_eq!(validated.preferred_username.as_deref(), Some("alice"));

        // 1 second beyond skew fails for exp, nbf, and future iat.
        let exp_past = json!({"iss": "https://i", "sub": "u", "exp": now - JWT_CLOCK_SKEW_SECS - 1});
        assert!(validate_jwt_claims(&exp_past, None, None, None, now).is_err());

        let nbf_future = json!({
            "iss": "https://i",
            "sub": "u",
            "exp": now + 600,
            "nbf": now + JWT_CLOCK_SKEW_SECS + 1
        });
        assert!(validate_jwt_claims(&nbf_future, None, None, None, now).is_err());

        let iat_future = json!({
            "iss": "https://i",
            "sub": "u",
            "exp": now + 600,
            "iat": now + JWT_CLOCK_SKEW_SECS + 1
        });
        assert!(validate_jwt_claims(&iat_future, None, None, None, now).is_err());

        // Array aud mismatch & non-string aud rejected.
        let bad_aud_arr = json!({"iss": "https://i", "sub": "u", "exp": now + 60, "aud": ["a", "b"]});
        assert!(validate_jwt_claims(&bad_aud_arr, None, Some("os-cloud"), None, now).is_err());
        let bad_aud_num = json!({"iss": "https://i", "sub": "u", "exp": now + 60, "aud": 123});
        assert!(validate_jwt_claims(&bad_aud_num, None, Some("os-cloud"), None, now).is_err());

        // Missing required claims and issuer mismatch.
        assert!(validate_jwt_claims(&json!({"sub": "u", "exp": now + 60}), None, None, None, now).is_err());
        assert!(validate_jwt_claims(&json!({"iss": "https://i", "exp": now + 60}), None, None, None, now).is_err());
        assert!(validate_jwt_claims(&json!({"iss": "https://i", "sub": "u"}), None, None, None, now).is_err());
        assert!(validate_jwt_claims(
            &json!({"iss": "https://other", "sub": "u", "exp": now + 60}),
            Some("https://expected"),
            None,
            None,
            now
        )
        .is_err());

        // Untrimmed iss/sub must never collapse distinct signed identities.
        assert!(validate_jwt_claims(
            &json!({"iss": " https://expected ", "sub": "u", "exp": now + 60}),
            Some("https://expected"),
            None,
            None,
            now
        )
        .is_err());
        let padded_sub = validate_jwt_claims(
            &json!({"iss": "https://expected", "sub": " u ", "exp": now + 60}),
            Some("https://expected"),
            None,
            None,
            now,
        )
        .unwrap();
        assert_eq!(padded_sub.sub, " u ");
    }

    #[test]
    fn oidc_id_token_validation_enforces_exact_identities_iat_client_id_and_azp() {
        let now = 1_700_000_000u64;
        let iss = "https://idp.example.com";
        let client_id = "client-123";

        // Valid single-audience ID token.
        let ok_single = json!({
            "iss": iss,
            "sub": "alice",
            "aud": client_id,
            "exp": now + 300,
            "iat": now - 10,
        });
        let v = validate_oidc_id_token_claims(&ok_single, iss, client_id, &[], None, now).unwrap();
        assert_eq!(v.iss, iss);
        assert_eq!(v.sub, "alice");
        assert_eq!(v.iat, Some(now - 10));

        // Missing iat rejected.
        let no_iat = json!({"iss": iss, "sub": "alice", "aud": client_id, "exp": now + 300});
        assert!(validate_oidc_id_token_claims(&no_iat, iss, client_id, &[], None, now).is_err());

        // Audience missing client_id rejected (even if trusted_extra_audiences matches).
        let wrong_aud = json!({
            "iss": iss,
            "sub": "alice",
            "aud": "extra-aud",
            "exp": now + 300,
            "iat": now,
        });
        assert!(
            validate_oidc_id_token_claims(&wrong_aud, iss, client_id, &["extra-aud"], None, now)
                .is_err()
        );

        // Multi-audience with untrusted extra audience rejected.
        let untrusted_extra = json!({
            "iss": iss,
            "sub": "alice",
            "aud": [client_id, "other-client"],
            "azp": client_id,
            "exp": now + 300,
            "iat": now,
        });
        assert!(
            validate_oidc_id_token_claims(&untrusted_extra, iss, client_id, &[], None, now)
                .is_err()
        );

        // Multi-audience with trusted extra audience but missing azp rejected.
        let missing_azp = json!({
            "iss": iss,
            "sub": "alice",
            "aud": [client_id, "api-aud"],
            "exp": now + 300,
            "iat": now,
        });
        assert!(
            validate_oidc_id_token_claims(&missing_azp, iss, client_id, &["api-aud"], None, now)
                .is_err()
        );

        // Multi-audience with trusted extra audience and mismatched azp rejected.
        let bad_azp = json!({
            "iss": iss,
            "sub": "alice",
            "aud": [client_id, "api-aud"],
            "azp": "other-client",
            "exp": now + 300,
            "iat": now,
        });
        assert!(
            validate_oidc_id_token_claims(&bad_azp, iss, client_id, &["api-aud"], None, now)
                .is_err()
        );

        // Single-audience with mismatched azp rejected.
        let single_bad_azp = json!({
            "iss": iss,
            "sub": "alice",
            "aud": client_id,
            "azp": "other-client",
            "exp": now + 300,
            "iat": now,
        });
        assert!(
            validate_oidc_id_token_claims(&single_bad_azp, iss, client_id, &[], None, now).is_err()
        );

        // Multi-audience with trusted extra audience and matching azp accepted.
        let ok_multi = json!({
            "iss": iss,
            "sub": "alice",
            "aud": [client_id, "api-aud"],
            "azp": client_id,
            "exp": now + 300,
            "iat": now,
        });
        assert!(
            validate_oidc_id_token_claims(&ok_multi, iss, client_id, &["api-aud"], None, now)
                .is_ok()
        );
    }
}
