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
pub const MAX_JWKS_BYTES: usize = 128 * 1024;
pub const MAX_JWKS_CANDIDATES: usize = 8;
pub const MIN_RSA_MODULUS_BITS: usize = 2048;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;
pub const MAX_SA_KEY_LABEL_LEN: usize = 128;
pub const JWT_ALG_ML_DSA_87: &str = "ML-DSA-87";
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
    #[serde(default)]
    pub kem_public_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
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
    /// Client-generated RFC 9964 public JWK (`kty: "AKP"`, `alg: "ML-DSA-87"`, `kid`, `pub`).
    /// Server NEVER generates or accepts private key fields (`priv`, `d`, etc.).
    pub public_jwk: Value,
    /// Client-generated 1568-byte ML-KEM-1024 public key as canonical unpadded base64url.
    pub kem_public_key_b64: String,
    /// Optional human-readable label.
    #[serde(default)]
    pub label: Option<String>,
    /// Optional explicit UNIX expiration timestamp in seconds (capped at 365 days from now).
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// Optional lifetime in seconds (capped at 365 days; used when `expires_at` is omitted).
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
    /// Compact RFC 9964 ML-DSA-87 JWS (`alg: "ML-DSA-87"`, `kid`, `iss` = SA email/id, `sub` = SA email/id, `aud`, `exp`, `iat`, `jti`).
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
    #[serde(default)]
    pub allow_classical_rsa: bool,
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
    #[serde(default)]
    pub allow_classical_rsa: bool,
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
// Personal Access Tokens (PATs — `os_pat_*`)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonalAccessTokenRecord {
    pub id: String,
    pub label: String,
    pub scope: RemoteScope,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatePatReq {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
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
    #[serde(default)]
    pub allow_classical_rsa: bool,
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
    #[serde(default)]
    pub allow_classical_rsa: bool,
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
    #[serde(default)]
    pub allow_classical_rsa: bool,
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
    #[serde(default)]
    pub allow_classical_rsa: bool,
}

fn de_double_option<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(deserializer).map(Some)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchOrgOidcProviderReq {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default, deserialize_with = "de_double_option")]
    pub jwks_url: Option<Option<String>>,
    #[serde(default, deserialize_with = "de_double_option")]
    pub static_jwks: Option<Option<Value>>,
    #[serde(default, deserialize_with = "de_double_option")]
    pub verified_domain: Option<Option<String>>,
    #[serde(default)]
    pub group_claim: Option<String>,
    #[serde(default)]
    pub sync_groups: Option<bool>,
    #[serde(default)]
    pub auto_provision: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub allow_classical_rsa: Option<bool>,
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

/// Whether a JWS `alg` is permitted under the PQC-first CNSA 2.0 policy:
/// - Default (`allow_classical_rsa == false`): `ML-DSA-87` ONLY.
/// - Explicit per-provider opt-in (`allow_classical_rsa == true`): also allows `PS384`, `RS384`, `RS256`.
/// - ALL classical ECC (`EdDSA`, `ES256`, `ES384`, `ES512`) and symmetric/none algorithms are permanently forbidden.
pub fn jwt_alg_allowed(alg: &str, allow_classical_rsa: bool) -> bool {
    match alg {
        JWT_ALG_ML_DSA_87 => true,
        "PS384" | "RS384" | "RS256" => allow_classical_rsa,
        _ => false,
    }
}

/// Private/symmetric key fields forbidden in uploaded public JWKs
/// (RFC 9964 `AKP`, classical RSA/EC/OKP, and symmetric `oct` keys).
pub const FORBIDDEN_JWK_PRIVATE_FIELDS: &[&str] =
    &["priv", "d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Comprehensive set of private/secret key JSON field names rejected recursively anywhere inside
/// uploaded JWKs and static JWKS documents (including OS service-account private export fields).
pub const FORBIDDEN_JWKS_SECRET_FIELDS: &[&str] = &[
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
];

/// Recursively traverse a JSON value tree and return the first forbidden private/secret key field
/// name found at any object nesting depth (including inside arrays).
pub fn find_forbidden_secret_field(val: &Value) -> Option<&'static str> {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                if let Some(&bad) = FORBIDDEN_JWKS_SECRET_FIELDS.iter().find(|&&f| f == k) {
                    return Some(bad);
                }
                if let Some(bad) = find_forbidden_secret_field(v) {
                    return Some(bad);
                }
            }
            None
        }
        Value::Array(arr) => arr.iter().find_map(find_forbidden_secret_field),
        _ => None,
    }
}

/// Return `true` if `jwk` recursively contains any forbidden private/secret key field.
pub fn jwk_has_private_fields(jwk: &Value) -> bool {
    find_forbidden_secret_field(jwk).is_some()
}

/// Return `true` if `jwks` recursively contains any forbidden private/secret key field.
pub fn jwks_has_private_fields(jwks: &Value) -> bool {
    find_forbidden_secret_field(jwks).is_some()
}

/// Validate a JWK `key_ops` value per RFC 7517 §4.3: must be a JSON array of unique strings
/// (no duplicates). When `require_verify` is `true`, the array must also contain `"verify"`.
pub fn valid_jwk_key_ops(ops_val: &Value, require_verify: bool) -> bool {
    let Some(ops) = ops_val.as_array() else {
        return false;
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut has_verify = false;
    for op in ops {
        let Some(s) = op.as_str() else {
            return false;
        };
        if !seen.insert(s) {
            return false;
        }
        if s == "verify" {
            has_verify = true;
        }
    }
    !require_verify || has_verify
}

/// Return `true` if `jwk` carries a canonical non-empty unpadded base64url `"pub"` field
/// decoding to an exact 2592-byte FIPS 204 ML-DSA-87 public verifying key (RFC 9964 §3).
pub fn valid_akp_ml_dsa_87_pub(jwk: &Value) -> bool {
    let Some(pub_b64) = jwk.get("pub").and_then(Value::as_str) else {
        return false;
    };
    if pub_b64.is_empty() {
        return false;
    }
    URL_SAFE_NO_PAD
        .decode(pub_b64)
        .is_ok_and(|raw| raw.len() == ML_DSA_87_PUBLIC_KEY_LEN)
}

/// Validate a static public JWKS document before storing it in SQLite.
///
/// Enforces:
/// - Canonical JSON object containing ONLY `"keys": [ ... ]` (no extra top-level wrapper fields).
/// - Recursive rejection of ALL private/secret key fields anywhere in the JSON value tree.
/// - Every entry in `"keys"` is a valid public JWK object (non-empty `"kty"`, never `"oct"`,
///   string `kid`/`use`/`alg` when present, duplicate-free string `key_ops` when present,
///   canonical 2592-byte `AKP`/`ML-DSA-87` `"pub"`, and canonical >=2048-bit non-zero-padded
///   `RSA` `"n"`/`"e"`).
pub fn validate_public_static_jwks(jwks: &Value) -> Result<(), String> {
    let Some(obj) = jwks.as_object() else {
        return Err("static_jwks must be a JSON object".into());
    };
    if let Some(field) = find_forbidden_secret_field(jwks) {
        return Err(format!(
            "static_jwks must not contain private or secret key field '{field}'"
        ));
    }
    if obj.len() != 1 || !obj.contains_key("keys") {
        return Err(
            "static_jwks must be a canonical JSON object containing only the 'keys' array".into(),
        );
    }
    let Some(keys) = obj.get("keys").and_then(Value::as_array) else {
        return Err("static_jwks 'keys' field must be an array".into());
    };
    for key in keys {
        let Some(kobj) = key.as_object() else {
            return Err("static_jwks 'keys' entries must be JSON objects".into());
        };
        let Some(kty) = kobj.get("kty").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            return Err(
                "static_jwks 'keys' entries must each include a non-empty string 'kty'".into(),
            );
        };
        if kty == "oct" {
            return Err("static_jwks must not contain symmetric 'oct' keys".into());
        }
        if let Some(kid) = kobj.get("kid")
            && !kid.is_string()
        {
            return Err("static_jwks JWK 'kid' must be a string when present".into());
        }
        if let Some(u) = kobj.get("use")
            && !u.is_string()
        {
            return Err("static_jwks JWK 'use' must be a string when present".into());
        }
        if let Some(alg) = kobj.get("alg")
            && !alg.is_string()
        {
            return Err("static_jwks JWK 'alg' must be a string when present".into());
        }
        if let Some(ops) = kobj.get("key_ops")
            && !valid_jwk_key_ops(ops, false)
        {
            return Err(
                "static_jwks JWK 'key_ops' must be an array of unique strings when present".into(),
            );
        }
        match kty {
            "AKP" => {
                if kobj.get("alg").and_then(Value::as_str) != Some(JWT_ALG_ML_DSA_87) {
                    return Err("static_jwks AKP key must specify alg='ML-DSA-87'".into());
                }
                if !valid_akp_ml_dsa_87_pub(key) {
                    return Err(
                        "static_jwks AKP key must specify a canonical 2592-byte unpadded base64url 'pub'"
                            .into(),
                    );
                }
            }
            "RSA" => {
                let Some(bits) = rsa_jwk_modulus_bits(key) else {
                    return Err(
                        "static_jwks RSA key must specify a canonical non-zero-padded base64url modulus 'n'"
                            .into(),
                    );
                };
                if bits < MIN_RSA_MODULUS_BITS {
                    return Err(format!(
                        "static_jwks RSA modulus must be at least {MIN_RSA_MODULUS_BITS} bits"
                    ));
                }
                let Some(e_b64) = kobj.get("e").and_then(Value::as_str) else {
                    return Err("static_jwks RSA key must specify base64url exponent 'e'".into());
                };
                let Ok(e_bytes) = URL_SAFE_NO_PAD.decode(e_b64) else {
                    return Err("static_jwks RSA key 'e' must be valid unpadded base64url".into());
                };
                if e_bytes.first().copied().unwrap_or(0) == 0 {
                    return Err(
                        "static_jwks RSA key 'e' must be canonical non-zero-padded Base64urlUInt"
                            .into(),
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Return the mathematical bit length of an RSA JWK's canonical unsigned big-endian modulus (`"n"`).
///
/// Per RFC 7518 §6.3.1.1 (Base64urlUInt), `"n"` MUST use the minimum-octet representation with NO
/// leading zero octets. Returns `None` if `"n"` is missing, non-string, invalid canonical unpadded
/// base64url, empty, or starts with a leading `0x00` octet.
pub fn rsa_jwk_modulus_bits(jwk: &Value) -> Option<usize> {
    let n_b64 = jwk.get("n").and_then(Value::as_str)?;
    let bytes = URL_SAFE_NO_PAD.decode(n_b64).ok()?;
    let &first = bytes.first()?;
    if first == 0 {
        return None;
    }
    let top_bits = 8 - first.leading_zeros() as usize;
    Some((bytes.len() - 1) * 8 + top_bits)
}

const MAX_STRICT_JSON_DEPTH: usize = 16;

/// Strictly deserialize a JSON payload rejecting duplicate object keys at every nesting depth.
pub fn parse_json_no_dup_keys(bytes: &[u8]) -> Result<Value, String> {
    use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct DepthSeed(usize);

    struct DepthVisitor(usize);

    impl<'de> DeserializeSeed<'de> for DepthSeed {
        type Value = Value;
        fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
            if self.0 > MAX_STRICT_JSON_DEPTH {
                return Err(de::Error::custom("JSON nesting depth exceeded"));
            }
            deserializer.deserialize_any(DepthVisitor(self.0))
        }
    }

    impl<'de> Visitor<'de> for DepthVisitor {
        type Value = Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a valid JSON value without duplicate object keys")
        }
        fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
            Ok(Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
            Ok(Value::Number(v.into()))
        }
        fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
            serde_json::Number::from_f64(v)
                .map(Value::Number)
                .ok_or_else(|| de::Error::custom("non-finite JSON number"))
        }
        fn visit_str<E>(self, v: &str) -> Result<Value, E> {
            Ok(Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> Result<Value, E> {
            Ok(Value::String(v))
        }
        fn visit_none<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_unit<E>(self) -> Result<Value, E> {
            Ok(Value::Null)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
            let mut out = Vec::new();
            while let Some(elem) = seq.next_element_seed(DepthSeed(self.0 + 1))? {
                out.push(elem);
            }
            Ok(Value::Array(out))
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(de::Error::custom(format!("duplicate JSON key '{key}'")));
                }
                let val = map.next_value_seed(DepthSeed(self.0 + 1))?;
                out.insert(key, val);
            }
            Ok(Value::Object(out))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = DepthSeed(0)
        .deserialize(&mut de)
        .map_err(|e| format!("invalid strict JSON: {e}"))?;
    de.end()
        .map_err(|_| "trailing characters after JSON value".to_string())?;
    Ok(value)
}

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
    if token.is_empty() || token.len() > MAX_JWT_BYTES || !token.is_ascii() {
        return Err("JWT missing, non-ASCII, or exceeds maximum size".into());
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
        .map_err(|_| "invalid canonical base64url JWT header")?;
    let pay_bytes = URL_SAFE_NO_PAD
        .decode(pay_b64)
        .map_err(|_| "invalid canonical base64url JWT payload")?;
    let _ = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "invalid canonical base64url JWT signature")?;
    let hdr_val = parse_json_no_dup_keys(&hdr_bytes)
        .map_err(|e| format!("invalid JSON in JWT header: {e}"))?;
    let Some(hdr_obj) = hdr_val.as_object() else {
        return Err("JWT header must be a JSON object".into());
    };
    if hdr_obj.contains_key("crit") {
        return Err("unsupported JWS 'crit' header extension".into());
    }
    if let Some(b64) = hdr_obj.get("b64")
        && b64.as_bool() != Some(true)
    {
        return Err(
            "unsupported JWS 'b64' header extension (RFC 7797 unencoded payloads are rejected)"
                .into(),
        );
    }
    if let Some(kid_val) = hdr_obj.get("kid")
        && !kid_val.is_string()
    {
        return Err("JWT header 'kid' must be a string when present".into());
    }
    let header: JwtHeader =
        serde_json::from_value(hdr_val).map_err(|_| "invalid fields in JWT header")?;
    if !jwt_alg_allowed(&header.alg, true) {
        return Err(format!(
            "unsupported or insecure JWT algorithm '{}' (allowed: ML-DSA-87; or PS384, RS384, RS256 when allow_classical_rsa is enabled)",
            header.alg
        ));
    }
    let claims = parse_json_no_dup_keys(&pay_bytes)
        .map_err(|e| format!("invalid JSON in JWT payload: {e}"))?;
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

/// Select matching public JWK(s) from a canonical JWKS document (`{ "keys": [...] }`).
///
/// Security invariants:
/// - Requires a canonical JWKS object containing ONLY `"keys": [...]` (rejects standalone JWK
///   objects and non-JWKS wrapper documents at verification time).
/// - Maps ONLY `ML-DSA-87` -> `AKP` and `PS384`/`RS384`/`RS256` -> `RSA` (zero classical ECC).
/// - Requires exact `alg` (`"ML-DSA-87"`) on `AKP` keys per RFC 9964 §3.
/// - Rejects keys whose `alg` conflicts with `alg`, whose `use` is present and != `"sig"`,
///   or whose `key_ops` is present and does not contain `"verify"`.
/// - Distinguishes absent `kid` from explicit `null` or non-string `kid` (rejecting non-string `kid`).
/// - When `kid` is `Some(req_kid)`, NEVER falls back to a key without `kid`.
/// - Enforces minimum 2048-bit RSA modulus (`MIN_RSA_MODULUS_BITS`) on `RSA` candidates.
/// - Strips all private/symmetric key components (`priv`, `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`).
/// - Enforces bounded candidate count (`<= MAX_JWKS_CANDIDATES` = 8).
pub fn select_jwks_candidates(jwks: &Value, kid: Option<&str>, alg: &str) -> Vec<Value> {
    let Some(obj) = jwks.as_object() else {
        return Vec::new();
    };
    if obj.len() != 1 || !obj.contains_key("keys") {
        return Vec::new();
    }
    let Some(keys) = obj.get("keys").and_then(Value::as_array) else {
        return Vec::new();
    };
    let list: Vec<Value> = keys.clone();
    let expected_kty = match alg {
        JWT_ALG_ML_DSA_87 => "AKP",
        "PS384" | "RS384" | "RS256" => "RSA",
        _ => return Vec::new(),
    };
    list.into_iter()
        .filter(Value::is_object)
        .filter(|k| k.get("kty").and_then(Value::as_str) == Some(expected_kty))
        .filter(|k| {
            if expected_kty == "AKP" {
                k.get("alg").and_then(Value::as_str) == Some(alg)
            } else {
                match k.get("alg") {
                    None => true,
                    Some(Value::String(a)) => a == alg,
                    Some(_) => false,
                }
            }
        })
        .filter(|k| match k.get("use") {
            None => true,
            Some(Value::String(u)) => u == "sig",
            Some(_) => false,
        })
        .filter(|k| match k.get("key_ops") {
            None => true,
            Some(ops) => valid_jwk_key_ops(ops, true),
        })
        .filter(|k| match k.get("kid") {
            None => kid.is_none(),
            Some(Value::String(k_kid)) => kid.is_none_or(|req_kid| k_kid == req_kid),
            Some(_) => false,
        })
        .filter(|k| {
            if expected_kty == "RSA" {
                rsa_jwk_modulus_bits(k).is_some_and(|bits| bits >= MIN_RSA_MODULUS_BITS)
            } else if expected_kty == "AKP" {
                valid_akp_ml_dsa_87_pub(k)
            } else {
                true
            }
        })
        .take(MAX_JWKS_CANDIDATES)
        .map(|mut k| {
            if let Some(obj) = k.as_object_mut() {
                for field in FORBIDDEN_JWKS_SECRET_FIELDS {
                    obj.remove(*field);
                }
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
    fn jwt_parser_rejects_none_ecc_dups_crit_and_validates_claims() {
        let bad = make_jwt(json!({"alg":"none"}), json!({"iss":"a","sub":"b","exp":9999999999u64}));
        assert!(parse_jwt_unverified(&bad).is_err());

        // ALL classical ECC algorithms are permanently rejected.
        for forbidden in ["EdDSA", "ES256", "ES384", "ES512", "HS256", "HS384"] {
            let tok = make_jwt(
                json!({"alg": forbidden, "kid": "k1"}),
                json!({"iss":"a","sub":"b","exp":9999999999u64}),
            );
            assert!(parse_jwt_unverified(&tok).is_err(), "{forbidden} must be rejected");
            assert!(!jwt_alg_allowed(forbidden, false));
            assert!(!jwt_alg_allowed(forbidden, true));
        }

        // Duplicate JSON keys in protected header or payload must be rejected!
        let dup_hdr = format!(
            "{}.{}.c2ln",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-87","alg":"RS256","kid":"k1"}"#),
            URL_SAFE_NO_PAD.encode(br#"{"iss":"https://a","sub":"u","exp":2000}"#)
        );
        assert!(parse_jwt_unverified(&dup_hdr).is_err());
        let dup_pay = format!(
            "{}.{}.c2ln",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-87","kid":"k1"}"#),
            URL_SAFE_NO_PAD.encode(br#"{"iss":"https://a","sub":"user","sub":"admin","exp":2000}"#)
        );
        assert!(parse_jwt_unverified(&dup_pay).is_err());

        // Unsupported `crit` header extension must be rejected!
        let crit_hdr = make_jwt(
            json!({"alg":"ML-DSA-87","kid":"k1","crit":["exp"]}),
            json!({"iss":"https://a","sub":"u","exp":2000u64}),
        );
        assert!(parse_jwt_unverified(&crit_hdr).is_err());

        let good = make_jwt(
            json!({"alg":"ML-DSA-87","kid":"k1"}),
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
        assert_eq!(parsed.header.alg, "ML-DSA-87");
        assert_eq!(parsed.header.kid.as_deref(), Some("k1"));
        assert!(jwt_alg_allowed("ML-DSA-87", false));
        assert!(!jwt_alg_allowed("PS384", false));
        assert!(!jwt_alg_allowed("RS384", false));
        assert!(!jwt_alg_allowed("RS256", false));
        assert!(jwt_alg_allowed("PS384", true));
        assert!(jwt_alg_allowed("RS384", true));
        assert!(jwt_alg_allowed("RS256", true));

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

    fn valid_akp_pub(fill: u8) -> String {
        URL_SAFE_NO_PAD.encode(vec![fill; ML_DSA_87_PUBLIC_KEY_LEN])
    }

    #[test]
    fn jwks_selection_strips_private_fields_enforces_exact_kid_and_caps_candidates() {
        assert_eq!(MAX_JWKS_BYTES, 128 * 1024);
        assert_eq!(MAX_JWKS_CANDIDATES, 8);
        let pub1 = valid_akp_pub(0x11);
        let nokid_pub = valid_akp_pub(0x22);
        let spub = valid_akp_pub(0x33);
        let mut rsa_2048 = vec![0x01u8; 256];
        rsa_2048[0] = 0x80; // Exact 2048-bit modulus (MSB set in byte 0).
        let rsa_2048_n = URL_SAFE_NO_PAD.encode(&rsa_2048);
        let jwks = json!({
            "keys": [
                {"kty": "AKP", "alg": "ML-DSA-87", "kid": "k1", "pub": pub1, "priv": "SECRET"},
                {"kty": "RSA", "kid": "k2", "n": rsa_2048_n, "e": "AQAB", "d": "D", "p": "P", "q": "Q", "dp": "DP", "dq": "DQ", "qi": "QI", "k": "SYM"},
                {"kty": "OKP", "crv": "Ed25519", "kid": "k3", "x": "edpub"},
                {"kty": "EC", "crv": "P-256", "kid": "k4", "x": "ex", "y": "ey"},
                {"kty": "AKP", "alg": "ML-DSA-87", "pub": nokid_pub}
            ]
        });
        assert!(jwk_has_private_fields(&jwks["keys"][0]));
        assert!(jwk_has_private_fields(&jwks["keys"][1]));
        assert!(!jwk_has_private_fields(&jwks["keys"][4]));
        assert!(jwks_has_private_fields(&jwks));

        // Exact kid match NEVER falls back to keyless AKP entry!
        let found = select_jwks_candidates(&jwks, Some("k1"), "ML-DSA-87");
        assert_eq!(found.len(), 1);
        assert!(found[0].get("priv").is_none());
        assert_eq!(found[0]["pub"], pub1);
        assert!(select_jwks_candidates(&jwks, Some("missing"), "ML-DSA-87").is_empty());

        // Classical ECC algorithms yield zero candidates.
        assert!(select_jwks_candidates(&jwks, Some("k3"), "EdDSA").is_empty());
        assert!(select_jwks_candidates(&jwks, Some("k4"), "ES256").is_empty());

        // RS256 / RS384 / PS384 select RSA and strip all private components.
        for alg in ["PS384", "RS384", "RS256"] {
            let rsa = select_jwks_candidates(&jwks, Some("k2"), alg);
            assert_eq!(rsa.len(), 1);
            for priv_key in FORBIDDEN_JWK_PRIVATE_FIELDS {
                assert!(rsa[0].get(priv_key).is_none(), "RSA private field {priv_key} leaked");
            }
            assert_eq!(rsa[0]["n"], rsa_2048_n);
        }

        // High-4: Standalone JWK objects (not wrapped in canonical `{ "keys": [...] }`) and
        // non-canonical wrapper documents MUST be rejected at token verification time!
        let single = json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": spub, "priv": "PRIV"});
        assert!(select_jwks_candidates(&single, None, "ML-DSA-87").is_empty());
        assert!(select_jwks_candidates(&single, None, "RS256").is_empty());
        assert!(select_jwks_candidates(&single, None, "HS256").is_empty());
        let non_canonical = json!({"keys": [single.clone()], "extra": true});
        assert!(select_jwks_candidates(&non_canonical, None, "ML-DSA-87").is_empty());
        // Canonical `{ "keys": [...] }` selects the key and strips private fields.
        let canonical = json!({"keys": [single]});
        let single_found = select_jwks_candidates(&canonical, None, "ML-DSA-87");
        assert_eq!(single_found.len(), 1);
        assert!(single_found[0].get("priv").is_none());
        assert!(select_jwks_candidates(&json!({}), None, "ML-DSA-87").is_empty());

        // Candidate cap <= 8 enforced!
        let many_keys: Vec<Value> = (0u8..20)
            .map(|i| json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_akp_pub(i)}))
            .collect();
        assert_eq!(
            select_jwks_candidates(&json!({"keys": many_keys}), None, "ML-DSA-87").len(),
            MAX_JWKS_CANDIDATES
        );

        // Low-1: Malformed AKP entries (missing `pub`, empty `pub`, wrong-length `pub`) MUST NOT
        // consume candidate slots and crowd out a valid AKP key!
        let mut crowded_keys: Vec<Value> = vec![
            json!({"kty": "AKP", "alg": "ML-DSA-87"}),
            json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": ""}),
            json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": "short"}),
            json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": 12345}),
            json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": URL_SAFE_NO_PAD.encode(vec![0x55u8; ML_DSA_87_PUBLIC_KEY_LEN - 1])}),
            json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": URL_SAFE_NO_PAD.encode(vec![0x55u8; ML_DSA_87_PUBLIC_KEY_LEN + 1])}),
            json!({"kty": "AKP", "alg": "ML-DSA-87"}),
            json!({"kty": "AKP", "alg": "ML-DSA-87"}),
            json!({"kty": "AKP", "alg": "ML-DSA-87"}),
            json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": pub1}),
        ];
        let picked = select_jwks_candidates(&json!({"keys": crowded_keys.clone()}), None, "ML-DSA-87");
        assert_eq!(picked.len(), 1, "malformed AKP entries must not crowd out valid AKP key");
        assert_eq!(picked[0]["pub"], pub1);
        crowded_keys.pop();
        assert!(select_jwks_candidates(&json!({"keys": crowded_keys}), None, "ML-DSA-87").is_empty());
    }

    #[test]
    fn m5_m6_hardening_rejects_missing_akp_alg_bad_key_ops_null_kid_b64_false_short_rsa_and_private_jwks() {
        // RFC 7797 §7: reject `b64: false` and any non-true `b64`.
        for bad_b64 in [json!(false), json!(null), json!("false"), json!(0)] {
            let tok = make_jwt(
                json!({"alg": "ML-DSA-87", "kid": "k1", "b64": bad_b64}),
                json!({"iss": "https://a", "sub": "u", "exp": 2000u64}),
            );
            assert!(parse_jwt_unverified(&tok).is_err(), "b64={bad_b64} must be rejected");
        }
        let ok_b64 = make_jwt(
            json!({"alg": "ML-DSA-87", "kid": "k1", "b64": true}),
            json!({"iss": "https://a", "sub": "u", "exp": 2000u64}),
        );
        assert!(parse_jwt_unverified(&ok_b64).is_ok());

        // Present explicit null or non-string `kid` in JWT header must be rejected (distinguished from absent).
        for bad_kid in [json!(null), json!(123), json!(true), json!(["k1"])] {
            let tok = make_jwt(
                json!({"alg": "ML-DSA-87", "kid": bad_kid}),
                json!({"iss": "https://a", "sub": "u", "exp": 2000u64}),
            );
            assert!(parse_jwt_unverified(&tok).is_err(), "header kid={bad_kid} must be rejected");
        }
        let absent_kid = make_jwt(
            json!({"alg": "ML-DSA-87"}),
            json!({"iss": "https://a", "sub": "u", "exp": 2000u64}),
        );
        assert!(parse_jwt_unverified(&absent_kid).unwrap().header.kid.is_none());

        // RFC 9964 §3: AKP candidate MUST specify exact `"alg": "ML-DSA-87"`.
        let valid_pub = valid_akp_pub(0x77);
        let akp_no_alg = json!({"keys": [{"kty": "AKP", "kid": "k1", "pub": valid_pub}]});
        assert!(select_jwks_candidates(&akp_no_alg, Some("k1"), "ML-DSA-87").is_empty());
        assert!(select_jwks_candidates(&akp_no_alg, None, "ML-DSA-87").is_empty());
        let akp_wrong_alg = json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-65", "kid": "k1", "pub": valid_pub}]});
        assert!(select_jwks_candidates(&akp_wrong_alg, Some("k1"), "ML-DSA-87").is_empty());

        // `key_ops`: when present, must be array of UNIQUE strings containing `"verify"` (RFC 7517 §4.3).
        for bad_ops in [
            json!([]),
            json!(["sign"]),
            json!(["encrypt", "wrapKey"]),
            json!("verify"),
            json!(null),
            json!(["verify", 42]),
            json!(["verify", "verify"]),
            json!(["verify", "sign", "sign"]),
        ] {
            let jwks = json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub, "key_ops": bad_ops}]});
            assert!(
                select_jwks_candidates(&jwks, None, "ML-DSA-87").is_empty(),
                "key_ops={bad_ops} must be rejected"
            );
        }
        let ok_ops = json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub, "key_ops": ["verify"]}]});
        assert_eq!(select_jwks_candidates(&ok_ops, None, "ML-DSA-87").len(), 1);

        // Present explicit null or non-string `kid` on JWK must be rejected even when JWT omits `kid`.
        for bad_kid in [json!(null), json!(99), json!({})] {
            let jwks = json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub, "kid": bad_kid}]});
            assert!(
                select_jwks_candidates(&jwks, None, "ML-DSA-87").is_empty(),
                "JWK kid={bad_kid} must be rejected"
            );
        }

        // RSA modulus minimum 2048 bits AND RFC 7518 §6.3.1.1 rejection of ANY leading zero octet.
        let mut n_1024 = vec![0x01u8; 128];
        n_1024[0] = 0x80;
        let mut n_2047 = vec![0xffu8; 256];
        n_2047[0] = 0x7f; // 2047 bits!
        let mut n_2047_padded = vec![0x00u8; 257];
        n_2047_padded[1] = 0x7f; // Leading zero byte + 2047 bits!
        let mut n_2048_padded = vec![0x00u8; 257];
        n_2048_padded[1] = 0x80; // Leading zero byte + 2048 bits — noncanonical per RFC 7518 §6.3.1.1!
        let mut n_2048 = vec![0x00u8; 256];
        n_2048[0] = 0x80; // Exact 2048 bits!
        let mut n_3072 = vec![0x01u8; 384];
        n_3072[0] = 0x80; // 3072 bits!

        assert_eq!(rsa_jwk_modulus_bits(&json!({"n": URL_SAFE_NO_PAD.encode(&n_1024)})), Some(1024));
        assert_eq!(rsa_jwk_modulus_bits(&json!({"n": URL_SAFE_NO_PAD.encode(&n_2047)})), Some(2047));
        assert_eq!(rsa_jwk_modulus_bits(&json!({"n": URL_SAFE_NO_PAD.encode(&n_2047_padded)})), None);
        assert_eq!(rsa_jwk_modulus_bits(&json!({"n": URL_SAFE_NO_PAD.encode(&n_2048_padded)})), None);
        assert_eq!(rsa_jwk_modulus_bits(&json!({"n": URL_SAFE_NO_PAD.encode(&n_2048)})), Some(2048));
        assert_eq!(rsa_jwk_modulus_bits(&json!({"n": URL_SAFE_NO_PAD.encode(&n_3072)})), Some(3072));

        for weak_or_noncanonical in [&n_1024, &n_2047, &n_2047_padded, &n_2048_padded] {
            let jwks = json!({"keys": [{"kty": "RSA", "kid": "r", "n": URL_SAFE_NO_PAD.encode(weak_or_noncanonical), "e": "AQAB"}]});
            assert!(select_jwks_candidates(&jwks, Some("r"), "RS256").is_empty());
            assert!(select_jwks_candidates(&jwks, Some("r"), "PS384").is_empty());
            assert!(validate_public_static_jwks(&jwks).is_err());
        }
        for strong in [&n_2048, &n_3072] {
            let jwks = json!({"keys": [{"kty": "RSA", "kid": "r", "n": URL_SAFE_NO_PAD.encode(strong), "e": "AQAB", "key_ops": ["verify"]}]});
            assert_eq!(select_jwks_candidates(&jwks, Some("r"), "RS256").len(), 1);
            assert_eq!(select_jwks_candidates(&jwks, Some("r"), "PS384").len(), 1);
            assert!(validate_public_static_jwks(&jwks).is_ok());
        }

        // Static JWKS validation requires canonical `{"keys":[...]}` ONLY and recursively rejects ALL
        // private/secret key fields anywhere in the JSON value tree (M6).
        for field in FORBIDDEN_JWKS_SECRET_FIELDS {
            let mut key = json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub});
            key[*field] = json!("secret");
            assert!(jwk_has_private_fields(&key), "missing private check for {field}");
            assert!(validate_public_static_jwks(&key).is_err(), "standalone JWK with {field} must fail");
            assert!(
                validate_public_static_jwks(&json!({"keys": [key]})).is_err(),
                "JWKS entry with {field} must fail"
            );
            // Nested inside an object/array in a JWK entry must also fail!
            let nested = json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub, "ext": [{"nested": { *field: "secret" }}]}]});
            assert!(
                validate_public_static_jwks(&nested).is_err(),
                "deeply nested secret field {field} must fail"
            );
        }
        // OS SA private-key export wrapper (containing `private_jwk` & `kem_seed_b64`) MUST be rejected!
        let sa_export = json!({
            "sa_id": "sa:acme:bot",
            "sa_email": "bot@acme.sa.os",
            "kid": "k1",
            "public_jwk": {"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub},
            "private_jwk": {"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub, "priv": "SECRET"},
            "kem_seed_b64": "SECRET_KEM_SEED"
        });
        assert!(validate_public_static_jwks(&sa_export).is_err());
        // Extra top-level wrapper fields alongside `keys` MUST be rejected!
        assert!(validate_public_static_jwks(&json!({
            "keys": [{"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub}],
            "extra_wrapper": true
        })).is_err());
        // Standalone JWK without `keys` wrapper MUST be rejected!
        assert!(validate_public_static_jwks(&json!({"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub})).is_err());
        // Duplicate `key_ops` rejected at upload time too!
        assert!(validate_public_static_jwks(&json!({
            "keys": [{"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub, "key_ops": ["verify", "verify"]}]
        })).is_err());
        assert!(validate_public_static_jwks(&json!({"keys": [{"kty": "AKP", "alg": "ML-DSA-87", "pub": valid_pub}]})).is_ok());
        assert!(validate_public_static_jwks(&json!({"keys": []})).is_ok());
        assert!(validate_public_static_jwks(&json!({})).is_err());
        assert!(validate_public_static_jwks(&json!("not-an-object")).is_err());
        assert!(validate_public_static_jwks(&json!({"keys": "not-an-array"})).is_err());
        assert!(validate_public_static_jwks(&json!({"keys": [123]})).is_err());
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

        let non_obj_pay = make_jwt(json!({"alg": "ML-DSA-87"}), json!([1, 2, 3]));
        assert!(parse_jwt_unverified(&non_obj_pay).is_err());

        let hs256 = make_jwt(
            json!({"alg": "HS256"}),
            json!({"iss": "https://a", "sub": "u", "exp": 2000u64}),
        );
        assert!(parse_jwt_unverified(&hs256).is_err());

        for alg in ["ML-DSA-87", "PS384", "RS384", "RS256"] {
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
