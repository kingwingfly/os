//! Remote Varlink Cloud IAM RBAC Authority (`POST /api/varlink/authorize`) and
//! deterministic OpenAPI 3.1.0 projection (`GET /api/varlink/openapi`) for Phase 6 (#137).
//!
//! Security invariants:
//! - Authenticates RFC 9964 `ML-DSA-87` compact Service Account JWTs against the primary
//!   `OsAuthority` `service_accounts` / `service_account_keys` tables (rejecting tampered,
//!   expired, premature, wrong-audience, unknown-kid, or revoked keys with HTTP `401`).
//! - Fails closed (`403 org.varlink.service.PermissionDenied`) on any unknown Varlink method,
//!   disabled Service Account, cross-org request, JWT scope/target mismatch, missing org
//!   IAM grant, or explicit IAM Deny policy (Explicit Deny ALWAYS overrides Allow).
//! - Records every allow/deny authorization decision in the append-only `iam_audit_events` log.

use crate::{
    auth,
    db::{Db, text, transact},
    iam::{
        all_org_bindings, list_custom_roles, list_deny_policies, list_org_tag_bindings,
        org_policy_epoch,
    },
    identity::{
        get_service_account_by_id, insert_jti_bounded, jti_exists_in_domain,
        prune_expired_jti_bounded, record_audit, validate_jwt_bounded_lifetime,
    },
};
use futures_util::StreamExt;
use os_cloud_iam::{
    iam::valid_resource_id_for_org,
    identity::{
        JWT_ALG_ML_DSA_87, SA_TOKEN_MAX_TTL_SECS, parse_jwt_unverified, valid_akp_ml_dsa_87_pub,
        validate_jwt_claims,
    },
};
use os_varlink::{
    ERR_INTERFACE_NOT_FOUND, ERR_INVALID_PARAMETER, ERR_PERMISSION_DENIED, RemoteAuthContext,
    RemoteAuthEnvelope, SaKeyEntry, all_builtin_interfaces, authorize_remote,
    framing::{MAX_BEARER_JWT_BYTES, REMOTE_AUTH_PARAM_KEY},
    generate_openapi_3_1, lookup_method_policy, parse_builtin_interface, verify_jws_ml_dsa_87,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use worker::*;

/// Maximum request body size accepted by `POST /api/varlink/authorize` (64 KiB).
pub const MAX_AUTHORIZE_BODY_BYTES: usize = 64 * 1024;

/// Request payload for `POST /api/varlink/authorize`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct AuthorizeRequest {
    /// RFC 9964 `ML-DSA-87` compact Service Account JWT (optional when supplied via
    /// `Authorization: Bearer <jwt>` header).
    #[serde(default)]
    pub bearer_jwt: Option<String>,
    /// Target organization ID (`org:<slug>`).
    #[serde(default)]
    pub org_id: String,
    /// Fully-qualified Varlink method name (e.g. `io.systemd.Boot.GetStatus`).
    #[serde(default)]
    pub method: String,
    /// Optional explicit target identifier (e.g. unit/user/volume/entry/extension name).
    #[serde(default)]
    pub target: Option<String>,
    /// Optional full Varlink call parameters JSON object.
    #[serde(default)]
    pub parameters: Option<Value>,
    /// Optional target host identifier.
    #[serde(default, alias = "target_host")]
    pub host: Option<String>,
    /// Optional finer-grained Cloud IAM resource ID within `org_id` (defaults to `org_id`).
    #[serde(default)]
    pub resource_id: Option<String>,
}

#[derive(Deserialize)]
struct SaKeyAuthRow {
    kid: String,
    sa_id: String,
    org_id: String,
    algorithm: String,
    public_jwk: String,
    expires_at: Option<u64>,
    revoked: u8,
}

#[derive(Deserialize)]
struct OrgRow {
    id: String,
    slug: String,
}

fn denied_body(reason: impl Into<String>) -> Value {
    let reason = reason.into();
    json!({
        "allowed": false,
        "error": ERR_PERMISSION_DENIED,
        "parameters": { "reason": reason },
        "reason": reason,
    })
}

fn invalid_param_body(param: &str, reason: impl Into<String>) -> Value {
    let reason = reason.into();
    json!({
        "allowed": false,
        "error": ERR_INVALID_PARAMETER,
        "parameters": { "parameter": param },
        "reason": reason,
    })
}

fn parse_bearer_header(header_val: Option<&str>) -> std::result::Result<Option<&str>, &'static str> {
    let Some(raw) = header_val else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let Some((scheme, token)) = trimmed.split_once(' ') else {
        return Err("malformed Authorization header (expected 'Bearer <jwt>')");
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err("unsupported Authorization scheme (expected 'Bearer')");
    }
    let token = token.trim();
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace() || b == 0) {
        return Err("invalid bearer token in Authorization header");
    }
    Ok(Some(token))
}

/// Pure deterministic OpenAPI 3.1.0 document generator for `/api/varlink/openapi`.
pub fn openapi_document(interface_filter: Option<&str>) -> std::result::Result<Value, (u16, Value)> {
    if let Some(iface_name) = interface_filter.filter(|s| !s.trim().is_empty()) {
        let iface = parse_builtin_interface(iface_name).ok_or_else(|| {
            (
                404,
                json!({
                    "error": ERR_INTERFACE_NOT_FOUND,
                    "parameters": { "interface": iface_name },
                }),
            )
        })?;
        return Ok(generate_openapi_3_1(&[&iface], "OS Varlink API", "1.0.0"));
    }
    let all = all_builtin_interfaces();
    let refs: Vec<&_> = all.iter().collect();
    Ok(generate_openapi_3_1(&refs, "OS Varlink API", "1.0.0"))
}

/// Edge handler for `GET /api/varlink/openapi` (stateless, no Durable Object round-trip).
pub fn handle_openapi(req: &Request) -> Result<Response> {
    if !matches!(req.method(), Method::Get | Method::Head) {
        return Ok(Response::from_json(&json!({
            "error": "Method not allowed; use GET /api/varlink/openapi",
        }))?
        .with_status(405));
    }
    let url = req.url()?;
    let iface_filter = url
        .query_pairs()
        .find(|(k, _)| k == "interface")
        .map(|(_, v)| v.into_owned());
    match openapi_document(iface_filter.as_deref()) {
        Ok(doc) => {
            if req.method() == Method::Head {
                let headers = Headers::new();
                headers.set("Content-Type", "application/json")?;
                Ok(Response::empty()?.with_status(200).with_headers(headers))
            } else {
                Ok(Response::from_json(&doc)?.with_status(200))
            }
        }
        Err((status, body)) => Ok(Response::from_json(&body)?.with_status(status)),
    }
}

/// Core synchronous remote Varlink IAM RBAC evaluator operating on the primary `OsAuthority` DB.
///
/// Returns `(http_status, response_json, should_commit_audit)`.
pub fn evaluate_varlink_authorize(
    db: &mut Db,
    req: &AuthorizeRequest,
    auth_header: Option<&str>,
    expected_audience: &str,
    now_sec: u64,
) -> (u16, Value, bool) {
    // 1. Extract & verify bearer JWT presence (401 on missing / conflicting credentials).
    let header_jwt = match parse_bearer_header(auth_header) {
        Ok(tok) => tok,
        Err(msg) => return (401, denied_body(msg), false),
    };
    let body_jwt = req
        .bearer_jwt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let bearer_jwt = match (header_jwt, body_jwt) {
        (Some(h), Some(b)) if h != b => {
            return (
                401,
                denied_body("conflicting bearer_jwt in request body and Authorization header"),
                false,
            );
        }
        (Some(h), _) => h,
        (None, Some(b)) => b,
        (None, None) => {
            return (
                401,
                denied_body("missing bearer_jwt (provide body.bearer_jwt or Authorization: Bearer)"),
                false,
            );
        }
    };
    if bearer_jwt.len() > MAX_BEARER_JWT_BYTES
        || !bearer_jwt.is_ascii()
        || bearer_jwt
            .bytes()
            .any(|b| b == 0 || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return (401, denied_body("malformed bearer_jwt"), false);
    }

    // 2. Cryptographically authenticate RFC 9964 ML-DSA-87 SA JWT BEFORE authorization checks
    //    so invalid, expired, wrong-audience, unknown-kid, revoked, or tampered JWTs always 401.
    let parsed = match parse_jwt_unverified(bearer_jwt) {
        Ok(p) => p,
        Err(e) => return (401, denied_body(format!("invalid JWT: {e}")), false),
    };
    if parsed.header.alg != JWT_ALG_ML_DSA_87 {
        return (
            401,
            denied_body(format!(
                "unsupported JWT alg '{}': remote Varlink requires '{JWT_ALG_ML_DSA_87}'",
                parsed.header.alg
            )),
            false,
        );
    }
    if let Some(typ) = parsed.header.typ.as_deref()
        && !typ.eq_ignore_ascii_case("JWT")
        && !typ.eq_ignore_ascii_case("varlink+jwt")
    {
        return (
            401,
            denied_body(format!(
                "unsupported JWT typ '{typ}': expected 'JWT' or 'varlink+jwt'"
            )),
            false,
        );
    }
    let Some(kid) = parsed
        .header
        .kid
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 128)
    else {
        return (401, denied_body("JWT header missing 'kid'"), false);
    };
    if expected_audience.trim().is_empty() {
        return (
            503,
            denied_body("Varlink JWT audience is not configured"),
            false,
        );
    }
    let validated = match validate_jwt_claims(
        &parsed.claims,
        None,
        Some(expected_audience),
        None,
        now_sec,
    ) {
        Ok(c) => c,
        Err(e) => {
            return (
                401,
                denied_body(format!("JWT claim validation failed: {e}")),
                false,
            );
        }
    };
    if let Err(msg) = validate_jwt_bounded_lifetime(&validated, SA_TOKEN_MAX_TTL_SECS, now_sec) {
        return (401, denied_body(msg), false);
    }
    let Some(jti) = validated
        .jti
        .as_deref()
        .filter(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c == '\0' || c.is_control()))
    else {
        return (
            401,
            denied_body("Varlink JWT requires a non-empty 'jti' claim"),
            false,
        );
    };
    if validated.iss != validated.sub {
        return (
            401,
            denied_body("self-signed Service Account JWT requires iss == sub"),
            false,
        );
    }

    let Some(key_row) = db
        .rows::<SaKeyAuthRow>(
            "SELECT kid, sa_id, org_id, algorithm, public_jwk, expires_at, revoked \
             FROM service_account_keys WHERE kid = ?",
            vec![text(kid)],
        )
        .pop()
    else {
        return (401, denied_body("unknown Service Account key"), false);
    };
    if key_row.algorithm != JWT_ALG_ML_DSA_87 {
        return (
            401,
            denied_body("Service Account key is not ML-DSA-87"),
            false,
        );
    }
    if key_row.revoked != 0 {
        return (
            401,
            denied_body("Service Account key has been revoked"),
            false,
        );
    }
    if key_row.expires_at.is_some_and(|exp| now_sec >= exp) {
        return (
            401,
            denied_body("Service Account key has expired"),
            false,
        );
    }
    let Ok(public_jwk) = serde_json::from_str::<Value>(&key_row.public_jwk) else {
        return (
            401,
            denied_body("registered Service Account public_jwk is malformed"),
            false,
        );
    };
    if !valid_akp_ml_dsa_87_pub(&public_jwk) {
        return (
            401,
            denied_body("registered Service Account key is not a valid ML-DSA-87 AKP JWK"),
            false,
        );
    }
    let Some(pub_b64) = public_jwk.get("pub").and_then(Value::as_str) else {
        return (
            401,
            denied_body("registered Service Account public_jwk missing 'pub'"),
            false,
        );
    };
    let Some(sa) = get_service_account_by_id(db, &key_row.sa_id) else {
        return (401, denied_body("Service Account not found"), false);
    };
    if sa.org_id != key_row.org_id {
        return (
            401,
            denied_body("Service Account key organization mismatch"),
            false,
        );
    }
    if validated.sub != sa.email && validated.sub != sa.id && validated.sub != sa.principal {
        return (
            401,
            denied_body("JWT 'sub' does not match Service Account key owner"),
            false,
        );
    }
    if !verify_jws_ml_dsa_87(pub_b64, &parsed.signing_input, &parsed.signature_b64) {
        return (401, denied_body("invalid ML-DSA-87 JWT signature"), false);
    }

    // 2b. H2 + M9: Cross-endpoint & per-call JTI replay isolation with bounded pruning.
    //     Reject any JTI already consumed at `/api/cloud/auth/sa-token` (401) or already
    //     authorized at `/api/varlink/authorize` (403 PermissionDenied).
    prune_expired_jti_bounded(db, now_sec);
    let sa_trust_domain = format!("sa-key:{}", sa.org_id);
    if jti_exists_in_domain(db, &sa_trust_domain, &validated.iss, jti) {
        record_audit(
            db,
            &sa.org_id,
            sa.posix_uid,
            &sa.principal,
            "varlink.authorize",
            &sa.id,
            "deny",
            "reason=replayed_sa_token_jti",
        );
        return (
            401,
            denied_body("JWT assertion jti was already consumed at /api/cloud/auth/sa-token"),
            true,
        );
    }
    let varlink_trust_domain = format!("varlink:{}", sa.org_id);
    if jti_exists_in_domain(db, &varlink_trust_domain, &validated.iss, jti) {
        record_audit(
            db,
            &sa.org_id,
            sa.posix_uid,
            &sa.principal,
            "varlink.authorize",
            &sa.id,
            "deny",
            "reason=replayed_varlink_jti",
        );
        return (
            403,
            denied_body("Replayed Varlink JWT assertion (jti already consumed)"),
            true,
        );
    }

    // 3. Authenticated SA: enforce disabled state (403) and validate request shape.
    if sa.disabled {
        record_audit(
            db,
            &sa.org_id,
            sa.posix_uid,
            &sa.principal,
            "varlink.authorize",
            &sa.id,
            "deny",
            "reason=service_account_disabled",
        );
        return (403, denied_body("Service Account is disabled"), true);
    }

    let method = req.method.trim();
    if method.is_empty() {
        return (400, invalid_param_body("method", "missing required 'method'"), false);
    }
    let org_id = req.org_id.trim();
    let Some(org_slug) = org_id.strip_prefix("org:") else {
        return (
            400,
            invalid_param_body("org_id", "invalid org_id (expected 'org:<slug>')"),
            false,
        );
    };
    if !valid_resource_id_for_org(org_slug, org_id) {
        return (
            400,
            invalid_param_body("org_id", "invalid org_id format"),
            false,
        );
    }

    // 4. Fail-closed Varlink method policy lookup.
    let Some(policy) = lookup_method_policy(method) else {
        let reason = format!("unknown Varlink method '{method}' rejected (fail-closed)");
        record_audit(
            db,
            &sa.org_id,
            sa.posix_uid,
            &sa.principal,
            "varlink.authorize",
            org_id,
            "deny",
            &format!("method={method} reason=unknown_method"),
        );
        return (403, denied_body(reason), true);
    };

    // 5. Verify target org exists in SQLite and resolve resource_id within that org.
    let Some(org_row) = db
        .rows::<OrgRow>(
            "SELECT id, slug FROM orgs WHERE id = ?",
            vec![text(org_id)],
        )
        .pop()
    else {
        record_audit(
            db,
            &sa.org_id,
            sa.posix_uid,
            &sa.principal,
            "varlink.authorize",
            org_id,
            "deny",
            &format!("method={method} reason=org_not_found"),
        );
        return (
            403,
            denied_body(format!("organization '{org_id}' not found or access denied")),
            true,
        );
    };
    let effective_resource_id = req
        .resource_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&org_row.id);
    if !valid_resource_id_for_org(&org_row.slug, effective_resource_id) {
        record_audit(
            db,
            &sa.org_id,
            sa.posix_uid,
            &sa.principal,
            "varlink.authorize",
            effective_resource_id,
            "deny",
            &format!("method={method} reason=resource_org_mismatch"),
        );
        return (
            403,
            denied_body("resource_id does not belong to target organization"),
            true,
        );
    }

    // 6. Assemble sanitized Varlink parameters JSON object from `parameters` + `target`.
    //    B1 invariant: when `req.parameters` is explicitly provided (`Some(_)`), NEVER synthesize
    //    `params[param_name] = req.target` — authorized parameters MUST NOT diverge from the
    //    parameters actually dispatched to local `varlinkd`.
    let has_explicit_parameters = req.parameters.is_some();
    let mut params = match &req.parameters {
        Some(Value::Object(map)) => Value::Object(map.clone()),
        Some(_) => {
            return (
                400,
                invalid_param_body("parameters", "parameters must be a JSON object"),
                false,
            );
        }
        None => json!({}),
    };
    if let Some(obj) = params.as_object_mut() {
        obj.remove(REMOTE_AUTH_PARAM_KEY);
        if let Some(target_str) = req.target.as_deref().filter(|s| !s.is_empty())
            && let Some(param_name) = policy.remote.target_param
        {
            match obj.get(param_name) {
                Some(Value::String(existing)) if existing == target_str => {}
                Some(Value::String(existing)) => {
                    return (
                        400,
                        invalid_param_body(
                            param_name,
                            format!(
                                "conflicting target '{target_str}' vs parameters.{param_name} '{existing}'"
                            ),
                        ),
                        false,
                    );
                }
                None | Some(Value::Null) if !has_explicit_parameters => {
                    obj.insert(param_name.to_owned(), Value::String(target_str.to_owned()));
                }
                None | Some(Value::Null) => {
                    return (
                        400,
                        invalid_param_body(
                            param_name,
                            format!(
                                "target '{target_str}' supplied while parameters.{param_name} is missing or null"
                            ),
                        ),
                        false,
                    );
                }
                Some(_) => {
                    return (
                        400,
                        invalid_param_body(
                            param_name,
                            format!(
                                "parameters.{param_name} must be a string matching target '{target_str}'"
                            ),
                        ),
                        false,
                    );
                }
            }
        }
    }

    let host_opt = req
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    // 7. Evaluate full remote Varlink authorization (cross-org isolation, target validation,
    //    JWT scope/target allowlists, and `os_cloud_iam::iam::evaluate_iam` org RBAC + Deny).
    let mut keys = BTreeMap::new();
    keys.insert(
        key_row.kid.clone(),
        SaKeyEntry {
            kid: key_row.kid,
            sa_id: sa.id.clone(),
            sa_email: sa.email.clone(),
            principal: sa.principal.clone(),
            org_id: sa.org_id.clone(),
            ml_dsa_87_pub_b64: pub_b64.to_owned(),
            extra_principals: Vec::new(),
            revoked: false,
            expires_at: key_row.expires_at,
            sa_disabled: false,
        },
    );

    let bindings = all_org_bindings(db, &org_row.id);
    let deny_policies = list_deny_policies(db, &org_row.id);
    let custom_roles = list_custom_roles(db, &org_row.id);
    let tag_bindings = list_org_tag_bindings(db, &org_row.id);
    let policy_epoch = org_policy_epoch(db, &org_row.id);

    let envelope = RemoteAuthEnvelope {
        bearer_jwt: bearer_jwt.to_owned(),
        org_id: Some(org_row.id.clone()),
        target_host: host_opt.map(str::to_owned),
    };
    let auth_ctx = RemoteAuthContext {
        envelope: &envelope,
        expected_audience,
        expected_issuer: None,
        resource_id: effective_resource_id,
        host_org_id: &org_row.id,
        host_id: host_opt,
        resource_kind: None,
        now_sec,
        policy_epoch,
        key_lookup: &keys,
        bindings: &bindings,
        deny_policies: &deny_policies,
        custom_roles: &custom_roles,
        tag_bindings: &tag_bindings,
    };

    match authorize_remote(&auth_ctx, method, &params) {
        Ok(verified) => {
            if !insert_jti_bounded(
                db,
                &varlink_trust_domain,
                &validated.iss,
                jti,
                validated.exp,
                now_sec,
            ) {
                record_audit(
                    db,
                    &sa.org_id,
                    sa.posix_uid,
                    &sa.principal,
                    "varlink.authorize",
                    effective_resource_id,
                    "deny",
                    &format!("method={method} reason=replayed_varlink_jti"),
                );
                return (
                    403,
                    denied_body("Replayed Varlink JWT assertion (jti already consumed)"),
                    true,
                );
            }
            let effective_target = verified
                .target
                .value
                .clone()
                .or_else(|| req.target.as_deref().filter(|s| !s.is_empty()).map(str::to_owned));
            record_audit(
                db,
                &verified.org_id,
                sa.posix_uid,
                &verified.principal,
                "varlink.authorize",
                effective_resource_id,
                "allow",
                &format!(
                    "method={} perm={} target={} host={}",
                    method,
                    verified.permission,
                    effective_target.as_deref().unwrap_or("-"),
                    host_opt.unwrap_or("-"),
                ),
            );
            (
                200,
                json!({
                    "allowed": true,
                    "principal": verified.principal,
                    "sa_id": verified.sa_id,
                    "sa_email": verified.sa_email,
                    "org_id": verified.org_id,
                    "resource_id": effective_resource_id,
                    "method": method,
                    "permission": verified.permission,
                    "target": effective_target,
                    "target_kind": verified.target.kind.as_str(),
                    "host": host_opt,
                    "mutating": policy.mutating,
                    "policy_epoch": policy_epoch,
                }),
                true,
            )
        }
        Err(err) => {
            if err.error == ERR_INVALID_PARAMETER {
                let param = err
                    .parameters
                    .get("parameter")
                    .and_then(Value::as_str)
                    .unwrap_or("parameters");
                return (
                    400,
                    invalid_param_body(param, format!("invalid parameter '{param}'")),
                    false,
                );
            }
            let reason = err
                .parameters
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("permission denied")
                .to_owned();
            record_audit(
                db,
                &sa.org_id,
                sa.posix_uid,
                &sa.principal,
                "varlink.authorize",
                effective_resource_id,
                "deny",
                &format!("method={method} perm={} reason={reason}", policy.remote.permission),
            );
            (403, denied_body(reason), true)
        }
    }
}

fn resolve_expected_audience_from_values(
    varlink_aud: Option<&str>,
    sa_aud: Option<&str>,
    request_origin: Option<&str>,
) -> std::result::Result<String, &'static str> {
    let varlink = varlink_aud.map(str::trim).filter(|v| !v.is_empty());
    let sa = sa_aud.map(str::trim).filter(|v| !v.is_empty());
    let origin = request_origin.map(str::trim).filter(|v| !v.is_empty());

    if let Some(va) = varlink {
        if sa.is_some_and(|s| s == va) {
            return Err("VARLINK_JWT_AUDIENCE must be distinct from SA_TOKEN_AUDIENCE");
        }
        return Ok(va.to_owned());
    }
    if let Some(s) = sa {
        return Ok(s.to_owned());
    }
    if let Some(o) = origin {
        return Ok(o.to_owned());
    }
    Err("Varlink JWT audience is not configured")
}

fn resolve_expected_audience(env: &Env, req: &Request) -> std::result::Result<String, &'static str> {
    let varlink_aud = env.var("VARLINK_JWT_AUDIENCE").ok().map(|v| v.to_string());
    let sa_aud = env.var("SA_TOKEN_AUDIENCE").ok().map(|v| v.to_string());
    let origin = req
        .url()
        .ok()
        .and_then(|u| crate::auth::effective_request_origin(req, &u).ok())
        .map(|(o, _)| o);
    resolve_expected_audience_from_values(
        varlink_aud.as_deref(),
        sa_aud.as_deref(),
        origin.as_deref(),
    )
}

/// Primary `OsAuthority` Durable Object handler for `POST /api/varlink/authorize`.
pub async fn handle_authorize(req: &mut Request, env: &Env, state: &State) -> Result<Response> {
    if req.method() != Method::Post {
        return Ok(Response::from_json(&json!({
            "allowed": false,
            "error": "Method not allowed; use POST /api/varlink/authorize",
        }))?
        .with_status(405));
    }
    if req
        .headers()
        .get("Content-Length")?
        .and_then(|v| v.parse::<usize>().ok())
        .is_some_and(|len| len > MAX_AUTHORIZE_BODY_BYTES)
    {
        return Ok(Response::from_json(&invalid_param_body(
            "body",
            "request body exceeds maximum size",
        ))?
        .with_status(413));
    }

    let mut body_bytes = Vec::new();
    let mut stream = req.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > MAX_AUTHORIZE_BODY_BYTES.saturating_sub(body_bytes.len()) {
            return Ok(Response::from_json(&invalid_param_body(
                "body",
                "request body exceeds maximum size",
            ))?
            .with_status(413));
        }
        body_bytes.extend_from_slice(&chunk);
    }

    let auth_req: AuthorizeRequest = match serde_json::from_slice(&body_bytes) {
        Ok(parsed) => parsed,
        Err(e) => {
            return Ok(Response::from_json(&invalid_param_body(
                "body",
                format!("invalid JSON body: {e}"),
            ))?
            .with_status(400));
        }
    };
    let auth_header = req.headers().get("Authorization")?;
    let expected_audience = match resolve_expected_audience(env, req) {
        Ok(aud) => aud,
        Err(msg) => {
            return Ok(Response::from_json(&denied_body(msg))?.with_status(503));
        }
    };
    let now_sec = auth::now();

    let (status, body) = transact(state, move |db| {
        let (status, body, commit) = evaluate_varlink_authorize(
            db,
            &auth_req,
            auth_header.as_deref(),
            &expected_audience,
            now_sec,
        );
        ((status, body), commit)
    })?;
    Ok(Response::from_json(&body)?.with_status(status))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use os_cloud_iam::iam::{
        PERM_VARLINK_BOOT_FACTORY_RESET, PERM_VARLINK_BOOT_READ, PERM_VARLINK_MANAGER_MANAGE,
        ROLE_CLUSTER_OPERATOR, ROLE_OWNER, ROLE_SYSROOT_READER,
    };

    const TEST_AUD: &str = "http://localhost";

    struct TestSaFixture {
        kid: String,
        seed: [u8; 32],
        sa_email: String,
        principal: String,
    }

    fn mint_sa(
        db: &mut Db,
        org_slug: &str,
        sa_slug: &str,
        posix_uid: u32,
        seed_byte: u8,
        role: Option<&str>,
    ) -> TestSaFixture {
        let org_id = format!("org:{org_slug}");
        db.run(
            "INSERT OR IGNORE INTO orgs(id, slug, display_name, created_at) VALUES(?, ?, ?, 1)",
            vec![text(&org_id), text(org_slug), text(org_slug)],
        );
        let sa_id = format!("sa:{org_slug}:{sa_slug}");
        let sa_email = format!("{sa_slug}@{org_slug}.sa.os");
        let principal = format!("serviceAccount:{org_slug}:{sa_slug}");
        db.run(
            "INSERT INTO service_accounts(id, org_id, slug, display_name, posix_uid, disabled, created_by, created_at) \
             VALUES(?, ?, ?, ?, ?, 0, 0, 1)",
            vec![
                text(&sa_id),
                text(&org_id),
                text(sa_slug),
                text(sa_slug),
                crate::db::int(posix_uid),
            ],
        );

        let seed = [seed_byte; 32];
        let pub_b64 = URL_SAFE_NO_PAD.encode(pqc_auth::ml_dsa_87_public_from_seed(&seed));
        let kid = format!("kid-{org_slug}-{sa_slug}-{seed_byte}");
        let jwk = json!({
            "kty": "AKP",
            "alg": "ML-DSA-87",
            "kid": kid,
            "pub": pub_b64,
        });
        db.run(
            "INSERT INTO service_account_keys(kid, sa_id, org_id, algorithm, public_jwk, created_by, created_at, expires_at, revoked) \
             VALUES(?, ?, ?, 'ML-DSA-87', ?, 0, 1, NULL, 0)",
            vec![text(&kid), text(&sa_id), text(&org_id), text(&jwk.to_string())],
        );
        if let Some(role_id) = role {
            let bind_id = format!("bnd-{org_slug}-{sa_slug}-{seed_byte}");
            db.run(
                "INSERT INTO iam_bindings(id, org_id, resource_id, role, principal, condition_json, created_by, created_at) \
                 VALUES(?, ?, ?, ?, ?, NULL, 0, 1)",
                vec![
                    text(&bind_id),
                    text(&org_id),
                    text(&org_id),
                    text(role_id),
                    text(&principal),
                ],
            );
        }

        TestSaFixture {
            kid,
            seed,
            sa_email,
            principal,
        }
    }

    fn sign_jwt(sa: &TestSaFixture, extra_claims: Value, iat: u64, exp: u64, aud: &str) -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_JTI: AtomicU64 = AtomicU64::new(1);
        let seq = NEXT_JTI.fetch_add(1, Ordering::Relaxed);
        let header = json!({
            "alg": "ML-DSA-87",
            "typ": "JWT",
            "kid": sa.kid,
        });
        let mut claims = json!({
            "iss": sa.sa_email,
            "sub": sa.sa_email,
            "aud": aud,
            "iat": iat,
            "exp": exp,
            "jti": format!("varlink-test-jti-{seq}"),
        });
        if let (Some(dst), Some(src)) = (claims.as_object_mut(), extra_claims.as_object()) {
            for (k, v) in src {
                dst.insert(k.clone(), v.clone());
            }
        }
        let h_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let p_b64 = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let seed_b64 = URL_SAFE_NO_PAD.encode(sa.seed);
        let sig_b64 = pqc_auth::sign_jws_ml_dsa_87(&seed_b64, &h_b64, &p_b64)
            .expect("sign test ML-DSA-87 JWT");
        format!("{h_b64}.{p_b64}.{sig_b64}")
    }

    #[test]
    fn openapi_document_projects_all_builtin_interfaces_and_filters() {
        let doc = openapi_document(None).expect("all builtin OpenAPI");
        assert_eq!(doc["openapi"], "3.1.0");
        let paths = doc["paths"].as_object().expect("paths object");
        assert!(paths.contains_key("/v1/io.systemd.Boot/GetStatus"));
        assert!(paths.contains_key("/v1/io.systemd.Boot/FactoryReset"));
        assert!(paths.contains_key("/v1/io.systemd.Manager/RestartUnit"));
        assert!(paths.contains_key("/v1/io.systemd.Credentials/HasTpm2"));
        assert!(paths.contains_key("/v1/org.varlink.service/GetInfo"));
        assert_eq!(
            paths["/v1/io.systemd.Boot/FactoryReset"]["post"]["x-varlink-authz"]["remote"]["permission"],
            PERM_VARLINK_BOOT_FACTORY_RESET
        );

        let boot_only = openapi_document(Some("io.systemd.Boot")).expect("filtered OpenAPI");
        assert!(boot_only["paths"]["/v1/io.systemd.Boot/GetStatus"].is_object());
        assert!(boot_only["paths"].get("/v1/io.systemd.Manager/ListUnits").is_none());

        let (st, err) = openapi_document(Some("io.systemd.DoesNotExist")).unwrap_err();
        assert_eq!(st, 404);
        assert_eq!(err["error"], ERR_INTERFACE_NOT_FOUND);
    }

    #[test]
    fn authorize_enforces_rbac_cross_org_explicit_deny_scopes_and_jwt_integrity() {
        let mut db = Db::test_authority();
        let now = 1_700_000_100u64;

        let owner_sa = mint_sa(&mut db, "acme", "owner-bot", 200_001, 0x11, Some(ROLE_OWNER));
        let op_sa = mint_sa(&mut db, "acme", "op-bot", 200_002, 0x22, Some(ROLE_CLUSTER_OPERATOR));
        let viewer_sa = mint_sa(&mut db, "acme", "view-bot", 200_003, 0x33, Some(ROLE_SYSROOT_READER));
        let other_org_sa = mint_sa(&mut db, "other", "other-owner", 200_004, 0x44, Some(ROLE_OWNER));

        // 1. Owner allowed on io.systemd.Boot.FactoryReset (via Authorization: Bearer header).
        let owner_jwt = sign_jwt(&owner_sa, json!({}), now, now + 300, TEST_AUD);
        let (st, body, commit) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: None,
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.FactoryReset".into(),
                target: Some("var".into()),
                parameters: None,
                host: Some("browser-1".into()),
                resource_id: None,
            },
            Some(&format!("Bearer {owner_jwt}")),
            TEST_AUD,
            now,
        );
        assert_eq!(st, 200, "owner FactoryReset: {body}");
        assert!(commit);
        assert_eq!(body["allowed"], true);
        assert_eq!(body["principal"], owner_sa.principal);
        assert_eq!(body["permission"], PERM_VARLINK_BOOT_FACTORY_RESET);
        assert_eq!(body["target"], "browser-1");

        // 2. Operator allowed on Manager.RestartUnit (with target), denied 403 on FactoryReset.
        let op_jwt = sign_jwt(&op_sa, json!({}), now, now + 300, TEST_AUD);
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(op_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Manager.RestartUnit".into(),
                target: Some("nginx.service".into()),
                parameters: None,
                host: Some("node-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 200, "operator RestartUnit: {body}");
        assert_eq!(body["permission"], PERM_VARLINK_MANAGER_MANAGE);
        assert_eq!(body["target"], "nginx.service");

        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(op_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.FactoryReset".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 403, "operator FactoryReset must be denied: {body}");
        assert_eq!(body["allowed"], false);
        assert_eq!(body["error"], ERR_PERMISSION_DENIED);

        // 3. Viewer allowed on Boot.GetStatus, denied 403 on Manager.RestartUnit.
        let viewer_jwt = sign_jwt(&viewer_sa, json!({}), now, now + 300, TEST_AUD);
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(viewer_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: Some("browser-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 200, "viewer GetStatus: {body}");
        assert_eq!(body["permission"], PERM_VARLINK_BOOT_READ);

        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(viewer_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Manager.RestartUnit".into(),
                target: Some("nginx.service".into()),
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 403, "viewer RestartUnit must be denied: {body}");
        assert_eq!(body["error"], ERR_PERMISSION_DENIED);

        // 4. Cross-org isolation: owner of org:other denied 403 against org:acme.
        let other_jwt = sign_jwt(&other_org_sa, json!({}), now, now + 300, TEST_AUD);
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(other_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 403, "cross-org SA must be denied: {body}");
        assert_eq!(body["error"], ERR_PERMISSION_DENIED);

        // 5. Unknown method fails closed with 403.
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(owner_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.NonExistentBackdoor".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 403, "unknown method must fail closed: {body}");
        assert_eq!(body["error"], ERR_PERMISSION_DENIED);

        // 6. JWT scope restriction narrows even an Owner SA.
        let scoped_owner_jwt = sign_jwt(
            &owner_sa,
            json!({ "varlink_scopes": ["varlink.boot.read"] }),
            now,
            now + 300,
            TEST_AUD,
        );
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(scoped_owner_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.FactoryReset".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 403, "JWT scope must narrow Owner SA: {body}");

        // 7. Explicit IAM Deny policy overrides Owner Allow!
        let deny_rules = json!([{
            "denied_principals": [owner_sa.principal],
            "denied_permissions": [PERM_VARLINK_BOOT_FACTORY_RESET],
        }]);
        db.run(
            "INSERT INTO iam_deny_policies(id, org_id, resource_id, display_name, rules_json, created_by, created_at) \
             VALUES('deny-reset', 'org:acme', 'org:acme', 'No FactoryReset', ?, 0, 1)",
            vec![text(&deny_rules.to_string())],
        );
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(owner_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.FactoryReset".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 403, "explicit IAM Deny must override Owner Allow: {body}");
        assert_eq!(body["error"], ERR_PERMISSION_DENIED);

        // 8. Tampered signature -> 401; expired JWT -> 401; wrong aud -> 401; revoked key -> 401.
        let mut tampered_bytes = owner_jwt.as_bytes().to_vec();
        let last = tampered_bytes.len() - 1;
        tampered_bytes[last] = if tampered_bytes[last] == b'A' { b'B' } else { b'A' };
        let tampered_jwt = String::from_utf8(tampered_bytes).unwrap();
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(tampered_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 401, "tampered JWT must be 401: {body}");

        let expired_jwt = sign_jwt(&owner_sa, json!({}), now - 400, now - 120, TEST_AUD);
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(expired_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 401, "expired JWT must be 401: {body}");

        let premature_jwt = sign_jwt(
            &owner_sa,
            json!({ "nbf": now + 120 }),
            now,
            now + 600,
            TEST_AUD,
        );
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(premature_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 401, "premature nbf JWT must be 401: {body}");

        let wrong_aud_jwt = sign_jwt(&owner_sa, json!({}), now, now + 300, "https://other.example");
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(wrong_aud_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 401, "wrong aud JWT must be 401: {body}");

        db.run(
            "UPDATE service_account_keys SET revoked = 1 WHERE kid = ?",
            vec![text(&owner_sa.kid)],
        );
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(owner_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: None,
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 401, "revoked SA key must be 401: {body}");

        // Audit events were recorded for allow & deny decisions!
        let audits = crate::identity::list_audit_events(&db, "org:acme", 20, Some("varlink.authorize"));
        assert!(audits.len() >= 4, "expected varlink.authorize audit entries, got {}", audits.len());
    }

    #[test]
    fn authorize_never_synthesizes_target_param_when_parameters_object_is_provided() {
        let mut db = Db::test_authority();
        let now = 1_700_000_200u64;

        let owner_sa = mint_sa(&mut db, "acme", "cred-bot", 200_010, 0x55, Some(ROLE_OWNER));
        let unit_scoped_jwt = sign_jwt(
            &owner_sa,
            json!({
                "varlink_targets": {
                    "units": ["app.service"],
                },
            }),
            now,
            now + 300,
            TEST_AUD,
        );

        // 1. Explicit `parameters: Some({})` + `target: Some("app.service")` on
        //    `io.systemd.Credentials.Decrypt` MUST return 400 InvalidParameter (never synthesize `params.unit`).
        let (st, body, commit) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(unit_scoped_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Credentials.Decrypt".into(),
                target: Some("app.service".into()),
                parameters: Some(json!({})),
                host: Some("browser-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 400, "missing unit with explicit parameters must be 400: {body}");
        assert!(!commit);
        assert_eq!(body["allowed"], false);
        assert_eq!(body["error"], ERR_INVALID_PARAMETER);
        assert_eq!(body["parameters"]["parameter"], "unit");

        // 2. Explicit `parameters: Some({"ciphertext_b64": "AAAA", "unit": null})` + `target: Some("app.service")` -> 400.
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(unit_scoped_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Credentials.Decrypt".into(),
                target: Some("app.service".into()),
                parameters: Some(json!({ "ciphertext_b64": "AAAA", "unit": null })),
                host: Some("browser-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 400, "null unit with explicit target must be 400: {body}");
        assert_eq!(body["error"], ERR_INVALID_PARAMETER);
        assert_eq!(body["parameters"]["parameter"], "unit");

        // 3. Explicit `parameters: Some({"ciphertext_b64": "AAAA", "unit": 42})` + `target: Some("app.service")` -> 400.
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(unit_scoped_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Credentials.Decrypt".into(),
                target: Some("app.service".into()),
                parameters: Some(json!({ "ciphertext_b64": "AAAA", "unit": 42 })),
                host: Some("browser-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 400, "non-string unit with explicit target must be 400: {body}");
        assert_eq!(body["error"], ERR_INVALID_PARAMETER);
        assert_eq!(body["parameters"]["parameter"], "unit");

        // 4. Explicit `parameters: Some({"ciphertext_b64": "AAAA"})` with `target: None` fails closed (403)
        //    under `varlink_targets.units`.
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(unit_scoped_jwt.clone()),
                org_id: "org:acme".into(),
                method: "io.systemd.Credentials.Decrypt".into(),
                target: None,
                parameters: Some(json!({ "ciphertext_b64": "AAAA" })),
                host: Some("app.service".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 403, "omitted unit under varlink_targets.units must be 403: {body}");
        assert_eq!(body["error"], ERR_PERMISSION_DENIED);

        // 5. Explicit matching `parameters.unit == "app.service"` + `target: Some("app.service")` succeeds (200).
        let (st, body, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(unit_scoped_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Credentials.Decrypt".into(),
                target: Some("app.service".into()),
                parameters: Some(json!({ "ciphertext_b64": "AAAA", "unit": "app.service" })),
                host: Some("browser-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 200, "matching parameters.unit and target must succeed: {body}");
        assert_eq!(body["allowed"], true);
        assert_eq!(body["target"], "app.service");
    }

    #[test]
    fn h2_m9_varlink_jti_replay_cross_endpoint_isolation_and_audience_separation() {
        // 1. Audience separation: explicit VARLINK_JWT_AUDIENCE works when distinct from
        //    SA_TOKEN_AUDIENCE, fails closed when identical, and fails closed when all unset.
        assert_eq!(
            resolve_expected_audience_from_values(
                Some("https://varlink.example"),
                Some("https://sa.example"),
                Some("https://origin.example"),
            ),
            Ok("https://varlink.example".to_owned())
        );
        assert!(
            resolve_expected_audience_from_values(
                Some("https://same.example"),
                Some("https://same.example"),
                Some("https://origin.example"),
            )
            .is_err(),
            "VARLINK_JWT_AUDIENCE == SA_TOKEN_AUDIENCE must fail closed"
        );
        assert!(
            resolve_expected_audience_from_values(None, None, None).is_err(),
            "missing audience must fail closed"
        );
        // Local dev fallback preserves compatibility when VARLINK_JWT_AUDIENCE is unset.
        assert_eq!(
            resolve_expected_audience_from_values(None, Some("http://localhost"), None),
            Ok("http://localhost".to_owned())
        );
        assert_eq!(
            resolve_expected_audience_from_values(None, None, Some("http://localhost")),
            Ok("http://localhost".to_owned())
        );

        let mut db = Db::test_authority();
        let now = 1_700_000_500u64;
        let owner_sa = mint_sa(&mut db, "acme", "h2-bot", 200_020, 0x66, Some(ROLE_OWNER));

        // 2. Missing `jti` claim MUST be rejected (401).
        let header = json!({ "alg": "ML-DSA-87", "typ": "varlink+jwt", "kid": owner_sa.kid });
        let no_jti_claims = json!({
            "iss": owner_sa.sa_email,
            "sub": owner_sa.sa_email,
            "aud": TEST_AUD,
            "iat": now,
            "exp": now + 300,
        });
        let h_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let p_b64 = URL_SAFE_NO_PAD.encode(no_jti_claims.to_string().as_bytes());
        let sig_b64 = pqc_auth::sign_jws_ml_dsa_87(
            &URL_SAFE_NO_PAD.encode(owner_sa.seed),
            &h_b64,
            &p_b64,
        )
        .unwrap();
        let no_jti_jwt = format!("{h_b64}.{p_b64}.{sig_b64}");
        let (st, _, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(no_jti_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: Some("node-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st, 401, "Varlink JWT without jti must fail 401");

        // 3. Same-endpoint JTI replay: first authorized call succeeds (200), replay fails closed (403)!
        let one_shot_jwt = sign_jwt(
            &owner_sa,
            json!({ "jti": "jti-varlink-once" }),
            now,
            now + 300,
            TEST_AUD,
        );
        let req = AuthorizeRequest {
            bearer_jwt: Some(one_shot_jwt),
            org_id: "org:acme".into(),
            method: "io.systemd.Boot.FactoryReset".into(),
            target: None,
            parameters: Some(json!({ "confirm": "FACTORY-RESET" })),
            host: Some("node-1".into()),
            resource_id: None,
        };
        let (st1, body1, commit1) =
            evaluate_varlink_authorize(&mut db, &req, None, TEST_AUD, now);
        assert_eq!(st1, 200, "first use must succeed: {body1}");
        assert!(commit1);
        assert!(jti_exists_in_domain(
            &db,
            "varlink:org:acme",
            &owner_sa.sa_email,
            "jti-varlink-once"
        ));

        let (st2, body2, _) = evaluate_varlink_authorize(&mut db, &req, None, TEST_AUD, now);
        assert_eq!(st2, 403, "replayed Varlink JTI must be rejected: {body2}");
        assert_eq!(body2["error"], ERR_PERMISSION_DENIED);

        // 4. Cross-endpoint isolation: JTI already consumed at `/api/cloud/auth/sa-token`
        //    (`sa-key:org:acme`) MUST be rejected (401) at `/api/varlink/authorize`!
        assert!(insert_jti_bounded(
            &mut db,
            "sa-key:org:acme",
            &owner_sa.sa_email,
            "jti-from-sa-token",
            now + 300,
            now,
        ));
        let replayed_sa_jwt = sign_jwt(
            &owner_sa,
            json!({ "jti": "jti-from-sa-token" }),
            now,
            now + 300,
            TEST_AUD,
        );
        let (st_cross, body_cross, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(replayed_sa_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: Some("node-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(
            st_cross, 401,
            "consumed sa-token assertion must be rejected 401 on /api/varlink/authorize: {body_cross}"
        );

        // 5. M9 bounded lifetime: excessive `exp` (> SA_TOKEN_MAX_TTL_SECS) rejected 401!
        let huge_exp_jwt = sign_jwt(
            &owner_sa,
            json!({ "jti": "jti-huge-exp" }),
            now,
            now + 86_400 * 30,
            TEST_AUD,
        );
        let (st_ttl, body_ttl, _) = evaluate_varlink_authorize(
            &mut db,
            &AuthorizeRequest {
                bearer_jwt: Some(huge_exp_jwt),
                org_id: "org:acme".into(),
                method: "io.systemd.Boot.GetStatus".into(),
                target: None,
                parameters: None,
                host: Some("node-1".into()),
                resource_id: None,
            },
            None,
            TEST_AUD,
            now,
        );
        assert_eq!(st_ttl, 401, "excessive JWT TTL must be rejected 401: {body_ttl}");

        // 6. Bounded pruning removes expired `jwt_replay_jti` rows once `now` advances past `exp + skew`.
        prune_expired_jti_bounded(&mut db, now + 500);
        assert!(!jti_exists_in_domain(
            &db,
            "varlink:org:acme",
            &owner_sa.sa_email,
            "jti-varlink-once"
        ));
    }
}
