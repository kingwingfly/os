//! Streaming edge of Boundary::Volume. SQLite sees grants, receipts and verified index entries.
//! An upload holds a quota reservation until the DO accepts the trailer under a live lease.
use crate::{
    resources::{self, IoRequest},
    storage_do::{
        self, Action, ActiveWrapHoldersReply, BeginReply, Command, Grant, VResult,
        VerifiedVolumeGrant, VolErr, VolResult, pack_key,
        validate_pack_for_encryption_with_lineage,
    },
};
use abi::{Errno, remote_volume as w};
use cowtree::{
    CasDigest, LineageId, PACK_ENC_ORDINAL_BYTES, PACK_ENC_SALT_BYTES, PACK_FLAG_ENC_AES256GCM,
    PackId, PackIndexEntry, VolumeEncryptionMeta, VolumeId, digest_from_hex, lineage_id_from_hex,
    pack::{PACK_FOOTER_BYTES, decode_pack_footer, decode_pack_trailer_bytes},
};
use futures_util::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha384};
use std::{cell::RefCell, collections::HashSet, rc::Rc};
use worker::*;

fn io(_: worker::Error) -> Errno {
    Errno::EIO
}
fn header(req: &Request, key: &str) -> VResult<Option<String>> {
    req.headers().get(key).map_err(io)
}
fn internal(
    req: &Request,
    url: &str,
    body: Option<String>,
    volume_override: Option<&str>,
) -> VResult<Request> {
    internal_with_tenant(req, url, body, volume_override, None)
}
fn internal_with_tenant(
    req: &Request,
    url: &str,
    body: Option<String>,
    volume_override: Option<&str>,
    tenant_override: Option<&str>,
) -> VResult<Request> {
    let headers = Headers::new();
    for name in [
        "Cookie",
        "X-Process-Token",
        "X-OS-Instance",
        "X-OS-Tenant",
        "X-OS-Volume",
        crate::creds::HDR_EXPECTED_UID,
    ] {
        if let Some(v) = header(req, name)? {
            headers.set(name, &v).map_err(io)?;
        }
    }
    if let Some(vol) = volume_override {
        headers.set("X-OS-Volume", vol).map_err(io)?;
    }
    if let Some(tenant) = tenant_override {
        headers.set("X-OS-Tenant", tenant).map_err(io)?;
    }
    headers
        .set("Content-Type", "application/json")
        .map_err(io)?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(body.map(Into::into));
    Request::new_with_init(url, &init).map_err(io)
}
pub(crate) enum RevalidateErr {
    DrainRequired,
    SessionChanged,
    Errno(Errno),
}

enum RouteErr {
    Vol(VolErr),
    SessionChanged,
}

impl From<VolErr> for RouteErr {
    fn from(e: VolErr) -> Self {
        Self::Vol(e)
    }
}

impl From<Errno> for RouteErr {
    fn from(e: Errno) -> Self {
        Self::Vol(e.into())
    }
}

impl From<RevalidateErr> for RouteErr {
    fn from(e: RevalidateErr) -> Self {
        match e {
            RevalidateErr::DrainRequired => Self::Vol(Errno::EIO.into()),
            RevalidateErr::SessionChanged => Self::SessionChanged,
            RevalidateErr::Errno(err) => Self::Vol(err.into()),
        }
    }
}

pub(crate) async fn verify(req: &Request, env: &Env) -> VResult<Grant> {
    verify_with_volume(req, env, None).await
}
pub(crate) async fn verify_with_volume(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
) -> VResult<Grant> {
    verify_with_volume_opts(req, env, volume_override, false).await
}
pub(crate) async fn verify_with_volume_opts(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
    include_iam_kids: bool,
) -> VResult<Grant> {
    verify_volume_inner(req, env, volume_override, false, include_iam_kids)
        .await
        .map(|vg| vg.grant)
        .map_err(|e| match e {
            RevalidateErr::DrainRequired => Errno::EIO,
            RevalidateErr::SessionChanged => Errno::EAGAIN,
            RevalidateErr::Errno(err) => err,
        })
}
async fn verify_route(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
    include_iam_kids: bool,
) -> std::result::Result<Grant, RouteErr> {
    verify_route_with_tenant(req, env, volume_override, None, include_iam_kids).await
}
async fn verify_route_with_tenant(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
    tenant_override: Option<&str>,
    include_iam_kids: bool,
) -> std::result::Result<Grant, RouteErr> {
    verify_volume_inner_with_tenant(
        req,
        env,
        volume_override,
        tenant_override,
        false,
        include_iam_kids,
    )
    .await
    .map(|vg| vg.grant)
    .map_err(RouteErr::from)
}
pub(crate) async fn verify_for_storage_revalidate(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
) -> std::result::Result<Grant, RevalidateErr> {
    verify_volume_inner(req, env, volume_override, true, false)
        .await
        .map(|vg| vg.grant)
}
pub(crate) async fn verify_for_storage_revalidate_opts(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
    include_iam_kids: bool,
) -> std::result::Result<VerifiedVolumeGrant, RevalidateErr> {
    verify_volume_inner(req, env, volume_override, true, include_iam_kids).await
}
async fn verify_volume_inner(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
    no_drain: bool,
    include_iam_kids: bool,
) -> std::result::Result<VerifiedVolumeGrant, RevalidateErr> {
    verify_volume_inner_with_tenant(
        req,
        env,
        volume_override,
        None,
        no_drain,
        include_iam_kids,
    )
    .await
}
async fn verify_volume_inner_with_tenant(
    req: &Request,
    env: &Env,
    volume_override: Option<&str>,
    tenant_override: Option<&str>,
    no_drain: bool,
    include_iam_kids: bool,
) -> std::result::Result<VerifiedVolumeGrant, RevalidateErr> {
    let mut sub = internal_with_tenant(
        req,
        "https://authority/internal/service-auth/verify-volume",
        None,
        volume_override,
        tenant_override,
    )
    .map_err(RevalidateErr::Errno)?;
    if no_drain {
        sub.headers_mut()
            .map_err(|e| RevalidateErr::Errno(io(e)))?
            .set("X-OS-Storage-Revalidate", "1")
            .map_err(|e| RevalidateErr::Errno(io(e)))?;
    }
    if include_iam_kids {
        sub.headers_mut()
            .map_err(|e| RevalidateErr::Errno(io(e)))?
            .set("X-OS-Include-Iam-Kids", "1")
            .map_err(|e| RevalidateErr::Errno(io(e)))?;
    }
    let mut resp = env
        .durable_object("AUTHORITY")
        .map_err(|e| RevalidateErr::Errno(io(e)))?
        .get_by_name("filesystem")
        .map_err(|e| RevalidateErr::Errno(io(e)))?
        .fetch_with_request(sub)
        .await
        .map_err(|e| RevalidateErr::Errno(io(e)))?;
    if resp.status_code() == 503 {
        let drain_required = resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("drain_required").and_then(|b| b.as_bool()))
            .unwrap_or(false);
        return Err(if drain_required {
            RevalidateErr::DrainRequired
        } else {
            RevalidateErr::Errno(Errno::EIO)
        });
    }
    if resp.status_code() == 400 {
        return Err(RevalidateErr::Errno(Errno::EINVAL));
    }
    if resp.status_code() == 409 {
        return Err(RevalidateErr::SessionChanged);
    }
    if resp.status_code() == 403 {
        return Err(RevalidateErr::Errno(Errno::EACCES));
    }
    if resp.status_code() != 200 {
        return Err(RevalidateErr::Errno(Errno::EIO));
    }
    let verified: VerifiedVolumeGrant = resp.json().await.map_err(|e| RevalidateErr::Errno(io(e)))?;
    resources::checked_io(
        env,
        IoRequest {
            batch_id: None,
            ns: verified.grant.ns.clone(),
            token: header(req, "X-Process-Token")
                .map_err(RevalidateErr::Errno)?
                .ok_or(RevalidateErr::Errno(Errno::EACCES))?,
            token_is_hash: false,
            pid: None,
            write: false,
            bytes: 0,
            settle_admitted: false,
            instance_id: None,
        },
    )
    .await
    .map_err(|e| {
        RevalidateErr::Errno(if e.errno == Errno::EPERM {
            Errno::EACCES
        } else {
            e.errno
        })
    })?;
    Ok(verified)
}
async fn storage(
    req: &Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    action: Action,
) -> VolResult<Response> {
    storage_with_tenant(req, env, g, v, None, action).await
}
async fn storage_with_tenant(
    req: &Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    tenant_override: Option<&str>,
    action: Action,
) -> VolResult<Response> {
    let cmd = Command {
        grant: g.clone(),
        volume: v.clone(),
        action,
    };
    let sub = internal_with_tenant(
        req,
        "https://storage/internal/volume",
        Some(serde_json::to_string(&cmd).map_err(|_| Errno::EINVAL)?),
        Some(&v.0),
        tenant_override,
    )?;
    let mut r = env
        .durable_object("STORAGE")
        .map_err(io)?
        .get_by_name(&format!("tenant:{}", g.tenant))
        .map_err(io)?
        .fetch_with_request(sub)
        .await
        .map_err(io)?;
    if r.status_code() == 409 {
        let text = r.text().await.unwrap_or_default();
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
            && v.get("error").and_then(|s| s.as_str()) == Some("cloud_session_changed")
        {
            return Ok(Response::from_json(&v).map_err(io)?.with_status(409));
        }
        let err = serde_json::from_str::<w::VolumeError>(&text)
            .unwrap_or_else(|_| w::VolumeError::new(Errno::EIO));
        return Err(VolErr(err));
    }
    if r.status_code() >= 400 {
        let err = r
            .json::<w::VolumeError>()
            .await
            .unwrap_or_else(|_| w::VolumeError::new(Errno::EIO));
        return Err(VolErr(err));
    }
    Ok(r)
}
async fn meta<T: DeserializeOwned>(
    req: &Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    action: Action,
) -> VolResult<T> {
    storage(req, env, g, v, action)
        .await?
        .json()
        .await
        .map_err(|e| VolErr::new(io(e)))
}

/// Active authorized member public key entry returned by `GET /api/volumes/members-keys`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeMemberKey {
    pub uid: u32,
    pub user_id: String,
    pub principal_kind: String,
    pub key_version: u32,
    pub ml_kem_1024_pk_b64: String,
    pub kem_kid_hex: String,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sa_kid: Option<String>,
}

/// Signing-only (`ML-DSA-87`) granter entry for verifying active or pre-revocation `DekWrapV2`
/// signatures before rotating a volume's key epoch. Never carries an `ML-KEM-1024` encapsulation
/// key so writers cannot accidentally wrap a new DEK to a revoked principal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeGranterKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    pub user_id: String,
    pub principal_kind: String,
    pub ml_dsa_87_pk_b64: String,
    pub dsa_kid_hex: String,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VolumeMembersKeysResponse {
    pub volume: String,
    pub tenant: String,
    pub members: Vec<VolumeMemberKey>,
    #[serde(default)]
    pub granters: Vec<VolumeGranterKey>,
}

pub(crate) fn filter_revoked_member_keys(
    mut payload: VolumeMembersKeysResponse,
    revoked_kids: &[String],
) -> VolumeMembersKeysResponse {
    let revoked: HashSet<&str> = revoked_kids.iter().map(String::as_str).collect();
    let mut active_members = Vec::with_capacity(payload.members.len());
    let mut newly_revoked_granters = Vec::new();
    for m in payload.members {
        if revoked.contains(m.kem_kid_hex.as_str()) {
            newly_revoked_granters.push(VolumeGranterKey {
                uid: Some(m.uid),
                user_id: m.user_id,
                principal_kind: m.principal_kind,
                ml_dsa_87_pk_b64: m.ml_dsa_87_pk_b64,
                dsa_kid_hex: m.dsa_kid_hex,
                active: false,
            });
        } else {
            active_members.push(m);
        }
    }
    let active_dsa_kids: HashSet<String> = active_members
        .iter()
        .map(|m| m.dsa_kid_hex.clone())
        .collect();
    let mut seen_granters: HashSet<String> = HashSet::new();
    let mut granters = Vec::with_capacity(payload.granters.len() + newly_revoked_granters.len());
    for mut g in payload.granters {
        if !active_dsa_kids.contains(&g.dsa_kid_hex) {
            g.active = false;
        }
        if seen_granters.insert(g.dsa_kid_hex.clone()) {
            granters.push(g);
        }
    }
    for g in newly_revoked_granters {
        if seen_granters.insert(g.dsa_kid_hex.clone()) {
            granters.push(g);
        }
    }
    payload.members = active_members;
    payload.granters = granters;
    payload
}

/// Phase 2 (#133) approved-only DEK recipient filter:
/// - Strips revoked & outgoing pending-rotation keys (preserving signing-only `granters` history).
/// - When `holders.is_uninitialized_genesis()` (`wrap_count == 0 && !initialized`): returns
///   **caller-only** recipient key(s).
/// - Once initialized (including when the last holder was revoked and `wrap_count == 0`!):
///   intersects IAM-allowed members strictly with
///   `(active non-revoked wrap holders ∪ pending handoff replacement kids)` — returning empty if
///   all holders were revoked, never reopening genesis.
pub(crate) fn filter_approved_member_keys(
    payload: VolumeMembersKeysResponse,
    holders: &ActiveWrapHoldersReply,
    caller_kem_kids: &[String],
) -> VolumeMembersKeysResponse {
    let mut filtered = filter_revoked_member_keys(payload, &holders.revoked_kids);
    let approved: HashSet<&str> = if holders.is_uninitialized_genesis() {
        caller_kem_kids.iter().map(String::as_str).collect()
    } else {
        holders
            .active_kids
            .iter()
            .chain(holders.pending_replacement_kids.iter())
            .map(String::as_str)
            .collect()
    };
    filtered
        .members
        .retain(|m| approved.contains(m.kem_kid_hex.as_str()));
    filtered
}

fn grant_caller_kem_kids(grant: &Grant) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(ref k) = grant.kem_kid_hex {
        out.push(k.clone());
    }
    for ck in &grant.caller_keys {
        if !out.contains(&ck.kem_kid_hex) {
            out.push(ck.kem_kid_hex.clone());
        }
    }
    out
}

async fn members_keys(req: &Request, env: &Env) -> std::result::Result<Response, RouteErr> {
    let url = req.url().map_err(io)?;
    let volume = url
        .query_pairs()
        .find_map(|(k, v)| (k == "volume" && !v.is_empty()).then(|| v.into_owned()))
        .ok_or(Errno::EINVAL)?;
    if !abi::auth_v2::valid_id(&volume) {
        return Err(Errno::EINVAL.into());
    }
    if let Some(hdr_vol) = header(req, "X-OS-Volume")?.filter(|s| !s.is_empty())
        && hdr_vol != volume
    {
        return Err(Errno::EINVAL.into());
    }
    let has_proc_token = header(req, "X-Process-Token")?.is_some_and(|t| !t.is_empty());
    if !has_proc_token {
        let mut target = format!(
            "https://authority/internal/volumes/members-keys-cookie?volume={}",
            volume
        );
        if let Some(tenant) = url
            .query_pairs()
            .find_map(|(k, v)| (k == "tenant" && !v.is_empty()).then(|| v.into_owned()))
        {
            target.push_str("&tenant=");
            target.push_str(&tenant);
        }
        let sub = internal(req, &target, None, Some(&volume))?;
        let resp = env
            .durable_object("AUTHORITY")
            .map_err(io)?
            .get_by_name("filesystem")
            .map_err(io)?
            .fetch_with_request(sub)
            .await
            .map_err(io)?;
        return Ok(resp);
    }
    let grant = verify_route(req, env, Some(&volume), false).await?;
    if (!grant.can_read && !grant.can_write) || !grant.scope.allows_volume(&volume, false) {
        return Err(Errno::EACCES.into());
    }
    let sub = internal(
        req,
        "https://authority/internal/service-auth/volume-members-keys",
        None,
        Some(&volume),
    )?;
    let mut resp = env
        .durable_object("AUTHORITY")
        .map_err(io)?
        .get_by_name("filesystem")
        .map_err(io)?
        .fetch_with_request(sub)
        .await
        .map_err(io)?;
    if resp.status_code() == 409 {
        return Ok(resp);
    }
    if resp.status_code() == 403 {
        return Err(Errno::EACCES.into());
    }
    if resp.status_code() == 400 {
        return Err(Errno::EINVAL.into());
    }
    if resp.status_code() != 200 {
        return Err(Errno::EIO.into());
    }
    let directory: VolumeMembersKeysResponse = resp.json().await.map_err(io)?;
    let holders: ActiveWrapHoldersReply = meta(
        req,
        env,
        &grant,
        &VolumeId(volume),
        Action::ActiveWrapHolders,
    )
    .await?;
    let caller_kids = grant_caller_kem_kids(&grant);
    let filtered = filter_approved_member_keys(directory, &holders, &caller_kids);
    Ok(Response::from_json(&filtered).map_err(|e| VolErr::new(io(e)))?)
}
const IO_SLICE: u64 = 64 * 1024;

pub(crate) async fn charge_slices(env: &Env, io: &IoRequest, mut bytes: u64) -> VResult<()> {
    let mut limit = IO_SLICE;
    while bytes != 0 {
        let n = bytes.min(limit);
        let request = IoRequest {
            bytes: n,
            ..io.clone()
        };
        match resources::checked_io(env, request).await {
            Ok(()) => bytes -= n,
            Err(e) if e.errno == Errno::EAGAIN && n > 1 => limit = n / 2,
            Err(e) => return Err(e.errno),
        }
    }
    Ok(())
}

pub(crate) async fn paced_stream_io(
    env: &Env,
    io: IoRequest,
    stream: ByteStream,
    len: u64,
) -> VResult<impl futures_util::Stream<Item = Result<Vec<u8>>> + use<>> {
    let credit = len.min(IO_SLICE);
    charge_slices(env, &io, credit).await?;
    let env = env.clone();
    Ok(futures_util::stream::try_unfold(
        (stream, credit),
        move |(mut stream, credit)| {
            let env = env.clone();
            let io = io.clone();
            async move {
                let Some(bytes) = stream.next().await.transpose()? else {
                    return Ok(None);
                };
                let n = bytes.len() as u64;
                let prepaid = credit.min(n);
                charge_slices(&env, &io, n - prepaid)
                    .await
                    .map_err(|e| Error::RustError(format!("{e:?}")))?;
                Ok(Some((bytes, (stream, credit - prepaid))))
            }
        },
    ))
}

async fn paced_stream(
    req: &Request,
    env: &Env,
    g: &Grant,
    write: bool,
    stream: ByteStream,
    len: u64,
) -> VResult<impl futures_util::Stream<Item = Result<Vec<u8>>> + use<>> {
    let io = IoRequest {
        batch_id: None,
        ns: g.ns.clone(),
        token: header(req, "X-Process-Token")?.ok_or(Errno::EACCES)?,
        token_is_hash: false,
        pid: None,
        write,
        bytes: 0,
        settle_admitted: false,
        instance_id: None,
    };
    paced_stream_io(env, io, stream, len).await
}

pub async fn gateway(mut req: Request, env: &Env) -> Result<Response> {
    if let Err((status, code, msg)) = crate::creds::parse_expected_uid_header(
        req.headers()
            .get(crate::creds::HDR_EXPECTED_UID)?
            .as_deref(),
    ) {
        return Ok(Response::from_json(&serde_json::json!({
            "error": code,
            "message": msg,
        }))?
        .with_status(status));
    }
    let path = req.path();
    if crate::dek_requests::matches_public_path(&path) {
        return forward_dek_request(req, env).await;
    }
    match route(&mut req, env).await {
        Ok(r) => Ok(r),
        Err(RouteErr::SessionChanged) => Ok(Response::from_json(&serde_json::json!({
            "error": "cloud_session_changed",
            "message": "Signed-in cloud account changed",
        }))?
        .with_status(409)),
        Err(RouteErr::Vol(e)) => storage_do::volume_error(e.0),
    }
}

async fn forward_dek_request(mut req: Request, env: &Env) -> Result<Response> {
    let url = req.url()?;
    let path = url.path();
    let suffix = path.strip_prefix("/api/volumes/").unwrap_or("");
    let mut internal_url = format!("https://authority/internal/volumes/dek-requests/{suffix}");
    if let Some(q) = url.query()
        && !q.is_empty()
    {
        internal_url.push('?');
        internal_url.push_str(q);
    }
    let headers = Headers::new();
    for name in [
        "Cookie",
        "X-Process-Token",
        "X-OS-Instance",
        "X-OS-Tenant",
        crate::creds::HDR_EXPECTED_UID,
        "Content-Type",
    ] {
        if let Some(v) = req.headers().get(name)? {
            headers.set(name, &v)?;
        }
    }
    let method = req.method();
    let has_auth_header = req
        .headers()
        .get("X-Process-Token")?
        .is_some_and(|t| !t.is_empty())
        || crate::auth::cookie_token(&req, crate::auth::COOKIE).is_some()
        || crate::auth::cookie_token(&req, crate::auth::GUEST_COOKIE).is_some();
    if !has_auth_header {
        return Ok(Response::from_json(&serde_json::json!({
            "error": "unauthorized",
            "message": "Authentication required",
        }))?
        .with_status(401));
    }
    let body = if matches!(method, Method::Get | Method::Head) {
        None
    } else {
        const DEK_REQ_BODY_MAX: usize = 64 * 1024;
        if req
            .headers()
            .get("Content-Length")?
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|n| n > DEK_REQ_BODY_MAX)
        {
            return Ok(Response::from_json(&serde_json::json!({
                "error": "request_body_too_large",
            }))?
            .with_status(413));
        }
        let mut buf = Vec::new();
        if let Ok(mut stream) = req.stream() {
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                if buf.len() + chunk.len() > DEK_REQ_BODY_MAX {
                    return Ok(Response::from_json(&serde_json::json!({
                        "error": "request_body_too_large",
                    }))?
                    .with_status(413));
                }
                buf.extend_from_slice(&chunk);
            }
        }
        let Ok(text) = String::from_utf8(buf) else {
            return Ok(Response::from_json(&serde_json::json!({
                "error": "invalid_utf8_body",
            }))?
            .with_status(400));
        };
        if text.is_empty() {
            None
        } else {
            Some(wasm_bindgen::JsValue::from_str(&text))
        }
    };
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_body(body);
    let sub = Request::new_with_init(&internal_url, &init)?;
    env.durable_object("AUTHORITY")?
        .get_by_name("filesystem")?
        .fetch_with_request(sub)
        .await
}
/// HTTP JSON request body for `POST /api/volumes/factory-reset` (Phase 5 `#136`).
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FactoryResetHttpReq {
    pub volume_id: VolumeId,
    pub confirm: String,
    #[serde(default)]
    pub tenant: Option<String>,
    #[serde(default)]
    pub expected: Option<cowtree::VolumeHead>,
    #[serde(default)]
    pub force_evict_readers: bool,
    #[serde(default)]
    pub new_head: Option<cowtree::VolumeHead>,
    #[serde(default)]
    pub new_nodes: Vec<(CasDigest, Vec<u8>)>,
    #[serde(default)]
    pub encryption_mode: Option<cowtree::VolumeEncryptionMode>,
    #[serde(default)]
    pub initial_epoch: Option<w::KeyEpochUpdate>,
}

/// HTTP JSON response body for `POST /api/volumes/factory-reset` (Phase 5 `#136`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FactoryResetHttpResp {
    pub ok: bool,
    pub tenant: String,
    pub volume_id: String,
    pub purged_wraps: u64,
    pub purged_snapshots: u64,
    pub purged_keyrings: u64,
    pub new_incarnation: u64,
    pub new_origin_lineage_id: Option<LineageId>,
}

pub(crate) fn parse_factory_reset_http_req(
    bytes: &[u8],
    header_volume: Option<&str>,
    header_tenant: Option<&str>,
) -> VResult<FactoryResetHttpReq> {
    let req: FactoryResetHttpReq = serde_json::from_slice(bytes).map_err(|_| Errno::EINVAL)?;
    if req.confirm != abi::boot_ctl::FACTORY_RESET_CONFIRM {
        return Err(Errno::EINVAL);
    }
    if !abi::auth_v2::valid_id(&req.volume_id.0) {
        return Err(Errno::EINVAL);
    }
    if let Some(hv) = header_volume.filter(|s| !s.is_empty())
        && hv != req.volume_id.0
    {
        return Err(Errno::EINVAL);
    }
    if let Some(ref t) = req.tenant {
        if t.is_empty() || t.len() > 64 || !abi::auth_v2::valid_id(t) {
            return Err(Errno::EINVAL);
        }
        if let Some(ht) = header_tenant.filter(|s| !s.is_empty())
            && ht != t
        {
            return Err(Errno::EINVAL);
        }
    }
    Ok(req)
}

async fn factory_reset_route(
    req: &mut Request,
    env: &Env,
) -> std::result::Result<Response, RouteErr> {
    if header(req, "X-Process-Token")?.is_none_or(|t| t.is_empty()) {
        return Err(Errno::EACCES.into());
    }
    if header(req, "Content-Length")?
        .and_then(|s| s.parse::<usize>().ok())
        .is_some_and(|n| n > w::CONTROL_BODY_MAX)
    {
        return Err(Errno::EFBIG.into());
    }
    let mut stream = req.stream().map_err(|_| Errno::EINVAL)?;
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(io)?;
        if buf.len() + chunk.len() > w::CONTROL_BODY_MAX {
            return Err(Errno::EFBIG.into());
        }
        buf.extend(chunk);
    }
    let hdr_vol = header(req, "X-OS-Volume")?;
    let hdr_tenant = header(req, "X-OS-Tenant")?;
    let body = parse_factory_reset_http_req(&buf, hdr_vol.as_deref(), hdr_tenant.as_deref())?;
    let needs_iam_kids = body.initial_epoch.is_some();
    let tenant_override = body.tenant.as_deref();
    let grant = verify_route_with_tenant(
        req,
        env,
        Some(&body.volume_id.0),
        tenant_override,
        needs_iam_kids,
    )
    .await?;
    if let Some(expected_tenant) = tenant_override
        && grant.tenant != expected_tenant
    {
        return Err(Errno::EACCES.into());
    }
    let volume_id = body.volume_id;
    let action = Action::Rpc(w::Operation::FactoryResetVolume {
        expected: body.expected,
        force_evict_readers: body.force_evict_readers,
        new_head: body.new_head,
        new_nodes: body.new_nodes,
        encryption_mode: body.encryption_mode,
        initial_epoch: body.initial_epoch,
    });
    if !grant.permits(&volume_id, &action) {
        return Err(Errno::EACCES.into());
    }
    let mut resp =
        storage_with_tenant(req, env, &grant, &volume_id, tenant_override, action).await?;
    if resp.status_code() == 409 {
        return Ok(resp);
    }
    let rpc_reply: w::Response = resp.json().await.map_err(|e| VolErr::new(io(e)))?;
    let w::Response::FactoryReset(res) = rpc_reply else {
        return Err(Errno::EIO.into());
    };
    let out = FactoryResetHttpResp {
        ok: true,
        tenant: grant.tenant,
        volume_id: volume_id.0,
        purged_wraps: res.purged_wraps,
        purged_snapshots: res.purged_snapshots,
        purged_keyrings: res.purged_keyrings,
        new_incarnation: res.new_incarnation,
        new_origin_lineage_id: res.new_origin_lineage_id,
    };
    Ok(Response::from_json(&out).map_err(|e| VolErr::new(io(e)))?)
}

async fn route(req: &mut Request, env: &Env) -> std::result::Result<Response, RouteErr> {
    let path = req.path();
    if path == "/api/volumes/members-keys" {
        if req.method() != Method::Get {
            return Err(Errno::EINVAL.into());
        }
        return members_keys(req, env).await;
    }
    if path == "/api/volumes/factory-reset" {
        if req.method() != Method::Post {
            return Err(Errno::EINVAL.into());
        }
        return factory_reset_route(req, env).await;
    }
    if path == "/api/volumes/rpc" && req.method() == Method::Post {
        if header(req, "X-Process-Token")?.is_none_or(|t| t.is_empty()) {
            return Err(Errno::EACCES.into());
        }
        if header(req, "Content-Length")?
            .and_then(|s| s.parse::<usize>().ok())
            .is_some_and(|n| n > w::CONTROL_BODY_MAX)
        {
            return Err(Errno::EFBIG.into());
        }
        let mut stream = req.stream().map_err(|_| Errno::EINVAL)?;
        let mut buf = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(io)?;
            if buf.len() + chunk.len() > w::CONTROL_BODY_MAX {
                return Err(Errno::EFBIG.into());
            }
            buf.extend(chunk);
        }
        let rpc = w::Request::decode(&buf)?;
        let needs_iam_kids = matches!(
            &rpc.call,
            w::Operation::RotateKeyEpoch { .. }
                | w::Operation::CreateVolume {
                    initial_epoch: Some(_),
                    ..
                }
                | w::Operation::InitVolumeMode {
                    initial_epoch: Some(_),
                    ..
                }
                | w::Operation::ReformatVolume {
                    initial_epoch: Some(_),
                    ..
                }
                | w::Operation::FactoryResetVolume {
                    initial_epoch: Some(_),
                    ..
                }
        );
        let mut grant = verify_route(req, env, Some(&rpc.volume.0), needs_iam_kids).await?;
        let destination = match &rpc.call {
            w::Operation::Fork { .. } if !grant.can_read || !grant.can_write => {
                return Err(Errno::EACCES.into());
            }
            w::Operation::Fork { request } => Some(request.new_volume.0.clone()),
            w::Operation::AttachRw {
                mode: cowtree::WriterMode::ForkOnBusy,
            } if grant.can_read && grant.can_write => Some(crate::auth::random_token()),
            _ => None,
        };
        if let Some(dest) = destination {
            match verify_with_volume(req, env, Some(&dest)).await {
                Ok(other)
                    if other.tenant == grant.tenant
                        && other.owner == grant.owner
                        && other.can_write
                        && other.scope.allows_volume(&dest, true) =>
                {
                    grant.fork_generation = other.volume_generation;
                    grant.fork_destination = Some(dest)
                }
                Err(Errno::EACCES) | Ok(_) if matches!(rpc.call, w::Operation::AttachRw { .. }) => {
                }
                Err(e) => return Err(e.into()),
                Ok(_) => return Err(Errno::EACCES.into()),
            }
        }
        let action = Action::Rpc(rpc.call);
        if !grant.permits(&rpc.volume, &action) {
            return Err(Errno::EACCES.into());
        }
        return Ok(storage(req, env, &grant, &rpc.volume, action).await?);
    }
    let grant = verify_route(req, env, None, false).await?;
    let id = PackId(
        path.strip_prefix("/api/volumes/packs/")
            .ok_or(Errno::ENOENT)?
            .into(),
    );
    digest_from_hex(&id.0)?;
    let v = VolumeId(header(req, "X-OS-Volume")?.ok_or(Errno::EINVAL)?);
    if (req.method() == Method::Put && !grant.can_write)
        || (matches!(req.method(), Method::Get | Method::Head) && !grant.can_read)
        || !grant.scope.allows_volume(&v.0, req.method() == Method::Put)
    {
        return Err(Errno::EACCES.into());
    }
    match req.method() {
        Method::Put => Ok(upload(req, env, &grant, &v, &id).await?),
        Method::Get | Method::Head => Ok(download(req, env, &grant, &v, &id).await?),
        _ => Err(Errno::EINVAL.into()),
    }
}
async fn upload(
    req: &mut Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    p: &PackId,
) -> VolResult<Response> {
    let size = header(req, "Content-Length")?
        .ok_or(Errno::EINVAL)?
        .parse::<u64>()
        .map_err(|_| Errno::EINVAL)?;
    if size > w::PACK_MAX_BYTES as u64 {
        return Err(Errno::EFBIG.into());
    }
    let fence = |name| {
        header(req, name)?
            .ok_or(Errno::EINVAL)?
            .parse::<u64>()
            .map_err(|_| Errno::EINVAL)
    };
    let lease = w::Fence {
        incarnation: fence("X-OS-Incarnation")?,
        fence: fence("X-OS-Fence")?,
    };
    let origin_lineage_id = match header(req, "X-OS-Origin-Lineage")?.filter(|s| !s.is_empty()) {
        Some(raw) => {
            let lin = lineage_id_from_hex(&raw).map_err(|_| Errno::EINVAL)?;
            if lin.is_zero() {
                return Err(Errno::EINVAL.into());
            }
            Some(lin)
        }
        None => None,
    };
    let begin: BeginReply = meta(
        req,
        env,
        g,
        v,
        Action::Begin {
            pack_id: p.clone(),
            size: size as u32,
            lease,
        },
    )
    .await?;
    let id = begin.id;
    let encryption = begin.encryption;
    let allow_historical = begin.allow_historical_restore_epochs;
    let result: VolResult<Response> = async {
        let bucket = env.bucket("FILES").map_err(io)?;
        let key = pack_key(&g.tenant, p);
        let expected = digest_from_hex(&p.0)?;
        let hash = Rc::new(RefCell::new(Sha384::new()));
        let update = hash.clone();
        let input = req.stream().map_err(io)?;
        let stream = paced_stream(req, env, g, true, input, size)
            .await?
            .inspect_ok(move |chunk| update.borrow_mut().update(chunk));
        let object = bucket
            .put(&key, FixedLengthStream::wrap(stream, size))
            .sha384(expected.0.to_vec())
            .execute()
            .await
            .map_err(io)?;
        let actual: [u8; 48] = hash.take().finalize().into();
        if CasDigest(actual) != expected {
            return Err(Errno::EIO.into());
        }
        let (key_epoch, effective_lineage_id, entries) = verified_entries(
            &bucket,
            &key,
            size as u32,
            &encryption,
            origin_lineage_id,
            allow_historical,
        )
        .await?;
        storage(
            req,
            env,
            g,
            v,
            Action::Seal {
                pack_id: p.clone(),
                id: id.clone(),
                lease,
                key_epoch,
                origin_lineage_id: effective_lineage_id,
                entries,
                etag: object.ok_or(Errno::EIO)?.etag(),
            },
        )
        .await
    }
    .await;
    if result.is_err() {
        // SAFETY: Never call `bucket.delete(&key)` directly on the canonical `t/{t}/cas/{pack_id}`
        // key on upload error — another live writer or committed head may reference the same
        // immutable pack. Only release our reservation via `Action::Abandon` so DO-owned
        // reference-counted GC removes truly unreferenced objects safely.
        let _ = storage(
            req,
            env,
            g,
            v,
            Action::Abandon {
                pack_id: p.clone(),
                id,
            },
        )
        .await;
    }
    result
}
async fn range(bucket: &Bucket, key: &str, offset: u32, len: u32) -> VResult<worker::Object> {
    bucket
        .get(key)
        .range(worker::Range::OffsetWithLength {
            offset: offset.into(),
            length: len.into(),
        })
        .execute()
        .await
        .map_err(io)?
        .ok_or(Errno::EIO)
}
async fn range_bytes(bucket: &Bucket, key: &str, offset: u32, len: u32) -> VResult<Vec<u8>> {
    let obj = range(bucket, key, offset, len).await?;
    let bytes = obj.body().ok_or(Errno::EIO)?.bytes().await.map_err(io)?;
    if bytes.len() != len as usize {
        return Err(Errno::EIO);
    }
    Ok(bytes)
}
async fn verified_trailer(
    bucket: &Bucket,
    key: &str,
    size: u32,
) -> VResult<(u32, cowtree::KeyEpoch, Option<LineageId>, Vec<PackIndexEntry>)> {
    let footer = size
        .checked_sub(PACK_FOOTER_BYTES as u32)
        .ok_or(Errno::EIO)?;
    let (len, sha) =
        decode_pack_footer(&range_bytes(bucket, key, footer, PACK_FOOTER_BYTES as u32).await?)?;
    let payload = footer.checked_sub(len).ok_or(Errno::EIO)?;
    let trailer =
        decode_pack_trailer_bytes(&range_bytes(bucket, key, payload, len).await?, sha, payload)?;
    let trailer_lineage =
        (!trailer.origin_lineage_id.is_zero()).then_some(trailer.origin_lineage_id);
    Ok((payload, trailer.key_epoch, trailer_lineage, trailer.entries))
}

/// Reconcile optional client `X-OS-Origin-Lineage` header against the authoritative `COWP` v2 wire
/// `PackTrailer::origin_lineage_id`. Always fails closed (`EINVAL`) when:
/// - either lineage is `LineageId::ZERO`,
/// - an unencrypted pack carries any lineage, or
/// - `X-OS-Origin-Lineage` contradicts the wire trailer's `origin_lineage_id`.
pub(crate) fn reconcile_pack_origin_lineage(
    header_lineage: Option<LineageId>,
    trailer_lineage: Option<LineageId>,
    encrypted: bool,
) -> VolResult<Option<LineageId>> {
    if let Some(hl) = header_lineage
        && hl.is_zero()
    {
        return Err(Errno::EINVAL.into());
    }
    if let Some(tl) = trailer_lineage
        && tl.is_zero()
    {
        return Err(Errno::EINVAL.into());
    }
    if !encrypted {
        if header_lineage.is_some() || trailer_lineage.is_some() {
            return Err(Errno::EINVAL.into());
        }
        return Ok(None);
    }
    match trailer_lineage {
        Some(tl) => {
            if let Some(hl) = header_lineage
                && hl != tl
            {
                return Err(Errno::EINVAL.into());
            }
            Ok(Some(tl))
        }
        // Encrypted `COWP` v2 packs MUST carry a non-zero wire `PackTrailer::origin_lineage_id`;
        // never trust an optional client `X-OS-Origin-Lineage` header on its own.
        None => Err(Errno::EINVAL.into()),
    }
}
const PACK_ENC_HDR_BYTES: usize =
    PACK_ENC_SALT_BYTES as usize + PACK_ENC_ORDINAL_BYTES as usize;

/// Incremental payload verifier enforcing per-entry SHA-384 integrity plus (for encrypted
/// `PACK_FLAG_ENC_AES256GCM` entries) one uniform 32-byte `pack_salt` across the entire pack and
/// an embedded big-endian `block_ordinal` equal to each entry's exact 0-based index (`EINVAL`).
pub(crate) struct PackPayloadVerifier<'a> {
    entries: &'a [PackIndexEntry],
    index: usize,
    seen: usize,
    block: Sha384,
    hdr: [u8; PACK_ENC_HDR_BYTES],
    expected_salt: Option<[u8; PACK_ENC_SALT_BYTES as usize]>,
}

impl<'a> PackPayloadVerifier<'a> {
    pub(crate) fn new(entries: &'a [PackIndexEntry]) -> Self {
        Self {
            entries,
            index: 0,
            seen: 0,
            block: Sha384::new(),
            hdr: [0u8; PACK_ENC_HDR_BYTES],
            expected_salt: None,
        }
    }

    pub(crate) fn update(&mut self, mut input: &[u8]) -> VolResult<()> {
        while !input.is_empty() {
            let e = self.entries.get(self.index).ok_or(Errno::EIO)?;
            let n = input.len().min(e.len as usize - self.seen);
            if self.seen < PACK_ENC_HDR_BYTES {
                let copy = n.min(PACK_ENC_HDR_BYTES - self.seen);
                self.hdr[self.seen..self.seen + copy].copy_from_slice(&input[..copy]);
            }
            self.block.update(&input[..n]);
            self.seen += n;
            input = &input[n..];
            if self.seen == e.len as usize {
                let actual: [u8; 48] = std::mem::take(&mut self.block).finalize().into();
                if CasDigest(actual) != e.digest {
                    return Err(Errno::EIO.into());
                }
                if (e.flags & PACK_FLAG_ENC_AES256GCM) != 0 {
                    if (e.len as usize) < PACK_ENC_HDR_BYTES {
                        return Err(Errno::EINVAL.into());
                    }
                    let mut salt = [0u8; PACK_ENC_SALT_BYTES as usize];
                    salt.copy_from_slice(&self.hdr[..PACK_ENC_SALT_BYTES as usize]);
                    match self.expected_salt {
                        None => self.expected_salt = Some(salt),
                        Some(prev) if prev != salt => return Err(Errno::EINVAL.into()),
                        Some(_) => {}
                    }
                    let mut ord_bytes = [0u8; PACK_ENC_ORDINAL_BYTES as usize];
                    ord_bytes.copy_from_slice(
                        &self.hdr[PACK_ENC_SALT_BYTES as usize..PACK_ENC_HDR_BYTES],
                    );
                    let ordinal = u64::from_be_bytes(ord_bytes);
                    if ordinal != self.index as u64 {
                        return Err(Errno::EINVAL.into());
                    }
                }
                self.index += 1;
                self.seen = 0;
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> VolResult<()> {
        if self.index != self.entries.len() || self.seen != 0 {
            return Err(Errno::EIO.into());
        }
        Ok(())
    }
}

async fn verified_entries(
    bucket: &Bucket,
    key: &str,
    size: u32,
    encryption: &VolumeEncryptionMeta,
    header_origin_lineage_id: Option<LineageId>,
    allow_historical_restore: bool,
) -> VolResult<(cowtree::KeyEpoch, Option<LineageId>, Vec<PackIndexEntry>)> {
    let (payload, key_epoch, trailer_lineage, entries) =
        verified_trailer(bucket, key, size).await?;
    let effective_lineage = reconcile_pack_origin_lineage(
        header_origin_lineage_id,
        trailer_lineage,
        encryption.mode.is_encrypted(),
    )?;
    // Enforce Wave E IND-CPA `COWP` v2 entry flags, `raw_len == 0`, payload bounds, authoritative
    // `origin_lineage_id`, and writer `key_epoch` BEFORE streaming the payload back from R2
    // (`Action::Seal` also re-checks under the authoritative DO SQLite lock).
    validate_pack_for_encryption_with_lineage(
        encryption,
        key_epoch,
        effective_lineage,
        &entries,
        allow_historical_restore,
    )?;
    // The index authenticates locations. Independently authenticate the actual block content,
    // shared per-pack salt, and exact 0-based entry ordinals before admitting those locations.
    let mut offset = 0;
    for e in &entries {
        if e.offset != offset || e.len == 0 {
            return Err(Errno::EIO.into());
        }
        offset = offset.checked_add(e.len).ok_or(Errno::EIO)?;
    }
    if offset != payload {
        return Err(Errno::EIO.into());
    }
    if payload > 0 {
        let obj = range(bucket, key, 0, payload).await?;
        let mut stream = obj.body().ok_or(Errno::EIO)?.stream().map_err(io)?;
        let mut verifier = PackPayloadVerifier::new(&entries);
        while let Some(bytes) = stream.next().await {
            let bytes = bytes.map_err(io)?;
            verifier.update(&bytes)?;
        }
        verifier.finish()?;
    }
    Ok((key_epoch, effective_lineage, entries))
}
async fn download(
    req: &Request,
    env: &Env,
    g: &Grant,
    v: &VolumeId,
    p: &PackId,
) -> VolResult<Response> {
    let requested_range = header(req, "Range")?;
    let size: u64 = meta(
        req,
        env,
        g,
        v,
        Action::Stat {
            pack_id: p.clone(),
            read: req.method() == Method::Get,
            range: requested_range.clone(),
        },
    )
    .await?;
    let headers = Headers::new();
    headers.set("Accept-Ranges", "bytes").map_err(io)?;
    headers
        .set("Content-Type", "application/octet-stream")
        .map_err(io)?;
    headers.set("ETag", &format!("\"{}\"", p.0)).map_err(io)?;
    let (start, len, status) = if let Some(r) = requested_range {
        let Some((a, b)) = os_core::byte_range(&r, size) else {
            headers
                .set("Content-Range", &format!("bytes */{size}"))
                .map_err(io)?;
            return Ok(Response::empty()
                .map_err(io)?
                .with_headers(headers)
                .with_status(416));
        };
        headers
            .set("Content-Range", &format!("bytes {a}-{b}/{size}"))
            .map_err(io)?;
        (a, b - a + 1, 206)
    } else {
        (0, size, 200)
    };
    headers
        .set("Content-Length", &len.to_string())
        .map_err(io)?;
    let body = if req.method() == Method::Head {
        if header(req, "X-OS-Verify-Trailer")?.as_deref() == Some("1") {
            verified_trailer(
                &env.bucket("FILES").map_err(io)?,
                &pack_key(&g.tenant, p),
                size as u32,
            )
            .await?;
        }
        Response::empty().map_err(io)?
    } else {
        let object = range(
            &env.bucket("FILES").map_err(io)?,
            &pack_key(&g.tenant, p),
            start as u32,
            len as u32,
        )
        .await?;
        let input = object.body().ok_or(Errno::EIO)?.stream().map_err(io)?;
        Response::from_stream(paced_stream(req, env, g, false, input, len).await?).map_err(io)?
    };
    Ok(body.with_status(status).with_headers(headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_enc_entry(
        offset: u32,
        salt: [u8; 32],
        ordinal: u64,
        body: &[u8],
    ) -> (PackIndexEntry, Vec<u8>) {
        let mut stored = Vec::with_capacity(40 + body.len());
        stored.extend_from_slice(&salt);
        stored.extend_from_slice(&ordinal.to_be_bytes());
        stored.extend_from_slice(body);
        let digest = CasDigest(Sha384::digest(&stored).into());
        let entry = PackIndexEntry {
            digest,
            offset,
            len: stored.len() as u32,
            raw_len: 0,
            flags: PACK_FLAG_ENC_AES256GCM,
        };
        (entry, stored)
    }

    fn verify_chunked(entries: &[PackIndexEntry], payload: &[u8], chunk_sz: usize) -> VolResult<()> {
        let mut v = PackPayloadVerifier::new(entries);
        for chunk in payload.chunks(chunk_sz) {
            v.update(chunk)?;
        }
        v.finish()
    }

    #[test]
    fn encrypted_pack_verifier_checks_shared_salt_and_exact_ordinals() {
        let salt_a = [0x11u8; 32];
        let salt_b = [0x22u8; 32];
        let body = [0xABu8; 24];

        let (e0, b0) = make_enc_entry(0, salt_a, 0, &body);
        let (e1, b1) = make_enc_entry(e0.len, salt_a, 1, &body);
        let mut ok_payload = Vec::new();
        ok_payload.extend_from_slice(&b0);
        ok_payload.extend_from_slice(&b1);
        for chunk_sz in [1, 7, 13, 40, ok_payload.len()] {
            assert_eq!(verify_chunked(&[e0.clone(), e1.clone()], &ok_payload, chunk_sz), Ok(()));
        }

        // Mismatched pack_salt on entry 1 (with valid SHA-384 digest) -> EINVAL!
        let (bad_salt_e1, bad_salt_b1) = make_enc_entry(e0.len, salt_b, 1, &body);
        let mut bad_salt_payload = b0.clone();
        bad_salt_payload.extend_from_slice(&bad_salt_b1);
        assert_eq!(
            verify_chunked(&[e0.clone(), bad_salt_e1], &bad_salt_payload, 9),
            Err(VolErr::new(Errno::EINVAL))
        );

        // Wrong ordinal on entry 0 (1 instead of 0) -> EINVAL!
        let (bad_ord0, bad_ord0_b) = make_enc_entry(0, salt_a, 1, &body);
        assert_eq!(
            verify_chunked(&[bad_ord0], &bad_ord0_b, 5),
            Err(VolErr::new(Errno::EINVAL))
        );

        // Wrong ordinal on entry 1 (0 or 2 instead of 1) -> EINVAL!
        for bad_ord in [0u64, 2u64] {
            let (bad_e1, bad_b1) = make_enc_entry(e0.len, salt_a, bad_ord, &body);
            let mut p = b0.clone();
            p.extend_from_slice(&bad_b1);
            assert_eq!(
                verify_chunked(&[e0.clone(), bad_e1], &p, 11),
                Err(VolErr::new(Errno::EINVAL))
            );
        }

        // Corrupt byte (SHA-384 mismatch) -> EIO!
        let mut corrupt = ok_payload.clone();
        corrupt[45] ^= 0xFF;
        assert_eq!(
            verify_chunked(&[e0, e1], &corrupt, 16),
            Err(VolErr::new(Errno::EIO))
        );

        // Plaintext entry unaffected.
        let pt = b"hello-plaintext-sysroot-block";
        let pt_entry = PackIndexEntry {
            digest: CasDigest(Sha384::digest(pt).into()),
            offset: 0,
            len: pt.len() as u32,
            raw_len: pt.len() as u32,
            flags: 0,
        };
        assert_eq!(verify_chunked(&[pt_entry], pt, 4), Ok(()));
    }

    #[test]
    fn wer4_h5_reconcile_pack_origin_lineage_fails_closed() {
        let lin_a = lineage_id_from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();
        let lin_b = lineage_id_from_hex("1112131415161718191a1b1c1d1e1f20").unwrap();
        // Wire trailer lineage is authoritative when supplied; matching header succeeds.
        assert_eq!(
            reconcile_pack_origin_lineage(None, Some(lin_a), true),
            Ok(Some(lin_a))
        );
        assert_eq!(
            reconcile_pack_origin_lineage(Some(lin_a), Some(lin_a), true),
            Ok(Some(lin_a))
        );
        // Contradicting X-OS-Origin-Lineage header MUST fail closed with EINVAL.
        assert_eq!(
            reconcile_pack_origin_lineage(Some(lin_b), Some(lin_a), true),
            Err(VolErr::new(Errno::EINVAL))
        );
        // Zero lineage rejected in either position.
        assert_eq!(
            reconcile_pack_origin_lineage(Some(LineageId::ZERO), Some(lin_a), true),
            Err(VolErr::new(Errno::EINVAL))
        );
        assert_eq!(
            reconcile_pack_origin_lineage(None, Some(LineageId::ZERO), true),
            Err(VolErr::new(Errno::EINVAL))
        );
        // Missing wire trailer lineage on encrypted pack MUST fail closed even with header set.
        assert_eq!(
            reconcile_pack_origin_lineage(None, None, true),
            Err(VolErr::new(Errno::EINVAL))
        );
        assert_eq!(
            reconcile_pack_origin_lineage(Some(lin_a), None, true),
            Err(VolErr::new(Errno::EINVAL))
        );
        // Unencrypted packs reject any lineage.
        assert_eq!(reconcile_pack_origin_lineage(None, None, false), Ok(None));
        assert_eq!(
            reconcile_pack_origin_lineage(None, Some(lin_a), false),
            Err(VolErr::new(Errno::EINVAL))
        );
        assert_eq!(
            reconcile_pack_origin_lineage(Some(lin_a), None, false),
            Err(VolErr::new(Errno::EINVAL))
        );
    }

    #[test]
    fn filter_approved_member_keys_enforces_genesis_caller_only_and_approved_intersection() {
        let mk_member = |uid: u32, name: &str, kem: &str, dsa: &str| VolumeMemberKey {
            uid,
            user_id: format!("usr-{name}"),
            principal_kind: "user".into(),
            key_version: 1,
            ml_kem_1024_pk_b64: format!("kem-{name}"),
            kem_kid_hex: kem.into(),
            ml_dsa_87_pk_b64: format!("dsa-{name}"),
            dsa_kid_hex: dsa.into(),
            sa_kid: None,
        };
        let mk_granter = |uid: u32, name: &str, dsa: &str| VolumeGranterKey {
            uid: Some(uid),
            user_id: format!("usr-{name}"),
            principal_kind: "user".into(),
            ml_dsa_87_pk_b64: format!("dsa-{name}"),
            dsa_kid_hex: dsa.into(),
            active: true,
        };
        let directory = VolumeMembersKeysResponse {
            volume: "vol-shared".into(),
            tenant: "org-acme".into(),
            members: vec![
                mk_member(1001, "alice", "kem_alice", "dsa_alice"),
                mk_member(1002, "bob_new", "kem_bob_new", "dsa_bob_new"),
                mk_member(1003, "carol", "kem_carol", "dsa_carol"),
                mk_member(1004, "dave_rev", "kem_dave", "dsa_dave"),
            ],
            granters: vec![
                mk_granter(1001, "alice", "dsa_alice"),
                mk_granter(1002, "bob_new", "dsa_bob_new"),
                mk_granter(1003, "carol", "dsa_carol"),
                mk_granter(1004, "dave_rev", "dsa_dave"),
            ],
        };

        // 1. Genesis (`wrap_count == 0`): caller-only (Alice), excluding Bob, Carol, Dave.
        let genesis = ActiveWrapHoldersReply::default();
        let g_out =
            filter_approved_member_keys(directory.clone(), &genesis, &["kem_alice".to_owned()]);
        let g_kids: Vec<&str> = g_out
            .members
            .iter()
            .map(|m| m.kem_kid_hex.as_str())
            .collect();
        assert_eq!(g_kids, vec!["kem_alice"]);

        // 2. Existing volume (`wrap_count > 0`): intersect strictly with
        //    `active_kids ∪ pending_replacement_kids`, stripping revoked Dave AND unapproved Carol!
        let existing = ActiveWrapHoldersReply {
            wrap_count: 2,
            initialized: true,
            volume_exists: true,
            is_encrypted: true,
            active_kids: vec!["kem_alice".into()],
            pending_replacement_kids: vec!["kem_bob_new".into()],
            revoked_kids: vec!["kem_dave".into()],
            rekey_required: true,
            origin_lineage_id_hex: Some("11".repeat(16)),
            key_epoch: 1,
            caller_active_wrap: None,
        };
        let e_out =
            filter_approved_member_keys(directory.clone(), &existing, &["kem_alice".to_owned()]);
        let e_kids: Vec<&str> = e_out
            .members
            .iter()
            .map(|m| m.kem_kid_hex.as_str())
            .collect();
        assert_eq!(e_kids, vec!["kem_alice", "kem_bob_new"]);
        // Signing-only `granters` history still retains Dave (marked inactive) for wrap verification.
        assert!(e_out
            .granters
            .iter()
            .any(|g| g.dsa_kid_hex == "dsa_dave" && !g.active));

        // 3. Last holder revoked (`wrap_count == 0`, `initialized == true`): MUST fail closed
        //    (empty recipients), NEVER reopen genesis caller-only rule!
        let all_revoked = ActiveWrapHoldersReply {
            wrap_count: 0,
            initialized: true,
            volume_exists: true,
            is_encrypted: true,
            active_kids: Vec::new(),
            pending_replacement_kids: Vec::new(),
            revoked_kids: vec!["kem_dave".into()],
            rekey_required: true,
            origin_lineage_id_hex: Some("11".repeat(16)),
            key_epoch: 1,
            caller_active_wrap: None,
        };
        assert!(!all_revoked.is_uninitialized_genesis());
        let r_out = filter_approved_member_keys(directory, &all_revoked, &["kem_carol".to_owned()]);
        assert!(
            r_out.members.is_empty(),
            "revoking last holder must never reopen caller-only genesis"
        );
    }

    #[test]
    fn phase5_factory_reset_http_req_validation_and_resp_schema() {
        let min_ok = parse_factory_reset_http_req(
            br#"{"volume_id":"vol-var-1","confirm":"FACTORY-RESET"}"#,
            None,
            None,
        )
        .unwrap();
        assert_eq!(min_ok.volume_id.0, "vol-var-1");
        assert_eq!(min_ok.tenant, None);
        assert!(!min_ok.force_evict_readers);
        assert!(min_ok.new_head.is_none());
        assert!(min_ok.new_nodes.is_empty());
        assert!(min_ok.initial_epoch.is_none());

        let full_ok = parse_factory_reset_http_req(
            br#"{"volume_id":"vol-var-1","tenant":"u1000","confirm":"FACTORY-RESET","force_evict_readers":true}"#,
            Some("vol-var-1"),
            Some("u1000"),
        )
        .unwrap();
        assert_eq!(full_ok.tenant.as_deref(), Some("u1000"));
        assert!(full_ok.force_evict_readers);

        // Wrong or missing confirm rejected (`EINVAL`).
        for bad in [
            br#"{"volume_id":"vol-var-1","confirm":"factory-reset"}"#.as_slice(),
            br#"{"volume_id":"vol-var-1","confirm":""}"#.as_slice(),
            br#"{"volume_id":"vol-var-1"}"#.as_slice(),
            br#"{"volume_id":"vol-var-1","confirm":"FACTORY-RESET","unknown":1}"#.as_slice(),
            br#"{"volume_id":"../escape","confirm":"FACTORY-RESET"}"#.as_slice(),
        ] {
            assert_eq!(
                parse_factory_reset_http_req(bad, None, None).unwrap_err(),
                Errno::EINVAL
            );
        }
        // Conflicting header volume or tenant rejected (`EINVAL`).
        assert_eq!(
            parse_factory_reset_http_req(
                br#"{"volume_id":"vol-var-1","confirm":"FACTORY-RESET"}"#,
                Some("vol-other"),
                None,
            )
            .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            parse_factory_reset_http_req(
                br#"{"volume_id":"vol-var-1","tenant":"u1000","confirm":"FACTORY-RESET"}"#,
                None,
                Some("org-other"),
            )
            .unwrap_err(),
            Errno::EINVAL
        );

        let lin = lineage_id_from_hex("0102030405060708090a0b0c0d0e0f10").unwrap();
        let resp_json = serde_json::to_value(FactoryResetHttpResp {
            ok: true,
            tenant: "u1000".into(),
            volume_id: "vol-var-1".into(),
            purged_wraps: 3,
            purged_snapshots: 2,
            purged_keyrings: 1,
            new_incarnation: 5,
            new_origin_lineage_id: Some(lin),
        })
        .unwrap();
        assert_eq!(
            resp_json,
            serde_json::json!({
                "ok": true,
                "tenant": "u1000",
                "volume_id": "vol-var-1",
                "purged_wraps": 3,
                "purged_snapshots": 2,
                "purged_keyrings": 1,
                "new_incarnation": 5,
                "new_origin_lineage_id": "0102030405060708090a0b0c0d0e0f10",
            })
        );
        let resp_none = serde_json::to_value(FactoryResetHttpResp {
            ok: true,
            tenant: "u1000".into(),
            volume_id: "vol-var-1".into(),
            purged_wraps: 1,
            purged_snapshots: 0,
            purged_keyrings: 0,
            new_incarnation: 6,
            new_origin_lineage_id: None,
        })
        .unwrap();
        assert!(resp_none["new_origin_lineage_id"].is_null());
    }
}
