mod api;
mod auth;
mod cloud_data;
mod cloudfs;
mod cloudfs_claims;
mod cluster_do;
mod cluster_gateway;
mod commands;
pub use cluster_do::ClusterState;
mod compiler;
mod creds;
mod db;
mod dek_requests;
mod dev;
mod executor;
mod fds;
mod files;
mod guests;
mod iam;
mod identity;
mod jobs;
mod machine;
mod net_gateway;
mod node_auth;
mod overlay_do;
mod overlay_gateway;
pub use overlay_do::OverlayRelay;
mod pack_gateway;
mod registry;
mod registry_do;
mod storage_do;
pub use storage_do::StorageVolume;
mod placement;
mod procfs;
mod procs;
mod provider_policy;
mod resources;
mod runner;
mod store;
mod streams;
mod sys;
mod system;
mod tenancy;
mod usr;
mod varlink;
mod ws_channels;
pub use compiler::{ModuleCompiler, ModuleCompilerV2};
use files::error_response;
pub use machine::Machine;
pub use runner::{JobRunner, JobRunnerV2};
pub use store::OsAuthority;
use worker::*;

/// Start a Durable Object-managed container (`scheduling_policy = "durable_object"`) by resolving
/// `container.images.<image_alias>` and passing a plain `{ image, instance, enableInternet }`
/// JS object directly to `container.start(opts)`.
///
/// Constructing a plain `js_sys::Object` avoids `worker = "=0.9.0"`'s broken
/// `From<ContainerStartupOptions> for Object` wrapper (which leaks empty `entrypoint: []` and
/// `env: Map {}` because its `delete_property` guards are inverted, and lacks `image`/`instance`).
pub(crate) fn start_managed_container(
    container: &worker::Container,
    image_alias: &str,
    instance: &str,
    enable_internet: bool,
) -> Result<()> {
    use wasm_bindgen::{JsCast, JsValue};

    let images = js_sys::Reflect::get(container.as_ref(), &JsValue::from_str("images"))
        .map_err(|e| Error::RustError(format!("Container images lookup failed: {e:?}")))?;
    let image = if images.is_object() && !images.is_null() {
        js_sys::Reflect::get(&images, &JsValue::from_str(image_alias)).map_err(|e| {
            Error::RustError(format!(
                "Container image '{image_alias}' lookup failed: {e:?}"
            ))
        })?
    } else {
        JsValue::UNDEFINED
    };
    let Some(image_ref) = image.as_string().filter(|s| !s.is_empty()) else {
        return Err(Error::RustError(format!(
            "Container image '{image_alias}' is not configured on container.images"
        )));
    };

    let opts = js_sys::Object::new();
    js_sys::Reflect::set(
        &opts,
        &JsValue::from_str("image"),
        &JsValue::from_str(&image_ref),
    )
    .map_err(|e| Error::RustError(format!("Container startup image option failed: {e:?}")))?;
    js_sys::Reflect::set(
        &opts,
        &JsValue::from_str("instance"),
        &JsValue::from_str(instance),
    )
    .map_err(|e| Error::RustError(format!("Container startup instance option failed: {e:?}")))?;
    js_sys::Reflect::set(
        &opts,
        &JsValue::from_str("enableInternet"),
        &JsValue::from_bool(enable_internet),
    )
    .map_err(|e| {
        Error::RustError(format!(
            "Container startup enableInternet option failed: {e:?}"
        ))
    })?;

    let start_fn = js_sys::Reflect::get(container.as_ref(), &JsValue::from_str("start"))
        .map_err(|e| Error::RustError(format!("Container start lookup failed: {e:?}")))?;
    let start_fn: js_sys::Function = start_fn
        .dyn_into()
        .map_err(|_| Error::RustError("Container start is not a function".into()))?;
    start_fn
        .call1(container.as_ref(), &opts)
        .map_err(|e| Error::RustError(format!("Container start failed: {e:?}")))?;
    Ok(())
}

/// Strip any client-supplied `X-OS-Internal-*` headers at the Worker edge so secondary
/// Durable Objects can trust Worker-injected caller authorization headers.
fn strip_internal_headers(req: Request) -> Result<Request> {
    let has_internal = req
        .headers()
        .entries()
        .any(|(name, _)| name.to_ascii_lowercase().starts_with("x-os-internal-"));
    if !has_internal {
        return Ok(req);
    }
    let headers = Headers::new();
    for (name, value) in req.headers().entries() {
        if !name.to_ascii_lowercase().starts_with("x-os-internal-") {
            headers.append(&name, &value)?;
        }
    }
    let init = web_sys::RequestInit::new();
    init.set_headers(&headers.0.into());
    let cleaned = web_sys::Request::new_with_request_and_init(req.inner(), &init)
        .map_err(|e| Error::RustError(format!("{e:?}")))?;
    Ok(cleaned.into())
}

/// Ask the primary `AUTHORITY("filesystem")` DO to authorize a request targeting a named
/// `cloudfs` sysroot DO (`X-OS-Sysroot`) and verify exact monotonic `X-OS-Sysroot-Generation`
/// parity. Returns `(AuthorizedSysroot, raw_json, claim_generation)` on success, or an error
/// HTTP `Response` (including `409 stale_claim_generation`) to return immediately to the caller.
pub(crate) async fn authorize_sysroot_edge(
    env: &Env,
    req: &Request,
    sysroot_id: &str,
    expected_generation: u64,
    credential: Option<&str>,
) -> Result<std::result::Result<(tenancy::AuthorizedSysroot, String, u64), Response>> {
    let cookie = req.headers().get("Cookie")?;
    let instance = req.headers().get("X-OS-Instance")?;
    authorize_sysroot_edge_parts(
        env,
        cookie.as_deref(),
        instance.as_deref(),
        sysroot_id,
        expected_generation,
        credential,
    )
    .await
}

pub(crate) async fn authorize_sysroot_edge_parts(
    env: &Env,
    cookie: Option<&str>,
    instance: Option<&str>,
    sysroot_id: &str,
    expected_generation: u64,
    credential: Option<&str>,
) -> Result<std::result::Result<(tenancy::AuthorizedSysroot, String, u64), Response>> {
    if let Err(err) = cloudfs_claims::validate_explicit_sysroot(Some(sysroot_id)) {
        return Ok(Err(cloudfs_claims::header_error_response(err)?));
    }
    if expected_generation == 0 || expected_generation > i64::MAX as u64 {
        return Ok(Err(cloudfs_claims::header_error_response((
            400,
            "EINVAL",
            "invalid_sysroot_generation_header",
        ))?));
    }
    let headers = Headers::new();
    if let Some(cookie) = cookie {
        headers.set("Cookie", cookie)?;
    }
    if let Some(instance) = instance {
        headers.set("X-OS-Instance", instance)?;
    }
    headers.set("Content-Type", "application/json")?;
    let body = serde_json::json!({
        "sysroot_id": sysroot_id,
        "credential": credential,
        "expected_generation": expected_generation,
    })
    .to_string();
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body)));
    let sub = Request::new_with_init("https://authority/internal/cloud/authorize-sysroot", &init)?;
    let mut resp = env
        .durable_object("AUTHORITY")?
        .id_from_name("filesystem")?
        .get_stub()?
        .fetch_with_request(sub)
        .await?;
    if resp.status_code() != 200 {
        return Ok(Err(resp));
    }
    let verified_gen = match cloudfs_claims::parse_generation_header(
        resp.headers()
            .get(cloudfs_claims::HDR_INTERNAL_CLAIM_GEN)?
            .as_deref(),
    ) {
        Ok(g) if g == expected_generation => g,
        _ => {
            return Ok(Err(Response::from_json(&serde_json::json!({
                "errno": "ESTALE",
                "error": "stale_claim_generation",
                "expected": serde_json::Value::Null,
                "received": expected_generation,
            }))?
            .with_status(409)));
        }
    };
    let raw = resp.text().await?;
    let auth: tenancy::AuthorizedSysroot = serde_json::from_str(&raw)
        .map_err(|e| Error::RustError(format!("invalid authorize-sysroot response: {e}")))?;
    if auth.sysroot_id != sysroot_id
        || auth.sysroot_id == abi::sysroot::DEFAULT_SYSROOT_ID
        || auth.do_name != os_cloud_iam::tenancy::cloudfs_do_name(sysroot_id)
    {
        return Ok(Err(api::errno_reply(&abi::Errno::EACCES.into()).response()?));
    }
    Ok(Ok((auth, raw, verified_gen)))
}

/// Ask primary `AUTHORITY("filesystem")` to re-validate live org/sysroot IAM and exact
/// monotonic + hex generation for an active secondary `JobRunner` task (R4 H1).
/// Returns the monotonically merged `AuthorizedSysroot` (`read_only` may only tighten).
pub(crate) async fn authorize_sysroot_job_edge(
    env: &Env,
    ext: &tenancy::AuthorizedSysroot,
    expected_generation: u64,
    prior_read_only: bool,
) -> Result<std::result::Result<tenancy::AuthorizedSysroot, Response>> {
    if let Err(err) = cloudfs_claims::validate_explicit_sysroot(Some(&ext.sysroot_id)) {
        return Ok(Err(cloudfs_claims::header_error_response(err)?));
    }
    if expected_generation == 0 || expected_generation > i64::MAX as u64 {
        return Ok(Err(cloudfs_claims::header_error_response((
            400,
            "EINVAL",
            "invalid_sysroot_generation_header",
        ))?));
    }
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    let expected_sa_uid = ext.sa_principal.as_ref().map(|_| ext.uid);
    let body = serde_json::json!({
        "sysroot_id": ext.sysroot_id,
        "expected_generation": expected_generation,
        "expected_hex_gen": ext.generation,
        "cloud_uid": ext.cloud_uid,
        "sa_principal": ext.sa_principal,
        "expected_sa_uid": expected_sa_uid,
        "ns": ext.ns,
        "read_only": ext.read_only || prior_read_only,
    })
    .to_string();
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body)));
    let sub =
        Request::new_with_init("https://authority/internal/cloud/authorize-sysroot-job", &init)?;
    let mut resp = env
        .durable_object("AUTHORITY")?
        .id_from_name("filesystem")?
        .get_stub()?
        .fetch_with_request(sub)
        .await?;
    if resp.status_code() != 200 {
        return Ok(Err(resp));
    }
    let verified_gen = match cloudfs_claims::parse_generation_header(
        resp.headers()
            .get(cloudfs_claims::HDR_INTERNAL_CLAIM_GEN)?
            .as_deref(),
    ) {
        Ok(g) if g == expected_generation => g,
        _ => {
            return Ok(Err(api::errno_reply(&abi::Errno::ESTALE.into()).response()?));
        }
    };
    #[derive(serde::Deserialize)]
    struct JobAuthReply {
        read_only: bool,
        claim_generation: u64,
        generation: String,
        uid: u32,
        gid: u32,
        groups: Vec<u32>,
        root_squashed: bool,
    }
    let raw_reply = resp.text().await?;
    let Ok(reply) = serde_json::from_str::<JobAuthReply>(&raw_reply) else {
        return Ok(Err(api::errno_reply(&abi::Errno::EACCES.into()).response()?));
    };
    if reply.generation != ext.generation || reply.claim_generation != verified_gen {
        return Ok(Err(api::errno_reply(&abi::Errno::ESTALE.into()).response()?));
    }
    if expected_sa_uid.is_some_and(|exp| reply.uid != exp) {
        return Ok(Err(api::errno_reply(&abi::Errno::EACCES.into()).response()?));
    }
    let mut merged = ext.clone();
    merged.read_only = ext.read_only || prior_read_only || reply.read_only;
    merged.uid = reply.uid;
    merged.gid = reply.gid;
    merged.groups = reply.groups;
    merged.root_squashed = reply.root_squashed;
    merged.credential = None;
    Ok(Ok(merged))
}

/// Require an explicit, non-default `X-OS-Sysroot` header (`400` if missing, `403` if retired
/// `sr:default:default:default`).
pub(crate) fn requested_sysroot(req: &Request) -> Result<std::result::Result<String, Response>> {
    let raw = req.headers().get("X-OS-Sysroot")?;
    match cloudfs_claims::validate_explicit_sysroot(raw.as_deref()) {
        Ok(id) => Ok(Ok(id.to_owned())),
        Err(err) => Ok(Err(cloudfs_claims::header_error_response(err)?)),
    }
}

/// Require a valid positive base-10 `X-OS-Sysroot-Generation` header (`400` if missing/invalid).
pub(crate) fn requested_sysroot_generation(
    req: &Request,
) -> Result<std::result::Result<u64, Response>> {
    let raw = req.headers().get(cloudfs_claims::SYSROOT_GENERATION_HEADER)?;
    match cloudfs_claims::parse_generation_header(raw.as_deref()) {
        Ok(g) => Ok(Ok(g)),
        Err(err) => Ok(Err(cloudfs_claims::header_error_response(err)?)),
    }
}

async fn route_cloudfs(mut req: Request, env: &Env) -> Result<Response> {
    let sysroot_id = match requested_sysroot(&req)? {
        Ok(id) => id,
        Err(resp) => return Ok(resp),
    };
    let expected_generation = match requested_sysroot_generation(&req)? {
        Ok(g) => g,
        Err(resp) => return Ok(resp),
    };
    if req
        .headers()
        .get("Content-Length")?
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > abi::BATCH_BYTES)
    {
        return api::errno_reply(&abi::Errno::E2BIG.into()).response();
    }
    use futures_util::StreamExt;
    let mut body = Vec::new();
    let mut stream = req.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > abi::BATCH_BYTES as usize - body.len() {
            return api::errno_reply(&abi::Errno::E2BIG.into()).response();
        }
        body.extend_from_slice(&chunk);
    }
    let Ok(body_text) = String::from_utf8(body) else {
        return api::errno_reply(&abi::Errno::EINVAL.into()).response();
    };
    let Ok(body_val) = serde_json::from_str::<serde_json::Value>(&body_text) else {
        return api::errno_reply(&abi::Errno::EINVAL.into()).response();
    };
    let cred = body_val
        .get("credential")
        .and_then(serde_json::Value::as_str);
    let (auth, raw_auth, claim_gen) =
        match authorize_sysroot_edge(env, &req, &sysroot_id, expected_generation, cred).await? {
            Ok(ok) => ok,
            Err(resp) => return Ok(resp),
        };
    let headers = Headers::new();
    headers.set("Content-Type", "application/json")?;
    headers.set("Content-Length", &body_text.len().to_string())?;
    if let Some(cookie) = req.headers().get("Cookie")? {
        headers.set("Cookie", &cookie)?;
    }
    if let Some(instance) = req.headers().get("X-OS-Instance")? {
        headers.set("X-OS-Instance", &instance)?;
    }
    headers.set(tenancy::HDR_INTERNAL_SYSROOT, &auth.sysroot_id)?;
    headers.set(tenancy::HDR_INTERNAL_CALLER, &raw_auth)?;
    headers.set(
        cloudfs_claims::HDR_INTERNAL_CLAIM_GEN,
        &claim_gen.to_string(),
    )?;
    headers.set(
        tenancy::HDR_INTERNAL_RO,
        if auth.read_only { "1" } else { "0" },
    )?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body_text)));
    let fwd = Request::new_with_init("https://authority/api/fs", &init)?;
    env.durable_object("AUTHORITY")?
        .id_from_name(&auth.do_name)?
        .get_stub()?
        .fetch_with_request(fwd)
        .await
}

/// Route `POST /api/sys`:
/// - Neither `X-OS-Sysroot` nor `X-OS-Sysroot-Generation` -> primary `AUTHORITY("filesystem")`.
/// - Partial, blank, or malformed claim headers -> HTTP `400` (never fall through to primary).
/// - Retired `DEFAULT_SYSROOT_ID` (`sr:default:default:default`) -> HTTP `403`.
/// - Valid `(sysroot_id, expected_generation)` pair -> authorize at primary via
///   [`authorize_sysroot_edge`] (returning `409 stale_claim_generation` on mismatch) and forward
///   to `AUTHORITY(auth.do_name)` with verified `X-OS-Internal-*` caller headers so named claims
///   NEVER execute against primary `AUTHORITY("filesystem")`.
async fn route_sys(mut req: Request, env: &Env) -> Result<Response> {
    let raw_sr = req.headers().get("X-OS-Sysroot")?;
    let raw_gen = req
        .headers()
        .get(cloudfs_claims::SYSROOT_GENERATION_HEADER)?;
    let Some((sysroot_id, expected_generation)) =
        (match files::classify_claim_headers(raw_sr.as_deref(), raw_gen.as_deref()) {
            Ok(claim) => claim,
            Err(err) => return cloudfs_claims::header_error_response(err),
        })
    else {
        return env
            .durable_object("AUTHORITY")?
            .id_from_name("filesystem")?
            .get_stub()?
            .fetch_with_request(req)
            .await;
    };
    if req
        .headers()
        .get("Content-Length")?
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|len| len > abi::BATCH_BYTES)
    {
        return api::errno_reply(&abi::Errno::E2BIG.into()).response();
    }
    use futures_util::StreamExt;
    let mut body = Vec::new();
    let mut stream = req.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > abi::BATCH_BYTES as usize - body.len() {
            return api::errno_reply(&abi::Errno::E2BIG.into()).response();
        }
        body.extend_from_slice(&chunk);
    }
    let Ok(body_text) = String::from_utf8(body) else {
        return api::errno_reply(&abi::Errno::EINVAL.into()).response();
    };
    let Ok(body_val) = serde_json::from_str::<serde_json::Value>(&body_text) else {
        return api::errno_reply(&abi::Errno::EINVAL.into()).response();
    };
    let header_token = req
        .headers()
        .get("X-Process-Token")?
        .filter(|t| !t.is_empty());
    let batch_token = body_val
        .get("proc")
        .or_else(|| body_val.get("process"))
        .and_then(serde_json::Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_owned);
    if let (Some(a), Some(b)) = (&header_token, &batch_token)
        && a != b
    {
        return api::errno_reply(&abi::Error::because(
            abi::Errno::EPERM,
            "not this process's token",
        ))
        .response();
    }
    let cred = batch_token.as_deref().or(header_token.as_deref());
    let (auth, raw_auth, claim_gen) =
        match authorize_sysroot_edge(env, &req, &sysroot_id, expected_generation, cred).await? {
            Ok(ok) => ok,
            Err(resp) => return Ok(resp),
        };
    let headers = Headers::new();
    for (name, value) in req.headers().entries() {
        let lower = name.to_ascii_lowercase();
        if lower.starts_with("x-os-internal-") || lower == "content-length" {
            continue;
        }
        headers.append(&name, &value)?;
    }
    headers.set("Content-Type", "application/json")?;
    headers.set("Content-Length", &body_text.len().to_string())?;
    headers.set(tenancy::HDR_INTERNAL_SYSROOT, &auth.sysroot_id)?;
    headers.set(tenancy::HDR_INTERNAL_CALLER, &raw_auth)?;
    headers.set(
        cloudfs_claims::HDR_INTERNAL_CLAIM_GEN,
        &claim_gen.to_string(),
    )?;
    headers.set(
        tenancy::HDR_INTERNAL_RO,
        if auth.read_only { "1" } else { "0" },
    )?;
    let url = req.url()?;
    let target_url = match url.query() {
        Some(q) if !q.is_empty() => format!("https://authority/api/sys?{q}"),
        _ => "https://authority/api/sys".to_owned(),
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(wasm_bindgen::JsValue::from_str(&body_text)));
    let fwd = Request::new_with_init(&target_url, &init)?;
    env.durable_object("AUTHORITY")?
        .id_from_name(&auth.do_name)?
        .get_stub()?
        .fetch_with_request(fwd)
        .await
}

fn with_security_headers(mut resp: Response) -> Result<Response> {
    let headers = Headers::new();
    for (name, value) in resp.headers().entries() {
        headers.append(&name, &value)?;
    }
    headers.set("Cache-Control", "private, no-store")?;
    headers.set("Vary", "Cookie")?;
    headers.set("X-Content-Type-Options", "nosniff")?;
    resp = resp.with_headers(headers);
    Ok(resp)
}

#[event(fetch)]
pub async fn main(req: Request, env: Env, ctx: Context) -> Result<Response> {
    let req = strip_internal_headers(req)?;
    let path = req.url()?.path().to_string();
    if path == "/v2" || path.starts_with("/v2/") {
        return registry::gateway(req, &env).await;
    }
    if path == "/api/cluster" || path.starts_with("/api/cluster/") {
        return cluster_gateway::gateway(req, &env).await;
    }
    if path == "/api/net" || path.starts_with("/api/net/") {
        return net_gateway::gateway(req, &env, &ctx).await;
    }
    if path == "/api/overlay" || path.starts_with("/api/overlay/") {
        return overlay_gateway::gateway(req, &env).await;
    }
    if path == "/api/service-auth" {
        return node_auth::gateway(req, &env).await;
    }
    if path == "/api/varlink/openapi" {
        let resp = varlink::handle_openapi(&req)?;
        return with_security_headers(resp);
    }
    if path == "/api/varlink/authorize" {
        let req_url = req.url()?;
        let origin = req.headers().get("Origin")?;
        let has_cookie = auth::cookie_token(&req, auth::COOKIE).is_some()
            || auth::cookie_token(&req, auth::GUEST_COOKIE).is_some();
        if (origin.is_some() || has_cookie) && !auth::origin_matches_request(&req, &req_url)? {
            return error_response("Write requests must originate from this site", 403);
        }
        let resp = env
            .durable_object("AUTHORITY")?
            .id_from_name("filesystem")?
            .get_stub()?
            .fetch_with_request(req)
            .await?;
        return with_security_headers(resp);
    }
    // Cookie-less `X-Process-Token` requests on `/api/volumes/*`, `/api/cloud/*`, `/api/fs`,
    // and `/api/fs/data`, plus public token-exchange endpoints `/api/cloud/auth/*` and
    // `/api/cloud/oidc/*`, bypass guest-cookie injection while still enforcing same-origin CSRF
    // whenever `Origin` is present.
    let no_cookies = auth::cookie_token(&req, auth::COOKIE).is_none()
        && auth::cookie_token(&req, auth::GUEST_COOKIE).is_none();
    let cookieless_token = req
        .headers()
        .get("X-Process-Token")?
        .is_some_and(|t| !t.is_empty())
        && no_cookies;
    let cookieless_cloud_exchange = no_cookies
        && (path.starts_with("/api/cloud/auth/") || path.starts_with("/api/cloud/oidc/"));
    // CloudFS carries ServiceAuth in its filesystem protocol envelope.
    let cookieless_fs = no_cookies
        && req.method() == Method::Post
        && matches!(path.as_str(), "/api/fs" | "/api/fs/data");
    if (cookieless_token
        && (path.starts_with("/api/volumes/")
            || (path == "/api/file" && matches!(req.method(), Method::Get | Method::Head))
            || (path == "/api/srv" && req.method() == Method::Get)
            || path == "/api/cloud"
            || path.starts_with("/api/cloud/")
            || path == "/api/ws"
            || path.starts_with("/api/ws/")))
        || cookieless_fs
        || cookieless_cloud_exchange
    {
        let req_url = req.url()?;
        if !auth::optional_origin_matches_request(&req, &req_url)? {
            return error_response("Write requests must originate from this site", 403);
        }
        let resp = match (req.method(), path.as_str()) {
            (_, p) if p.starts_with("/api/volumes/") => pack_gateway::gateway(req, &env).await?,
            (Method::Get | Method::Head, "/api/file") => files::read(req, &env).await?,
            (Method::Get, "/api/srv") => files::srv_read(req, &env).await?,
            (Method::Post, "/api/fs/data") => cloud_data::gateway(req, &env).await?,
            (Method::Post, "/api/fs") => route_cloudfs(req, &env).await?,
            _ => {
                let is_upgrade = req
                    .headers()
                    .get("Upgrade")?
                    .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
                let resp = env
                    .durable_object("AUTHORITY")?
                    .id_from_name("filesystem")?
                    .get_stub()?
                    .fetch_with_request(req)
                    .await?;
                if is_upgrade {
                    return Ok(resp);
                }
                resp
            }
        };
        return with_security_headers(resp);
    }
    if !path.starts_with("/api/") {
        return system::route(req, &env).await;
    }
    // The page's line for changes: a WebSocket, which carries the session cookie, so only this
    // site may open one; its reply goes back as the authority made it.
    if path == "/api/events" || path == "/api/ws" || path.starts_with("/api/ws/") {
        let is_upgrade = req
            .headers()
            .get("Upgrade")?
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        let req_url = req.url()?;
        let needs_origin = is_upgrade || !matches!(req.method(), Method::Get | Method::Head);
        if needs_origin && !auth::origin_matches_request(&req, &req_url)? {
            return error_response("WebSocket/channel requests must originate from this site", 403);
        }
        if is_upgrade || path == "/api/events" {
            return env
                .durable_object("AUTHORITY")?
                .id_from_name("filesystem")?
                .get_stub()?
                .fetch_with_request(req)
                .await;
        }
        let (req, guest) = with_guest_cookie(req)?;
        let https = auth::is_https_request(&req, &req_url)?;
        let resp = env
            .durable_object("AUTHORITY")?
            .id_from_name("filesystem")?
            .get_stub()?
            .fetch_with_request(req)
            .await?;
        let mut response = with_security_headers(resp)?;
        if let Some(guest) = guest {
            let headers = response.headers().clone();
            headers.append("Set-Cookie", &auth::guest_cookie(https, &guest))?;
            response = response.with_headers(headers);
        }
        return Ok(response);
    }
    // A browser signed out is a session of its own, by a cookie it is given at once, so that
    // what it opens is its own (fds.rs).
    let (req, guest) = with_guest_cookie(req)?;
    let req_url = req.url()?;
    let https = auth::is_https_request(&req, &req_url)?;
    let result = async {
        if !matches!(req.method(), Method::Get | Method::Head)
            && !auth::origin_matches_request(&req, &req_url)?
        {
            return error_response("Write requests must originate from this site", 403);
        }
        // File bytes stream here, outside the authority, which only decides and records.
        match (req.method(), path.as_str()) {
            (_, path) if path.starts_with("/api/volumes/") => {
                pack_gateway::gateway(req, &env).await
            }
            (Method::Get | Method::Head, "/api/file") => files::read(req, &env).await,
            (Method::Get, "/api/srv") => files::srv_read(req, &env).await,
            (Method::Post, "/api/fs/data") => cloud_data::gateway(req, &env).await,
            (Method::Post, "/api/fs") => route_cloudfs(req, &env).await,
            (Method::Put, "/api/pwrite") => files::pwrite(req, &env).await,
            // Retired `X-Registry` server process registry routing fails closed (Contract §2.12).
            (Method::Post, "/api/sys") if req.headers().get("X-Registry")?.is_some() => {
                Ok(Response::from_json(&serde_json::json!({
                    "errno": "EPERM",
                    "error": "server process registry route has been removed; use ServiceAuth v2",
                }))?
                .with_status(403))
            }
            (Method::Post, "/api/sys") => route_sys(req, &env).await,
            _ => {
                env.durable_object("AUTHORITY")?
                    .id_from_name("filesystem")?
                    .get_stub()?
                    .fetch_with_request(req)
                    .await
            }
        }
    }
    .await;
    let mut response = match result {
        Ok(r) => r,
        Err(e) => {
            console_error!("request failed: {}", e);
            error_response("Service temporarily unavailable; please try again", 500)?
        }
    };
    if path == "/api/sys" {
        response = system::finish_preparation(&env, response).await?;
    }
    let headers = Headers::new();
    for (name, value) in response.headers().entries() {
        headers.append(&name, &value)?;
    }
    response = response.with_headers(headers);
    response
        .headers_mut()
        .set("Cache-Control", "private, no-store")?;
    response.headers_mut().set("Vary", "Cookie")?;
    response
        .headers_mut()
        .set("X-Content-Type-Options", "nosniff")?;
    let sets_session = response
        .headers()
        .get("Set-Cookie")?
        .is_some_and(|v| v.contains(&format!("{}=", auth::COOKIE)));
    if !sets_session && let Some(token) = guest {
        response
            .headers_mut()
            .append("Set-Cookie", &auth::guest_cookie(https, &token))?;
    }
    Ok(response)
}

/// `req`, with a new browser's own cookie if it has neither a session's nor its own; and that
/// cookie's token, for the reply to give it.
fn with_guest_cookie(req: Request) -> Result<(Request, Option<String>)> {
    if auth::cookie_token(&req, auth::COOKIE).is_some()
        || auth::cookie_token(&req, auth::GUEST_COOKIE).is_some()
    {
        return Ok((req, None));
    }
    let token = auth::random_token();
    let headers = Headers::new();
    for (name, value) in req.headers().entries() {
        if !name.eq_ignore_ascii_case("cookie") {
            headers.append(&name, &value)?;
        }
    }
    let ours = format!("{}={token}", auth::GUEST_COOKIE);
    let cookie = match req.headers().get("Cookie")? {
        Some(cookies) if !cookies.trim().is_empty() => format!("{cookies}; {ours}"),
        _ => ours,
    };
    headers.set("Cookie", &cookie)?;
    let init = web_sys::RequestInit::new();
    init.set_headers(&headers.0.into());
    let req = web_sys::Request::new_with_request_and_init(req.inner(), &init)
        .map_err(|e| Error::RustError(format!("{e:?}")))?;
    Ok((req.into(), Some(token)))
}

#[cfg(all(test, unix))]
mod test_sql;
