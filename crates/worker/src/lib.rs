mod api;
mod auth;
mod cloud_data;
mod cloudfs;
mod cluster_do;
mod cluster_gateway;
mod commands;
pub use cluster_do::ClusterState;
mod compiler;
mod creds;
mod db;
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
mod ws_channels;
pub use compiler::ModuleCompiler;
use files::error_response;
pub use machine::Machine;
pub use runner::JobRunner;
pub use store::OsAuthority;
use worker::*;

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

/// Ask the primary `AUTHORITY("filesystem")` DO to authorize a request targeting a
/// `cloudfs` sysroot DO (`X-OS-Sysroot`). Returns `(AuthorizedSysroot, raw_json)` on success,
/// or an error HTTP `Response` to return immediately to the caller.
pub(crate) async fn authorize_sysroot_edge(
    env: &Env,
    req: &Request,
    sysroot_id: &str,
    credential: Option<&str>,
) -> Result<std::result::Result<(tenancy::AuthorizedSysroot, String), Response>> {
    let headers = Headers::new();
    if let Some(cookie) = req.headers().get("Cookie")? {
        headers.set("Cookie", &cookie)?;
    }
    if let Some(instance) = req.headers().get("X-OS-Instance")? {
        headers.set("X-OS-Instance", &instance)?;
    }
    headers.set("Content-Type", "application/json")?;
    let body = serde_json::json!({
        "sysroot_id": sysroot_id,
        "credential": credential,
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
    let raw = resp.text().await?;
    let auth: tenancy::AuthorizedSysroot = serde_json::from_str(&raw)
        .map_err(|e| Error::RustError(format!("invalid authorize-sysroot response: {e}")))?;
    if auth.sysroot_id != sysroot_id
        || auth.do_name != os_cloud_iam::tenancy::cloudfs_do_name(sysroot_id)
    {
        return Ok(Err(api::errno_reply(&abi::Errno::EACCES.into()).response()?));
    }
    Ok(Ok((auth, raw)))
}

/// The default mount follows the same authorization path as named sysroots.
fn canonical_sysroot(value: Option<&str>) -> &str {
    value
        .filter(|s| !s.is_empty())
        .unwrap_or(abi::sysroot::DEFAULT_SYSROOT_ID)
}
pub(crate) fn requested_sysroot(req: &Request) -> Result<String> {
    Ok(canonical_sysroot(req.headers().get("X-OS-Sysroot")?.as_deref()).to_owned())
}

async fn route_cloudfs(mut req: Request, env: &Env) -> Result<Response> {
    let sysroot_id = requested_sysroot(&req)?;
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
    let (auth, raw_auth) = match authorize_sysroot_edge(env, &req, &sysroot_id, cred).await? {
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
            || path == "/api/cloud"
            || path.starts_with("/api/cloud/")
            || path == "/api/ws"
            || path.starts_with("/api/ws/")))
        || cookieless_fs
        || cookieless_cloud_exchange
    {
        if let Some(origin) = req.headers().get("Origin")?
            && origin != req.url()?.origin().ascii_serialization()
        {
            return error_response("Write requests must originate from this site", 403);
        }
        let resp = match (req.method(), path.as_str()) {
            (_, p) if p.starts_with("/api/volumes/") => pack_gateway::gateway(req, &env).await?,
            (Method::Get | Method::Head, "/api/file") => files::read(req, &env).await?,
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
        let needs_origin = is_upgrade || !matches!(req.method(), Method::Get | Method::Head);
        if needs_origin
            && req.headers().get("Origin")?.as_deref()
                != Some(req.url()?.origin().ascii_serialization().as_str())
        {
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
        let https = req.url()?.scheme() == "https";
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
    let https = req.url()?.scheme() == "https";
    let result = async {
        if !matches!(req.method(), Method::Get | Method::Head)
            && req.headers().get("Origin")?.as_deref()
                != Some(req.url()?.origin().ascii_serialization().as_str())
        {
            return error_response("Write requests must originate from this site", 403);
        }
        // File bytes stream here, outside the authority, which only decides and records.
        match (req.method(), path.as_str()) {
            (_, path) if path.starts_with("/api/volumes/") => {
                pack_gateway::gateway(req, &env).await
            }
            (Method::Get | Method::Head, "/api/file") => files::read(req, &env).await,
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
