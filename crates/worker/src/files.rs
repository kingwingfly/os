//! File bytes, which go between the client and R2 in the Worker, outside the authority: it only
//! says whether a request may read or write them, and records what was written.
use crate::streams::{concatenate, fixed_length, object_range};
use os_core::byte_range;
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::time::Duration;
use wasm_bindgen::prelude::*;
use worker::wasm_bindgen_futures::future_to_promise;
use worker::*;

/// How long a reader waits for a chunk still uploading, without any new chunk arriving.
const STALL: Duration = Duration::from_secs(60);

pub fn error_response(message: &str, status: u16) -> Result<Response> {
    Ok(Response::from_json(&json!({"error":message}))?.with_status(status))
}

#[derive(Clone)]
struct SecondaryReadAuth {
    do_name: String,
    sysroot_id: String,
    claim_generation: u64,
    auth_raw: String,
    read_only: bool,
}

#[allow(clippy::too_many_arguments)]
async fn secondary_authority_call(
    env: &Env,
    sec: &SecondaryReadAuth,
    cookie: Option<&str>,
    proc: Option<&str>,
    instance: Option<&str>,
    release: Option<&str>,
    method: Method,
    path_and_query: &str,
    body: Option<Value>,
) -> Result<Response> {
    let headers = Headers::new();
    if let Some(cookie) = cookie {
        headers.set("Cookie", cookie)?;
    }
    if let Some(proc) = proc {
        headers.set("X-Process-Token", proc)?;
    }
    if let Some(instance) = instance {
        headers.set("X-OS-Instance", instance)?;
    }
    if let Some(release) = release {
        headers.set("X-OS-Release", release)?;
    }
    headers.set("X-OS-Sysroot", &sec.sysroot_id)?;
    headers.set(crate::tenancy::HDR_INTERNAL_SYSROOT, &sec.sysroot_id)?;
    headers.set(
        crate::cloudfs_claims::HDR_INTERNAL_CLAIM_GEN,
        &sec.claim_generation.to_string(),
    )?;
    headers.set(crate::tenancy::HDR_INTERNAL_CALLER, &sec.auth_raw)?;
    headers.set(
        crate::tenancy::HDR_INTERNAL_RO,
        if sec.read_only { "1" } else { "0" },
    )?;
    let mut init = RequestInit::new();
    init.with_method(method);
    if let Some(body) = body {
        headers.set("Content-Type", "application/json")?;
        init.with_body(Some(JsValue::from_str(&body.to_string())));
    }
    init.with_headers(headers);
    let url = format!("https://authority{path_and_query}");
    env.durable_object("AUTHORITY")?
        .id_from_name(&sec.do_name)?
        .get_stub()?
        .fetch_with_request(Request::new_with_init(&url, &init)?)
        .await
}

#[allow(clippy::too_many_arguments)]
async fn secondary_read_grant(
    env: &Env,
    sec: &SecondaryReadAuth,
    cookie: Option<&str>,
    proc: Option<&str>,
    instance: Option<&str>,
    release: Option<&str>,
    path_and_query: &str,
) -> Result<Response> {
    secondary_authority_call(
        env,
        sec,
        cookie,
        proc,
        instance,
        release,
        Method::Get,
        path_and_query,
        None,
    )
    .await
}

/// Ask the authority, as the client whose session cookie is `cookie`, for the process whose
/// token is `proc`, if a process's request it is.
#[allow(clippy::too_many_arguments)]
async fn authority_as(
    env: &Env,
    cookie: Option<&str>,
    proc: Option<&str>,
    instance: Option<&str>,
    release: Option<&str>,
    method: Method,
    path_and_query: &str,
    body: Option<Value>,
) -> Result<Response> {
    let headers = Headers::new();
    if let Some(cookie) = cookie {
        headers.set("Cookie", cookie)?;
    }
    if let Some(proc) = proc {
        headers.set("X-Process-Token", proc)?;
    }
    if let Some(instance) = instance {
        headers.set("X-OS-Instance", instance)?;
    }
    if let Some(release) = release {
        headers.set("X-OS-Release", release)?;
    }
    let mut init = RequestInit::new();
    init.with_method(method);
    if let Some(body) = body {
        headers.set("Content-Type", "application/json")?;
        init.with_body(Some(JsValue::from_str(&body.to_string())));
    }
    init.with_headers(headers);
    let url = format!("https://authority{path_and_query}");
    env.durable_object("AUTHORITY")?
        .id_from_name("filesystem")?
        .get_stub()?
        .fetch_with_request(Request::new_with_init(&url, &init)?)
        .await
}
/// Ask the authority, as the client of `req`, its process token carried if it gives one.
async fn authority(
    env: &Env,
    req: &Request,
    method: Method,
    path_and_query: &str,
    body: Option<Value>,
) -> Result<Response> {
    let cookie = req.headers().get("Cookie")?;
    let proc = req.headers().get("X-Process-Token")?;
    let instance = req.headers().get("X-OS-Instance")?;
    authority_as(
        env,
        cookie.as_deref(),
        proc.as_deref(),
        instance.as_deref(),
        req.headers().get("X-OS-Release")?.as_deref(),
        method,
        path_and_query,
        body,
    )
    .await
}

fn param(req: &Request, name: &str) -> Result<String> {
    Ok(req
        .url()?
        .query_pairs()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default())
}
fn encode(value: &str) -> String {
    js_sys::encode_uri_component(value)
        .as_string()
        .unwrap_or_default()
}
fn content_length(req: &Request) -> Result<Option<u64>> {
    Ok(req
        .headers()
        .get("Content-Length")?
        .and_then(|s| s.parse::<u64>().ok()))
}

/// What the authority lets a reader read.
#[derive(Deserialize)]
struct Grant {
    file: String,
    size: u64,
    chunk_size: u64,
    state: String,
    etag: String,
    mime: String,
    /// Committed chunks, as (index, R2 key).
    chunks: Vec<(u64, String)>,
    #[serde(default)]
    extents: Vec<crate::cloud_data::Extent>,
    #[serde(default)]
    digest_pending: bool,
}

thread_local! {
    /// What the kernel last said of read tokens, by token: the session reading by it, when it
    /// said so, and the file's content to read.
    static TOKENS: RefCell<HashMap<String, (String, u64, Value)>> = RefCell::default();
}

/// The session a request comes from, as its cookies say: a signed-in one's, or a browser's own.
/// A process's request (its token) is a reader of its own: its cached grants never serve a
/// page, nor another process.
fn session(req: &Request) -> String {
    let cookie = |name| crate::auth::cookie_token(req, name).unwrap_or_default();
    let proc = req
        .headers()
        .get("X-Process-Token")
        .ok()
        .flatten()
        .unwrap_or_default();
    let instance = req
        .headers()
        .get("X-OS-Instance")
        .ok()
        .flatten()
        .unwrap_or_default();
    format!(
        "{} {} {} {}",
        cookie(crate::auth::COOKIE),
        cookie(crate::auth::GUEST_COOKIE),
        proc,
        instance
    )
}

/// What a read by the token `token` reads: what the kernel last said of it, if it said so
/// lately to the same session, or what it says now; or why not, as its reply.
async fn by_token(
    req: &Request,
    env: &Env,
    token: &str,
) -> Result<std::result::Result<Value, Response>> {
    // F3-08: Never serve isolate-cached grants when a ServiceAuth v2 `X-Process-Token` is
    // presented, so `usermod -L` / `passwd` / `userdel` / `RevokeTokens` / `DetachInstance`
    // takes effect immediately on `/api/file?token=...`.
    let has_proc_token = req
        .headers()
        .get("X-Process-Token")
        .ok()
        .flatten()
        .is_some_and(|v| !v.is_empty());
    let (session, now) = (session(req), crate::auth::now());
    if !has_proc_token {
        let known = TOKENS.with(|tokens| {
            tokens
                .borrow()
                .get(token)
                .filter(|(of, at, _)| *of == session && now < at + abi::TOKEN_FRESH)
                .map(|(_, _, grant)| grant.clone())
        });
        if let Some(grant) = known {
            return Ok(Ok(grant));
        }
    }
    let mut asked = authority(
        env,
        req,
        Method::Get,
        &format!("/internal/token?token={}", encode(token)),
        None,
    )
    .await?;
    if asked.status_code() >= 400 {
        TOKENS.with(|tokens| tokens.borrow_mut().remove(token));
        return Ok(Err(asked));
    }
    let grant: Value = asked.json().await?;
    // An exec image's leave dies with its process descriptor. Caching it for TOKEN_FRESH would
    // keep serving the image after exit/kill/wait closed the descriptor; only page read tokens,
    // whose lifetime already includes that grace, are cached.
    if !has_proc_token && grant["exec"].as_bool() != Some(true) {
        TOKENS.with(|tokens| {
            let mut tokens = tokens.borrow_mut();
            if tokens.len() > 4096 {
                tokens.retain(|_, (_, at, _)| now < *at + abi::TOKEN_FRESH);
            }
            tokens.insert(token.to_string(), (session, now, grant.clone()));
        });
    }
    Ok(Ok(grant))
}

/// HTTP needs a finite response for an inexhaustible device. POSIX programs use
/// descriptors; byte API clients request an explicit bounded range, authorized above.
fn byte_device(req: &Request, name: &str) -> Result<Response> {
    use crate::dev::bytes::ByteDevice;
    let Some(device) = ByteDevice::named(name) else {
        return error_response("Unknown byte device", 404);
    };
    let headers = Headers::new();
    headers.set("Content-Type", "application/octet-stream")?;
    headers.set("Cache-Control", "no-store")?;
    headers.set("Accept-Ranges", "bytes")?;
    if device == ByteDevice::Null {
        return Ok(Response::empty()?.with_headers(headers));
    }
    let range = req.headers().get("Range")?;
    if range.is_none() && req.method() == Method::Head {
        return Ok(Response::empty()?.with_headers(headers));
    }
    let Some(range) = range else {
        return error_response(
            "This device has no EOF; request an explicit byte range",
            400,
        );
    };
    let bounded = || {
        let (start, end) = range.strip_prefix("bytes=")?.split_once('-')?;
        if !start.bytes().chain(end.bytes()).all(|b| b.is_ascii_digit()) {
            return None;
        }
        let (start, end) = (start.parse::<u64>().ok()?, end.parse::<u64>().ok()?);
        let count = end.checked_sub(start)?.checked_add(1)?;
        (count <= abi::INLINE_MAX).then_some((start, end, count))
    };
    let Some((start, end, count)) = bounded() else {
        return error_response("Device ranges need both bounds and at most 256 KiB", 416);
    };
    headers.set("Content-Range", &format!("bytes {start}-{end}/*"))?;
    headers.set("Content-Length", &count.to_string())?;
    let response = if req.method() == Method::Head {
        Response::empty()?
    } else {
        match device.read(count) {
            Ok(bytes) => Response::from_bytes(bytes)?,
            Err(_) => return error_response("Device read failed", 500),
        }
    };
    Ok(response.with_status(206).with_headers(headers))
}

pub(crate) type ClaimHeaderErr = (u16, &'static str, &'static str);

/// Validate optional `X-OS-Sysroot` / `X-OS-Sysroot-Generation` header pair on pathname reads.
/// Returns `Ok(None)` strictly when neither header is present; rejects any partial, blank,
/// malformed (`400`), or retired default (`403`) selector instead of falling through to
/// `AUTHORITY("filesystem")`.
pub(crate) fn classify_claim_headers(
    raw_sysroot: Option<&str>,
    raw_generation: Option<&str>,
) -> std::result::Result<Option<(String, u64)>, ClaimHeaderErr> {
    if raw_sysroot.is_none() && raw_generation.is_none() {
        return Ok(None);
    }
    let sysroot_id = crate::cloudfs_claims::validate_explicit_sysroot(raw_sysroot)?;
    let generation = crate::cloudfs_claims::parse_generation_header(raw_generation)?;
    Ok(Some((sysroot_id.to_owned(), generation)))
}

/// Reject claim selector headers on primary-only endpoints (read tokens and legacy chunk writes).
pub(crate) fn reject_claim_headers(
    raw_sysroot: Option<&str>,
    raw_generation: Option<&str>,
) -> std::result::Result<(), ClaimHeaderErr> {
    if raw_sysroot.is_some() || raw_generation.is_some() {
        return Err((400, "EINVAL", "unsupported_sysroot_header"));
    }
    Ok(())
}

/// Consult primary `AUTHORITY("filesystem")` for channel-scoped read-only routing of
/// `/srv/present/<room>[/deck.{pdf,slides.md}]` to a host's bound secondary `cloudfs` DO.
async fn present_deck_secondary_auth(
    env: &Env,
    req: &Request,
    req_path: &str,
) -> Result<std::result::Result<Option<SecondaryReadAuth>, Response>> {
    if crate::ws_channels::parse_present_deck_path(req_path).is_none() {
        return Ok(Ok(None));
    }
    let mut resp = authority(
        env,
        req,
        Method::Post,
        "/internal/present/authorize-deck",
        Some(json!({ "path": req_path })),
    )
    .await?;
    if resp.status_code() >= 400 {
        return Ok(Err(resp));
    }
    let val: Value = resp.json().await?;
    if val.get("routed").and_then(Value::as_bool) != Some(true) {
        return Ok(Ok(None));
    }
    let Some(auth_val) = val.get("auth") else {
        return Ok(Err(error_response("Invalid present deck auth payload", 500)?));
    };
    let Some(claim_generation) = val
        .get("claim_generation")
        .and_then(Value::as_u64)
        .filter(|&g| g >= 1)
    else {
        return Ok(Err(error_response("Invalid present deck claim generation", 500)?));
    };
    let auth: crate::tenancy::AuthorizedSysroot = serde_json::from_value(auth_val.clone())
        .map_err(|e| Error::RustError(format!("decode present deck auth: {e}")))?;
    let auth_raw = serde_json::to_string(&auth)
        .map_err(|e| Error::RustError(format!("encode present deck auth: {e}")))?;
    Ok(Ok(Some(SecondaryReadAuth {
        do_name: auth.do_name,
        sysroot_id: auth.sysroot_id,
        claim_generation,
        auth_raw,
        read_only: true,
    })))
}

/// Read-only `/api/srv` metadata endpoint for `/mnt/public`, routing active `kind == "present"`
/// channel deck paths strictly read-only to the channel's server-bound secondary `cloudfs` DO.
pub async fn srv_read(req: Request, env: &Env) -> Result<Response> {
    let raw_sr = req.headers().get("X-OS-Sysroot")?;
    let raw_gen = req
        .headers()
        .get(crate::cloudfs_claims::SYSROOT_GENERATION_HEADER)?;
    if let Err(err) = reject_claim_headers(raw_sr.as_deref(), raw_gen.as_deref()) {
        return crate::cloudfs_claims::header_error_response(err);
    }
    let req_path = param(&req, "path")?;
    let target_path = if req_path.is_empty() {
        "/srv"
    } else {
        req_path.as_str()
    };
    if let Some(sec) = match present_deck_secondary_auth(env, &req, target_path).await? {
        Ok(opt) => opt,
        Err(refused) => return Ok(refused),
    } {
        let op = param(&req, "op")?;
        let pq = if op.is_empty() {
            format!("/api/srv?path={}", encode(target_path))
        } else {
            format!("/api/srv?op={}&path={}", encode(&op), encode(target_path))
        };
        return secondary_read_grant(
            env,
            &sec,
            None,
            None,
            None,
            req.headers().get("X-OS-Release")?.as_deref(),
            &pq,
        )
        .await;
    }
    env.durable_object("AUTHORITY")?
        .id_from_name("filesystem")?
        .get_stub()?
        .fetch_with_request(req)
        .await
}

/// GET or HEAD a file, by its path or by a read descriptor's token: authorization precedes
/// every HEAD, Range and conditional response, including 304; by a token, the kernel's word is
/// taken for `TOKEN_FRESH` seconds. A file still uploading is read as it arrives: the response
/// waits for each chunk not uploaded yet.
pub async fn read(req: Request, env: &Env) -> Result<Response> {
    let compile = param(&req, "compile")?;
    if !compile.is_empty()
        && compile != crate::compiler::VERSION
        && compile != crate::compiler::RESOURCES
    {
        return error_response("Unknown compiler version", 400);
    }
    let token = param(&req, "token")?;
    let req_path = param(&req, "path")?;
    let query = format!("path={}", encode(&req_path));
    let raw_sr = req.headers().get("X-OS-Sysroot")?;
    let raw_gen = req
        .headers()
        .get(crate::cloudfs_claims::SYSROOT_GENERATION_HEADER)?;
    let mut secondary_auth: Option<SecondaryReadAuth> = None;
    let grant: serde_json::Value = if token.is_empty() {
        let claim = match classify_claim_headers(raw_sr.as_deref(), raw_gen.as_deref()) {
            Ok(c) => c,
            Err(err) => return crate::cloudfs_claims::header_error_response(err),
        };
        let mut grant = if let Some((sysroot_id, expected_gen)) = claim {
            let proc_tok = req.headers().get("X-Process-Token")?;
            let (auth, auth_raw, verified_gen) = match crate::authorize_sysroot_edge(
                env,
                &req,
                &sysroot_id,
                expected_gen,
                proc_tok.as_deref(),
            )
            .await?
            {
                Ok(ok) => ok,
                Err(resp) => return Ok(resp),
            };
            let sec = SecondaryReadAuth {
                do_name: auth.do_name,
                sysroot_id: auth.sysroot_id,
                claim_generation: verified_gen,
                auth_raw,
                read_only: auth.read_only,
            };
            let resp = secondary_read_grant(
                env,
                &sec,
                req.headers().get("Cookie")?.as_deref(),
                proc_tok.as_deref(),
                req.headers().get("X-OS-Instance")?.as_deref(),
                req.headers().get("X-OS-Release")?.as_deref(),
                &format!("/internal/read?{query}"),
            )
            .await?;
            secondary_auth = Some(sec);
            resp
        } else if let Some(sec) = match present_deck_secondary_auth(env, &req, &req_path).await? {
            Ok(opt) => opt,
            Err(refused) => return Ok(refused),
        } {
            let resp = secondary_read_grant(
                env,
                &sec,
                None,
                None,
                None,
                req.headers().get("X-OS-Release")?.as_deref(),
                &format!("/internal/read?{query}"),
            )
            .await?;
            secondary_auth = Some(sec);
            resp
        } else {
            authority(
                env,
                &req,
                Method::Get,
                &format!("/internal/read?{query}"),
                None,
            )
            .await?
        };
        if grant.status_code() >= 400 {
            return Ok(grant);
        }
        grant.json().await?
    } else {
        if let Err(err) = reject_claim_headers(raw_sr.as_deref(), raw_gen.as_deref()) {
            return crate::cloudfs_claims::header_error_response(err);
        }
        match by_token(&req, env, &token).await? {
            Ok(grant) => grant,
            Err(refused) => return Ok(refused),
        }
    };
    if let Some(device) = grant["byte_device"].as_str() {
        if !compile.is_empty() {
            return error_response("Not a complete executable image", 400);
        }
        return byte_device(&req, device);
    }
    // A file the kernel writes as it is read (/etc/passwd): all of it, as it is now.
    if let Some(text) = grant["generated"].as_str() {
        let headers = Headers::new();
        headers.set("Content-Type", "text/plain; charset=utf-8")?;
        return Ok(Response::ok(text)?.with_headers(headers));
    }
    // A device's content is its driver's state, as it is now (cat /dev/snd/NAME).
    if grant["device"].is_object() {
        return Response::from_json(&grant);
    }
    // A binary of /usr is the build's: the assets serve it, ranges and all.
    if let Some(asset) = grant["asset"].as_str() {
        if !compile.is_empty() && req.method() != Method::Get {
            return error_response("Not a complete executable image", 400);
        }
        let headers = Headers::new();
        if compile.is_empty() {
            for name in ["Range", "If-None-Match", "If-Range"] {
                if let Some(value) = req.headers().get(name)? {
                    headers.set(name, &value)?;
                }
            }
        }
        let mut init = RequestInit::new();
        init.with_method(req.method()).with_headers(headers);
        let request = Request::new_with_init(&format!("https://assets{asset}"), &init)?;
        let mut response = if asset.starts_with("/boot/blobs/") {
            crate::system::checked_asset(request, env).await?
        } else {
            env.assets("ASSETS")?.fetch_request(request).await?
        };
        if compile.is_empty() || response.status_code() != 200 {
            if compile.is_empty()
                && req.method() != Method::Head
                && matches!(response.status_code(), 200 | 206)
            {
                let length = response
                    .headers()
                    .get("Content-Length")?
                    .and_then(|n| n.parse().ok())
                    .unwrap_or_else(|| grant["size"].as_u64().unwrap_or(0));
                if let Err(e) = crate::resources::request_io(env, &req, false, length).await {
                    return crate::resources::refused(e);
                }
            }
            return Ok(response);
        }
        // Asset paths/content IDs survive deployments. Hash the authoritative bytes,
        // not `usr:dash`, so an upgrade cannot reuse a previous image's transform.
        // The asset binding has a 25 MiB per-file limit; these are our installed images.
        let bytes = response.cloned()?.bytes().await?;
        if !(8..=abi::EXEC_MAX as usize).contains(&bytes.len()) {
            return error_response("Not a complete executable image", 400);
        }
        let content = format!("asset:{}", os_image::digest(&bytes));
        return crate::compiler::image(env, &content, response, &compile).await;
    }
    let grant: Grant = serde_json::from_value(grant)?;
    if !compile.is_empty() {
        if req.method() != Method::Get || grant.state != "complete" || grant.size > abi::EXEC_MAX {
            return error_response("Not a complete executable image", 400);
        }
        let reader = Reader {
            bucket: env.bucket("FILES")?,
            env: env.clone(),
            cookie: req.headers().get("Cookie")?,
            proc: req.headers().get("X-Process-Token")?,
            instance: req.headers().get("X-OS-Instance")?,
            query,
            complete: true,
            chunks: grant.chunks.iter().cloned().collect(),
            file: grant.file.clone(),
            secondary: secondary_auth,
        };
        let bytes = Response::from_body(ResponseBody::Stream(if grant.chunk_size == 0 {
            crate::cloud_data::extent_stream(env, grant.extents, 0, grant.size)?
        } else {
            reader.stream(grant.chunk_size, 0, grant.size.saturating_sub(1))
        }))?;
        return crate::compiler::image(env, &grant.file, bytes, &compile).await;
    }
    let headers = Headers::new();
    headers.set("Content-Type", &grant.mime)?;
    headers.set("Accept-Ranges", "bytes")?;
    headers.set("ETag", &grant.etag)?;
    headers.set("Content-Security-Policy", "default-src 'none'; sandbox")?;
    // An SVG shows in <img>, which ignores this; opened by itself, it downloads instead.
    if grant.mime == "image/svg+xml" {
        headers.set("Content-Disposition", "attachment")?;
    }
    if grant.state != "complete" {
        headers.set("X-Upload-State", "uploading")?;
    }
    if req.headers().get("If-None-Match")?.as_deref() == Some(&grant.etag) {
        return Ok(Response::empty()?.with_status(304).with_headers(headers));
    }
    let size = grant.size;
    let range = req.headers().get("Range")?;
    let if_range = req.headers().get("If-Range")?;
    let range = range.filter(|_| if_range.as_ref().is_none_or(|v| v == &grant.etag));
    let (start, end, status) = if let Some(r) = range {
        let Some((a, b)) = byte_range(&r, size) else {
            headers.set("Content-Range", &format!("bytes */{size}"))?;
            return Ok(Response::empty()?.with_status(416).with_headers(headers));
        };
        headers.set("Content-Range", &format!("bytes {a}-{b}/{size}"))?;
        (a, b, 206)
    } else {
        (0, size.saturating_sub(1), 200)
    };
    let length = if size == 0 { 0 } else { end - start + 1 };
    headers.set("Content-Length", &length.to_string())?;
    if req.method() == Method::Head {
        return Ok(Response::empty()?.with_status(status).with_headers(headers));
    }
    // R5 M5: Fail fast with 409 EBUSY on GET of an unfinished digest-verified upload instead of
    // returning 200/206 headers and stalling 60s waiting on withheld unverified prefix chunks.
    if grant.state != "complete" && grant.digest_pending {
        return crate::api::errno_reply(&abi::Errno::EBUSY.into()).response();
    }
    if length == 0 {
        return Ok(Response::empty()?.with_status(status).with_headers(headers));
    }
    let reader = Reader {
        bucket: env.bucket("FILES")?,
        env: env.clone(),
        cookie: req.headers().get("Cookie")?,
        proc: req.headers().get("X-Process-Token")?,
        instance: req.headers().get("X-OS-Instance")?,
        query,
        complete: grant.state == "complete",
        chunks: grant.chunks.iter().cloned().collect(),
        file: grant.file.clone(),
        secondary: secondary_auth,
    };
    if let Err(e) = crate::resources::request_io(env, &req, false, length).await {
        return crate::resources::refused(e);
    }
    let body = if grant.chunk_size == 0 {
        crate::cloud_data::extent_stream(env, grant.extents, start, length)?
    } else {
        reader.stream(grant.chunk_size, start, end)
    };
    Ok(Response::from_body(ResponseBody::Stream(body))?
        .with_status(status)
        .with_headers(headers))
}

/// The chunks of one file, for one reader, who may wait for chunks still uploading.
struct Reader {
    bucket: Bucket,
    env: Env,
    cookie: Option<String>,
    proc: Option<String>,
    instance: Option<String>,
    /// The file's path, as the authority's query.
    query: String,
    file: String,
    complete: bool,
    /// Committed chunks: index to R2 key.
    chunks: HashMap<u64, String>,
    secondary: Option<SecondaryReadAuth>,
}
impl Reader {
    /// Bytes `start..=end`, read chunk by chunk as the client consumes them, as a stream of
    /// known length, so that responses keep their Content-Length.
    fn stream(self, chunk_size: u64, start: u64, end: u64) -> web_sys::ReadableStream {
        let mut parts = VecDeque::new();
        for index in start / chunk_size..=end / chunk_size {
            let chunk_start = index * chunk_size;
            let from = start.max(chunk_start) - chunk_start;
            let to = end.min(chunk_start + chunk_size - 1) - chunk_start;
            parts.push_back((index, from, to - from + 1));
        }
        let parts = Rc::new(RefCell::new(parts));
        let reader = Rc::new(RefCell::new(Some(self)));
        let next = Closure::<dyn FnMut() -> js_sys::Promise>::new(move || {
            let part = parts.borrow_mut().pop_front();
            let reader = reader.clone();
            future_to_promise(async move {
                let Some((index, offset, length)) = part else {
                    return Ok(JsValue::NULL);
                };
                // The streams are read one after another, so the reader is never shared.
                let mut this = reader
                    .borrow_mut()
                    .take()
                    .ok_or_else(|| JsValue::from_str("chunks were read out of order"))?;
                let key = this.key(index).await;
                let bucket = this.bucket.clone();
                *reader.borrow_mut() = Some(this);
                object_range(&bucket, &key?, offset, length)
                    .await
                    .map(Into::into)
            })
        });
        let stream = concatenate(&next.into_js_value().into());
        fixed_length(&stream, end - start + 1)
    }
    /// The R2 key of chunk `index`, waiting for it while the file uploads.
    async fn key(&mut self, index: u64) -> std::result::Result<String, JsValue> {
        let mut pause = Duration::from_millis(500);
        let mut stalled = Duration::ZERO;
        loop {
            if let Some(key) = self.chunks.get(&index) {
                return Ok(key.clone());
            }
            if self.complete {
                return Err(JsValue::from_str("File content does not exist"));
            }
            if stalled >= STALL {
                return Err(JsValue::from_str("The upload stalled; try again later"));
            }
            Delay::from(pause).await;
            stalled += pause;
            let known = self.chunks.len();
            self.refresh()
                .await
                .map_err(|e| JsValue::from_str(&e.to_string()))?;
            if self.chunks.len() > known {
                stalled = Duration::ZERO;
                pause = Duration::from_millis(500);
            } else {
                pause = (pause * 2).min(Duration::from_secs(4));
            }
        }
    }
    /// Ask the authority again which chunks are committed.
    async fn refresh(&mut self) -> Result<()> {
        let mut grant = if let Some(ref mut sec) = self.secondary {
            let (fresh_auth, fresh_raw, fresh_gen) = match crate::authorize_sysroot_edge_parts(
                &self.env,
                self.cookie.as_deref(),
                self.instance.as_deref(),
                &sec.sysroot_id,
                sec.claim_generation,
                self.proc.as_deref(),
            )
            .await?
            {
                Ok(ok) => ok,
                Err(_) => return Err(Error::RustError("File access revoked or stale".into())),
            };
            sec.do_name = fresh_auth.do_name;
            sec.claim_generation = fresh_gen;
            sec.auth_raw = fresh_raw;
            sec.read_only = fresh_auth.read_only;
            secondary_read_grant(
                &self.env,
                sec,
                self.cookie.as_deref(),
                self.proc.as_deref(),
                self.instance.as_deref(),
                None,
                &format!("/internal/read?{}", self.query),
            )
            .await?
        } else {
            authority_as(
                &self.env,
                self.cookie.as_deref(),
                self.proc.as_deref(),
                self.instance.as_deref(),
                None,
                Method::Get,
                &format!("/internal/read?{}", self.query),
                None,
            )
            .await?
        };
        if grant.status_code() >= 400 {
            return Err(Error::RustError(
                "File was removed while it was read".into(),
            ));
        }
        let grant: Grant = grant.json().await?;
        if grant.file != self.file {
            return Err(Error::RustError(
                "File was replaced while it was read".into(),
            ));
        }
        self.complete = grant.state == "complete";
        self.chunks = grant.chunks.into_iter().collect();
        Ok(())
    }
}

/// Stream the request's body, of `length` bytes, to the R2 object `key`.
pub(crate) async fn store(
    env: &Env,
    req: &Request,
    key: &str,
    length: u64,
    content_type: &str,
    sha384: Option<Vec<u8>>,
) -> Result<()> {
    let body = req
        .inner()
        .body()
        .ok_or_else(|| Error::RustError("Upload has no body".into()))?;
    let bucket = env.bucket("FILES")?;
    let mut put = bucket
        .put(key, Data::ReadableStream(fixed_length(&body, length)))
        .http_metadata(HttpMetadata {
            content_type: Some(content_type.into()),
            ..Default::default()
        });
    if let Some(bytes) = sha384 {
        put = put.sha384(bytes);
    }
    put.execute().await.map(|_| ())
}

/// pwrite(2) of chunk `index` through the descriptor `fd` (open, a system call): the body
/// streams to R2, which checks it against `X-Chunk-SHA384` if given, and the kernel records it.
/// Writing a chunk again is harmless: the copy committed first stays, so an interrupted write
/// goes on by sending what is missing.
pub async fn pwrite(req: Request, env: &Env) -> Result<Response> {
    let fd = param(&req, "fd")?;
    let index = param(&req, "index")?;
    let Some(length) = content_length(&req)? else {
        return error_response("A write must say its length (Content-Length)", 411);
    };
    let sha384 = req.headers().get("X-Chunk-SHA384")?;
    if sha384.is_none() && req.headers().get("X-Chunk-SHA256")?.is_some() {
        return error_response("X-Chunk-SHA384 must be 96 hexadecimal digits", 400);
    }
    let (chunk_hash, digest) = if let Some(hex) = sha384 {
        match decode_hex(&hex) {
            Some(bytes) if bytes.len() == 48 => (Some(hex), Some(bytes)),
            _ => return error_response("X-Chunk-SHA384 must be 96 hexadecimal digits", 400),
        }
    } else {
        (None, None)
    };
    let raw_sr = req.headers().get("X-OS-Sysroot")?;
    let raw_gen = req
        .headers()
        .get(crate::cloudfs_claims::SYSROOT_GENERATION_HEADER)?;
    let claim = match classify_claim_headers(raw_sr.as_deref(), raw_gen.as_deref()) {
        Ok(c) => c,
        Err(err) => return crate::cloudfs_claims::header_error_response(err),
    };
    let cookie = req.headers().get("Cookie")?;
    let proc_tok = req.headers().get("X-Process-Token")?;
    let instance = req.headers().get("X-OS-Instance")?;
    let release = req.headers().get("X-OS-Release")?;
    let secondary_auth = if let Some((ref sysroot_id, expected_gen)) = claim {
        let (auth, auth_raw, verified_gen) = match crate::authorize_sysroot_edge(
            env,
            &req,
            sysroot_id,
            expected_gen,
            proc_tok.as_deref(),
        )
        .await?
        {
            Ok(ok) => ok,
            Err(resp) => return Ok(resp),
        };
        if auth.read_only {
            return crate::api::errno_reply(&abi::Errno::EROFS.into()).response();
        }
        Some(SecondaryReadAuth {
            do_name: auth.do_name,
            sysroot_id: auth.sysroot_id,
            claim_generation: verified_gen,
            auth_raw,
            read_only: auth.read_only,
        })
    } else {
        None
    };
    let epoch = req.headers().get("X-Fd-Epoch")?;
    let epoch_query = epoch
        .as_ref()
        .map(|e| format!("&epoch={}", encode(e)))
        .unwrap_or_default();
    let pwrite_path = format!(
        "/internal/pwrite?fd={}&index={}&length={length}{epoch_query}",
        encode(&fd),
        encode(&index)
    );
    let mut grant = if let Some(ref sec) = secondary_auth {
        secondary_authority_call(
            env,
            sec,
            cookie.as_deref(),
            proc_tok.as_deref(),
            instance.as_deref(),
            release.as_deref(),
            Method::Get,
            &pwrite_path,
            None,
        )
        .await?
    } else {
        authority(env, &req, Method::Get, &pwrite_path, None).await?
    };
    if grant.status_code() >= 400 {
        return Ok(grant);
    }
    let grant: Value = grant.json().await?;
    if grant["discard"].as_bool() == Some(true) {
        let body = req.inner().body();
        if crate::streams::discard_stream(body.map_or(JsValue::NULL, Into::into), length as f64)
            .await
            .is_err()
        {
            return error_response("The write body did not arrive whole", 400);
        }
        return Response::from_json(&json!({"written": length}));
    }
    let key = grant["key"].as_str().unwrap_or_default();
    let content_type = grant["mime"].as_str().unwrap_or_default();
    if let Err(e) = crate::resources::request_io(env, &req, true, length).await {
        return crate::resources::refused(e);
    }
    if let Err(error) = store(env, &req, key, length, content_type, digest).await {
        console_error!("pwrite failed: {}", error);
        return Ok(Response::from_json(&json!({
            "error": "The chunk did not arrive whole, or does not match its checksum; write it again",
            "errno": "EIO",
        }))?
        .with_status(400));
    }
    let commit_body = json!({
        "fd": fd.parse::<u32>().unwrap_or(u32::MAX), "index": index.parse::<u64>().unwrap_or(u64::MAX),
        "key": key, "sha256": chunk_hash, "length": length, "epoch": epoch,
    });
    if let Some((sysroot_id, expected_gen)) = claim {
        let (auth, auth_raw, verified_gen) = match crate::authorize_sysroot_edge(
            env,
            &req,
            &sysroot_id,
            expected_gen,
            proc_tok.as_deref(),
        )
        .await?
        {
            Ok(ok) => ok,
            Err(resp) => {
                if !key.is_empty() {
                    let _ = env.bucket("FILES")?.delete(key).await;
                }
                return Ok(resp);
            }
        };
        if auth.read_only {
            if !key.is_empty() {
                let _ = env.bucket("FILES")?.delete(key).await;
            }
            return crate::api::errno_reply(&abi::Errno::EROFS.into()).response();
        }
        let sec = SecondaryReadAuth {
            do_name: auth.do_name,
            sysroot_id: auth.sysroot_id,
            claim_generation: verified_gen,
            auth_raw,
            read_only: auth.read_only,
        };
        return secondary_authority_call(
            env,
            &sec,
            cookie.as_deref(),
            proc_tok.as_deref(),
            instance.as_deref(),
            release.as_deref(),
            Method::Post,
            "/internal/pwrite/commit",
            Some(commit_body),
        )
        .await;
    }
    authority(
        env,
        &req,
        Method::Post,
        "/internal/pwrite/commit",
        Some(commit_body),
    )
    .await
}

pub fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_headers_reject_partial_blank_default_and_primary_only_endpoints() {
        // Neither header -> primary DO.
        assert_eq!(classify_claim_headers(None, None), Ok(None));
        // Partial / blank headers -> 400 (never fall through to `filesystem`!).
        assert_eq!(classify_claim_headers(None, Some("1")).unwrap_err().0, 400);
        assert_eq!(
            classify_claim_headers(Some(""), Some("1")).unwrap_err().0,
            400
        );
        assert_eq!(
            classify_claim_headers(Some("   "), Some("1"))
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            classify_claim_headers(Some("sr:acme:prod:vol"), None)
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            classify_claim_headers(Some("sr:acme:prod:vol"), Some(""))
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            classify_claim_headers(Some("sr:acme:prod:vol"), Some("0"))
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            classify_claim_headers(Some("sr:acme:prod:vol"), Some("01"))
                .unwrap_err()
                .0,
            400
        );
        // Retired default sysroot -> 403.
        assert_eq!(
            classify_claim_headers(Some(abi::sysroot::DEFAULT_SYSROOT_ID), Some("1"))
                .unwrap_err()
                .0,
            403
        );
        // Valid pair -> Ok(Some((id, gen))).
        assert_eq!(
            classify_claim_headers(Some("sr:acme:prod:vol"), Some("7")),
            Ok(Some(("sr:acme:prod:vol".into(), 7)))
        );
        // Malformed sysroot id -> 400 (never falls through to primary).
        assert_eq!(
            classify_claim_headers(Some("not-a-valid-sysroot"), Some("1"))
                .unwrap_err()
                .0,
            400
        );

        // Primary-only endpoints (token reads, legacy pwrite) reject any claim header with 400.
        assert_eq!(reject_claim_headers(None, None), Ok(()));
        assert_eq!(
            reject_claim_headers(Some("sr:acme:prod:vol"), None)
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(reject_claim_headers(None, Some("1")).unwrap_err().0, 400);
        assert_eq!(
            reject_claim_headers(Some("sr:acme:prod:vol"), Some("1"))
                .unwrap_err()
                .0,
            400
        );
    }
}
