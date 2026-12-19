//! Loopback HTTP fixtures with the isolation headers the browser OS requires.
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Cursor, Read, Seek, SeekFrom, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

type EtagCache = Mutex<HashMap<(PathBuf, u64, SystemTime), String>>;

/// Embedded test-only offline Release v3 installer & Stage 1 diagnostic harness (WEB-R2-P1-05).
pub const OFFLINE_BOOT_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>OS Offline Test Fixture (Release v3)</title><link rel="icon" href="data:,"></head>
<body><pre id="status">Offline test fixture ready.</pre>
<script src="/client_kernel.js"></script>
<script type="module">
import { createOfflineInstaller, registerOfflineServiceWorker } from '/offline-installer.js';
import { createImagePager } from '/image-pager.js';
const installer = createOfflineInstaller();
const pager = createImagePager();
globalThis.imageBlobRead = pager.imageBlobRead;

function hexOf(buf) {
  const bytes = new Uint8Array(buf);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

// Inspects Stage 1 initramfs offline WITHOUT calling markBootHealthy():
// production health acknowledgement belongs exclusively to PID 1 /run/os/boot-healthy.
async function runStage1Check({ verifyAllBlobs = true, verifyCache = true } = {}) {
  const statusEl = document.getElementById('status');
  const state = await installer.getState();
  if (!state.active) {
    statusEl.textContent = 'No offline Release v3 installed.';
    return { status: 'not-installed', state };
  }
  const boot = await installer.beginOfflineBoot({ verifyAllBlobs, verifyCache });
  const wasmUrl = '/boot/releases/' + boot.releaseId + '/assets' + boot.release.loader.client_kernel_wasm;
  const wasmRes = await fetch(wasmUrl, { cache: 'no-store' });
  if (!wasmRes.ok) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('Failed to load client kernel Wasm (HTTP ' + wasmRes.status + ')');
  }
  const wasmBytes = new Uint8Array(await wasmRes.arrayBuffer());
  const expectedWasmSha384 = boot.release.loader.client_kernel_sha384;
  if (typeof expectedWasmSha384 !== 'string' || !/^[a-f0-9]{96}$/.test(expectedWasmSha384)) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('Missing or invalid loader.client_kernel_sha384.');
  }
  const actualWasmSha = hexOf(await crypto.subtle.digest('SHA-384', wasmBytes));
  if (actualWasmSha !== expectedWasmSha384) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('Client kernel Wasm SHA-384 mismatch before instantiation.');
  }
  const pqcWasmUrl = '/boot/releases/' + boot.releaseId + '/assets' + boot.release.loader.pqc_verify_wasm;
  const pqcWasmRes = await fetch(pqcWasmUrl, { cache: 'no-store' });
  if (!pqcWasmRes.ok) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('Failed to load pqc-verify Wasm (HTTP ' + pqcWasmRes.status + ')');
  }
  const pqcWasmBytes = new Uint8Array(await pqcWasmRes.arrayBuffer());
  const expectedPqcSha384 = boot.release.loader.pqc_verify_sha384;
  if (typeof expectedPqcSha384 !== 'string' || !/^[a-f0-9]{96}$/.test(expectedPqcSha384)) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('Missing or invalid loader.pqc_verify_sha384.');
  }
  const actualPqcSha = hexOf(await crypto.subtle.digest('SHA-384', pqcWasmBytes));
  if (actualPqcSha !== expectedPqcSha384) {
    await installer.abortOfflineBoot(boot.releaseId).catch(() => {});
    throw new Error('pqc-verify Wasm SHA-384 mismatch before instantiation.');
  }
  await wasm_bindgen({ module_or_path: wasmBytes });
  const bundleSummary = wasm_bindgen.verify_release_v3_bundle(
    boot.manifestText,
    boot.signatureText,
    boot.trustText,
    boot.imagesRaw,
    boot.sigsRaw,
  );
  const stage1 = await wasm_bindgen.boot_stage1_initramfs(boot.imagesRaw[1]);
  const liveState = await installer.getState();
  statusEl.textContent = 'Stage 1 verified (awaiting PID 1 boot-healthy): ' + boot.releaseId;
  return {
    status: 'stage1-verified',
    releaseId: boot.releaseId,
    rolledBack: boot.rolledBack,
    rolledBackFrom: boot.rolledBackFrom,
    bundleSummary,
    stage1,
    pagerStats: pager.stats(),
    state: liveState,
  };
}

globalThis.osOffline = {
  installer,
  pager,
  registerOfflineServiceWorker,
  runStage1Check,
};
</script></body></html>
"#;

#[derive(Clone, Debug)]
pub struct RouteOverride {
    pub status: u16,
    pub content_type: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RouteOverride {
    pub fn new(status: u16, content_type: impl Into<String>, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: content_type.into(),
            headers: Vec::new(),
            body,
        }
    }
}

#[derive(Clone)]
struct ReleaseV2Config {
    bundle_dir: PathBuf,
    release_id: String,
    trust_json: Value,
}

#[derive(Default)]
struct ServerState {
    boot_entries: Option<Vec<u8>>,
    release_v2: Option<ReleaseV2Config>,
    route_overrides: HashMap<String, RouteOverride>,
    hits: Vec<String>,
}

pub struct StaticServer {
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
    state: Arc<Mutex<ServerState>>,
    worker: Option<JoinHandle<()>>,
}

impl StaticServer {
    pub fn start(root: &Path, boot_entries: Option<Value>) -> io::Result<Self> {
        let state = ServerState {
            boot_entries: boot_entries.map(|v| v.to_string().into_bytes()),
            ..ServerState::default()
        };
        Self::spawn(root, state)
    }

    pub fn start_release_v2(
        dist_dir: &Path,
        bundle_dir: &Path,
        release_id: &str,
        trust_json: Value,
    ) -> io::Result<Self> {
        let bundle_dir = bundle_dir.canonicalize()?;
        if !bundle_dir.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                bundle_dir.display().to_string(),
            ));
        }
        let state = ServerState {
            release_v2: Some(ReleaseV2Config {
                bundle_dir,
                release_id: release_id.to_owned(),
                trust_json,
            }),
            ..ServerState::default()
        };
        Self::spawn(dist_dir, state)
    }

    fn spawn(root: &Path, initial_state: ServerState) -> io::Result<Self> {
        let root = root.canonicalize()?;
        if !root.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                root.display().to_string(),
            ));
        }
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        let stopped = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stopped);
        let state = Arc::new(Mutex::new(initial_state));
        let shared_state = Arc::clone(&state);
        let worker = thread::Builder::new()
            .name("cdp-http".into())
            .spawn(move || {
                let (send, receive) = mpsc::sync_channel::<TcpStream>(128);
                let receive = Mutex::new(receive);
                let etags = EtagCache::default();
                thread::scope(|scope| {
                    for _ in 0..16 {
                        scope.spawn(|| {
                            loop {
                                let next = receive.lock().unwrap().recv();
                                let Ok(stream) = next else { break };
                                if stopping.load(Ordering::Acquire) {
                                    continue;
                                }
                                if stream
                                    .set_read_timeout(Some(Duration::from_secs(5)))
                                    .is_ok()
                                    && stream
                                        .set_write_timeout(Some(Duration::from_secs(15)))
                                        .is_ok()
                                {
                                    let _ = serve(&root, &shared_state, &etags, &stream, &stream);
                                }
                            }
                        });
                    }
                    for stream in listener.incoming() {
                        if stopping.load(Ordering::Acquire) {
                            break;
                        }
                        let stream = match stream {
                            Ok(stream) => stream,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        };
                        if send.send(stream).is_err() {
                            break;
                        }
                    }
                    drop(send);
                });
            })?;
        Ok(Self {
            address,
            stopped,
            state,
            worker: Some(worker),
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    pub fn set_active_release(&self, release_id: &str, trust_json: Value) {
        let mut guard = self.state.lock().unwrap();
        if let Some(cfg) = guard.release_v2.as_mut() {
            cfg.release_id = release_id.to_owned();
            cfg.trust_json = trust_json;
        }
    }

    pub fn set_route_override(&self, path: &str, status: u16, content_type: &str, body: Vec<u8>) {
        self.set_route_override_with_headers(path, RouteOverride::new(status, content_type, body));
    }

    pub fn set_route_override_with_headers(&self, path: &str, config: RouteOverride) {
        let normalized = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        self.state
            .lock()
            .unwrap()
            .route_overrides
            .insert(normalized, config);
    }

    pub fn clear_route_override(&self, path: &str) {
        let normalized = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        self.state
            .lock()
            .unwrap()
            .route_overrides
            .remove(&normalized);
    }

    pub fn clear_route_overrides(&self) {
        self.state.lock().unwrap().route_overrides.clear();
    }

    pub fn hits(&self) -> Vec<String> {
        self.state.lock().unwrap().hits.clone()
    }

    pub fn clear_hits(&self) {
        self.state.lock().unwrap().hits.clear();
    }
}

impl Drop for StaticServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.address); // wake accept
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn mime(path: &Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" | "sig" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "mp4" => "video/mp4",
        "weba" | "webm" => "audio/webm",
        "txt" | "conf" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        416 => "Range Not Satisfiable",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn local_path(target: &str) -> Option<PathBuf> {
    let path = target.split('?').next()?.strip_prefix('/')?;
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(b) = bytes.next() {
        decoded.push(if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            b
        });
    }
    let decoded = std::str::from_utf8(&decoded).ok()?;
    if decoded.contains(['\0', '\\']) {
        return None;
    }
    let path = Path::new(decoded);
    path.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        .then(|| path.to_owned())
}

// Return an exclusive end for slicing. HTTP byte positions are inclusive.
fn byte_range(range: &str, size: u64) -> Option<std::ops::Range<u64>> {
    let (first, last) = range.strip_prefix("bytes=")?.split_once('-')?;
    if size == 0 {
        return None;
    }
    if first.is_empty() {
        let count = last.parse::<u64>().ok()?;
        return (count > 0).then(|| size.saturating_sub(count)..size);
    }
    let start = first.parse::<u64>().ok()?;
    let end = if last.is_empty() {
        size
    } else {
        last.parse::<u64>().ok()?.saturating_add(1).min(size)
    };
    (start < end).then_some(start..end)
}

const ISOLATION_HEADERS: &str = "Cross-Origin-Opener-Policy: same-origin\r\n\
    Cross-Origin-Embedder-Policy: require-corp\r\n\
    Cross-Origin-Resource-Policy: same-origin\r\n";

fn response_headers(
    mut writer: impl Write,
    status: &str,
    headers: &str,
    length: u64,
) -> io::Result<()> {
    write!(
        writer,
        "HTTP/1.1 {status}\r\n{ISOLATION_HEADERS}Connection: close\r\n{headers}"
    )?;
    if status != "304 Not Modified" {
        write!(writer, "Content-Length: {length}\r\n")?;
    }
    writer.write_all(b"\r\n")?;
    writer.flush()
}

fn file_etag(
    cache: &EtagCache,
    path: PathBuf,
    file: &mut File,
    meta: &fs::Metadata,
) -> io::Result<String> {
    let key = (path, meta.len(), meta.modified()?);
    if let Some(tag) = cache.lock().unwrap().get(&key) {
        return Ok(tag.clone());
    }
    let mut hash = Sha384::new();
    let mut buf = [0; 32 * 1024];
    loop {
        let len = file.read(&mut buf)?;
        if len == 0 {
            break;
        }
        hash.update(&buf[..len]);
    }
    let etag = format!("\"{}\"", os_image::hex(&hash.finalize()));
    let mut cache = cache.lock().unwrap();
    if cache.len() >= 4096 {
        cache.clear();
    } else {
        cache.retain(|(path, ..), _| path != &key.0);
    }
    cache.insert(key, etag.clone());
    Ok(etag)
}

fn is_content_digest_hex(name: &str) -> bool {
    name.len() == 96 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Default)]
struct Request {
    head: bool,
    if_none_match: String,
    if_range: Option<String>,
    range: Option<String>,
}

impl Request {
    fn respond(
        &self,
        mut writer: impl Write,
        mut body: impl Read + Seek,
        size: u64,
        content_type: &str,
        etag: &str,
        extra_headers: &str,
    ) -> io::Result<()> {
        let mut headers = format!(
            "Content-Type: {content_type}\r\nETag: {etag}\r\nAccept-Ranges: bytes\r\n{extra_headers}"
        );
        if self
            .if_none_match
            .split(',')
            .map(str::trim)
            .any(|v| v == "*" || v.strip_prefix("W/").unwrap_or(v) == etag)
        {
            return response_headers(writer, "304 Not Modified", &headers, 0);
        }
        let (status, span) = if let Some(range) = &self.range
            && self.if_range.as_deref().is_none_or(|v| v == etag)
        {
            let Some(span) = byte_range(range, size) else {
                headers.push_str(&format!("Content-Range: bytes */{size}\r\n"));
                return response_headers(writer, "416 Range Not Satisfiable", &headers, 0);
            };
            headers.push_str(&format!(
                "Content-Range: bytes {}-{}/{size}\r\n",
                span.start,
                span.end - 1
            ));
            ("206 Partial Content", span)
        } else {
            ("200 OK", 0..size)
        };
        let len = span.end - span.start;
        response_headers(&mut writer, status, &headers, len)?;
        if !self.head {
            body.seek(SeekFrom::Start(span.start))?;
            if io::copy(&mut body.take(len), &mut writer)? != len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        writer.flush()
    }
}

fn serve(
    root: &Path,
    state: &Mutex<ServerState>,
    etags: &EtagCache,
    stream: impl Read,
    mut writer: impl Write,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream.take(64 * 1024));
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut fields = line.split_ascii_whitespace();
    let (Some(method), Some(target), Some("HTTP/1.1" | "HTTP/1.0")) =
        (fields.next(), fields.next(), fields.next())
    else {
        return response_headers(writer, "400 Bad Request", "", 0);
    };
    let method = method.to_owned();
    let mut request = Request {
        head: method == "HEAD",
        ..Request::default()
    };
    if method != "GET" && !request.head {
        return response_headers(writer, "405 Method Not Allowed", "Allow: GET, HEAD\r\n", 0);
    }
    let Some(path) = local_path(target) else {
        return response_headers(writer, "403 Forbidden", "", 0);
    };
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return response_headers(writer, "400 Bad Request", "", 0);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return response_headers(writer, "400 Bad Request", "", 0);
        };
        if name.eq_ignore_ascii_case("If-None-Match") {
            request.if_none_match.push(',');
            request.if_none_match.push_str(value.trim());
        } else if name.eq_ignore_ascii_case("Range") {
            request.range = Some(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("If-Range") {
            // A repeated If-Range cannot be a single strong validator.
            request.if_range = Some(match request.if_range {
                Some(_) => String::new(),
                None => value.trim().to_owned(),
            });
        }
    }

    let pathname = format!("/{}", path.to_string_lossy());
    let (override_hit, boot_entries, release_v2) = {
        let mut guard = state.lock().unwrap();
        guard.hits.push(format!("{method} {pathname}"));
        let ov = guard.route_overrides.get(&pathname).cloned();
        let be = guard.boot_entries.clone();
        let rv2 = guard.release_v2.clone();
        (ov, be, rv2)
    };

    if let Some(ov) = override_hit {
        let mut extra = format!(
            "Content-Type: {}\r\nCache-Control: no-store\r\n",
            ov.content_type
        );
        for (k, v) in &ov.headers {
            extra.push_str(&format!("{k}: {v}\r\n"));
        }
        let status = format!("{} {}", ov.status, status_reason(ov.status));
        response_headers(&mut writer, &status, &extra, ov.body.len() as u64)?;
        if !request.head && !ov.body.is_empty() {
            writer.write_all(&ov.body)?;
        }
        return writer.flush();
    }

    if let Some(rv2) = &release_v2 {
        if pathname == "/offline-boot.html" || pathname == "/__test/offline-boot.html" {
            let bytes = OFFLINE_BOOT_HTML.as_bytes();
            let headers = "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n";
            response_headers(&mut writer, "200 OK", headers, bytes.len() as u64)?;
            if !request.head {
                writer.write_all(bytes)?;
            }
            return writer.flush();
        }
        if pathname == "/boot/entries" {
            let raw_trust_bytes = fs::read(rv2.bundle_dir.join("trust.json"))
                .ok()
                .filter(|bytes| {
                    serde_json::from_slice::<Value>(bytes)
                        .ok()
                        .as_ref()
                        == Some(&rv2.trust_json)
                })
                .unwrap_or_else(|| {
                    serde_json::to_vec(&rv2.trust_json).unwrap_or_else(|_| b"{}".to_vec())
                });
            let trust_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw_trust_bytes);
            let mut body_val = json!({
                "format": "os.boot",
                "version": os_image::RELEASE_VERSION,
                "default": rv2.release_id,
                "protocol": os_image::PROTOCOL,
                "schema": os_image::SCHEMA,
                "trust": rv2.trust_json,
                "trust_b64": trust_b64,
            });
            if let Ok(rots_raw) = fs::read(rv2.bundle_dir.join("trust-rotations.json"))
                && let Ok(rots_val) = serde_json::from_slice::<Value>(&rots_raw)
                && rots_val.is_array()
            {
                body_val["trust_rotations"] = rots_val;
            }
            let body = body_val.to_string().into_bytes();
            let headers =
                "Content-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\n";
            response_headers(&mut writer, "200 OK", headers, body.len() as u64)?;
            if !request.head {
                writer.write_all(&body)?;
            }
            return writer.flush();
        }
        if let Ok(rel_boot) = path.strip_prefix("boot") {
            let candidate = rv2.bundle_dir.join(rel_boot);
            let Ok(resolved) = candidate.canonicalize() else {
                return response_headers(writer, "404 Not Found", "", 0);
            };
            if !resolved.starts_with(&rv2.bundle_dir) {
                return response_headers(writer, "403 Forbidden", "", 0);
            }
            if !resolved.is_file() {
                return response_headers(writer, "404 Not Found", "", 0);
            }
            let Ok(mut file) = File::open(&resolved) else {
                return response_headers(writer, "404 Not Found", "", 0);
            };
            let meta = file.metadata()?;
            let content_type = mime(&resolved);
            let etag = if let Ok(blob_rel) = rel_boot.strip_prefix("blobs")
                && let Some(name) = blob_rel.to_str()
                && is_content_digest_hex(name)
            {
                format!("\"{name}\"")
            } else {
                file_etag(etags, resolved, &mut file, &meta)?
            };
            return request.respond(writer, file, meta.len(), content_type, &etag, "");
        }
    }

    if path == Path::new("boot/entries")
        && let Some(entries) = boot_entries.as_deref()
    {
        let etag = format!("\"{}\"", os_image::hex(&Sha384::digest(entries)));
        return request.respond(
            writer,
            Cursor::new(entries),
            entries.len() as u64,
            "application/json",
            &etag,
            "",
        );
    }

    let mut candidate = match path.to_str() {
        Some("login") => root.join("login.html"),
        Some("shell") => root.join("shell.html"),
        Some("console") => root.join("console.html"),
        _ => root.join(path),
    };
    if candidate.is_dir() {
        candidate.push("index.html");
    }
    let Ok(path) = candidate.canonicalize() else {
        return response_headers(writer, "404 Not Found", "", 0);
    };
    if !path.starts_with(root) {
        return response_headers(writer, "403 Forbidden", "", 0);
    }
    if !path.is_file() {
        return response_headers(writer, "404 Not Found", "", 0);
    }
    let Ok(mut file) = File::open(&path) else {
        return response_headers(writer, "404 Not Found", "", 0);
    };
    let meta = file.metadata()?;
    let content_type = mime(&path);
    let etag = file_etag(etags, path, &mut file, &meta)?;
    request.respond(writer, file, meta.len(), content_type, &etag, "")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdp::TempDir;
    use crate::cdp::http_client::HttpClient;
    use std::os::unix::fs::symlink;

    fn request(root: &Path, request: &str) -> (String, String) {
        cached_request(root, &EtagCache::default(), request)
    }

    fn cached_request(root: &Path, cache: &EtagCache, request: &str) -> (String, String) {
        let mut out = Vec::new();
        let state = Mutex::new(ServerState {
            boot_entries: Some(br#"["os-local.conf"]"#.to_vec()),
            ..ServerState::default()
        });
        serve(root, &state, cache, request.as_bytes(), &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        let (headers, body) = out.split_once("\r\n\r\n").unwrap();
        for header in ISOLATION_HEADERS.lines() {
            assert!(headers.lines().any(|line| line == header), "{headers}");
        }
        (headers.to_owned(), body.to_owned())
    }

    #[test]
    fn static_mime_sha384_etag_conditional_get_and_ranges() {
        let tmp = TempDir::new("os-static").unwrap();
        let root = tmp.path();
        fs::write(root.join("kernel.wasm"), b"abcdef").unwrap();
        let (headers, body) = request(root, "GET /kernel.wasm?v=1 HTTP/1.1\r\n\r\n");
        assert!(headers.starts_with("HTTP/1.1 200 OK"));
        assert!(headers.contains("Content-Type: application/wasm"));
        assert_eq!(body, "abcdef");
        let etag = "\"c6a4c65b227e7387b9c3e839d44869c4cfca3ef583dea64117859b808c1e3d8ae689e1e314eeef52a6ffe22681aa11f5\"";
        assert!(headers.contains(&format!("ETag: {etag}")));
        let (headers, body) = request(
            root,
            &format!(
                "GET /kernel.wasm HTTP/1.1\r\nif-none-match: W/{etag}\r\nRange: bytes=1-3\r\n\r\n"
            ),
        );
        assert!(headers.starts_with("HTTP/1.1 304 Not Modified"));
        assert!(body.is_empty());
        for (range, expected, span) in [
            ("1-3", "bcd", "1-3"),
            ("-2", "ef", "4-5"),
            ("3-", "def", "3-5"),
            ("4-99", "ef", "4-5"),
        ] {
            let (headers, body) = request(
                root,
                &format!("GET /kernel.wasm HTTP/1.1\r\nrange: bytes={range}\r\n\r\n"),
            );
            assert!(headers.starts_with("HTTP/1.1 206 Partial Content"));
            assert!(headers.contains(&format!("Content-Range: bytes {span}/6")));
            assert!(headers.contains(&format!("Content-Length: {}", expected.len())));
            assert_eq!(body, expected);
        }
        let (headers, _) = request(
            root,
            "GET /kernel.wasm HTTP/1.1\r\nRange: bytes=9-10\r\n\r\n",
        );
        assert!(headers.starts_with("HTTP/1.1 416"));
        assert!(headers.contains("Content-Range: bytes */6"));
    }

    #[test]
    fn if_range_requires_the_exact_strong_etag() {
        let tmp = TempDir::new("os-if-range").unwrap();
        let root = tmp.path();
        fs::write(root.join("index.html"), b"abcdef").unwrap();
        let cache = EtagCache::default();
        let (headers, _) = cached_request(root, &cache, "HEAD / HTTP/1.1\r\n\r\n");
        let etag = headers
            .lines()
            .find_map(|line| line.strip_prefix("ETag: "))
            .unwrap();
        for (validator, status, expected) in [
            (etag.to_owned(), "206", "bc"),
            (format!("W/{etag}"), "200", "abcdef"),
            ("\"another-tag\"".to_string(), "200", "abcdef"),
            (format!("W/{etag}\r\nIf-Range: {etag}"), "200", "abcdef"),
        ] {
            let (headers, body) = cached_request(
                root,
                &cache,
                &format!("GET / HTTP/1.1\r\nRange: bytes=1-2\r\nIf-Range: {validator}\r\n\r\n"),
            );
            assert!(headers.starts_with(&format!("HTTP/1.1 {status}")));
            assert_eq!(headers.contains("Content-Range:"), status == "206");
            assert_eq!(body, expected);
        }
    }

    #[test]
    fn cached_etag_is_reused_for_head_and_ranges_and_invalidated_on_change() {
        let tmp = TempDir::new("os-etag-cache").unwrap();
        let path = tmp.path().join("index.html");
        fs::write(&path, b"abcdef").unwrap();
        let cache = EtagCache::default();
        cached_request(tmp.path(), &cache, "GET / HTTP/1.1\r\n\r\n");
        let meta = fs::metadata(&path).unwrap();
        let key = (path.clone(), meta.len(), meta.modified().unwrap());
        *cache.lock().unwrap().get_mut(&key).unwrap() = "\"cached\"".to_owned();
        for (method, expected) in [("HEAD", ""), ("GET", "ef")] {
            let (headers, body) = cached_request(
                tmp.path(),
                &cache,
                &format!("{method} / HTTP/1.1\r\nRange: bytes=4-\r\nIf-Range: \"cached\"\r\n\r\n"),
            );
            assert!(headers.starts_with("HTTP/1.1 206"));
            assert!(headers.contains("Content-Length: 2"));
            assert!(headers.contains("ETag: \"cached\""));
            assert_eq!(body, expected);
        }
        fs::write(path, b"changed").unwrap();
        let (headers, body) = cached_request(tmp.path(), &cache, "GET / HTTP/1.1\r\n\r\n");
        assert!(!headers.contains("ETag: \"cached\""));
        assert_eq!(body, "changed");
        assert!(!cache.lock().unwrap().contains_key(&key));
    }

    #[test]
    fn rejects_traversal_and_symlinks_and_serves_index_and_boot_entries() {
        let tmp = TempDir::new("os-http-root").unwrap();
        let root = tmp.path().join("public");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("index.html"), "desktop").unwrap();
        fs::write(tmp.path().join("secret"), "private").unwrap();
        symlink("../secret", root.join("link")).unwrap();
        for target in ["/../secret", "/%2E%2e%2fsecret", "/%2fetc", "/link"] {
            let (headers, body) = request(&root, &format!("GET {target} HTTP/1.1\r\n\r\n"));
            assert!(headers.starts_with("HTTP/1.1 403"));
            assert!(body.is_empty());
        }
        let (headers, body) = request(&root, "HEAD / HTTP/1.1\r\n\r\n");
        assert!(headers.contains("Content-Length: 7"));
        assert!(body.is_empty());
        let (headers, body) = request(&root, "GET /boot/entries HTTP/1.1\r\n\r\n");
        assert!(headers.contains("Content-Type: application/json"));
        assert_eq!(body, r#"["os-local.conf"]"#);
    }

    #[test]
    fn serves_over_loopback_and_joins_on_drop() {
        let tmp = TempDir::new("os-http").unwrap();
        fs::write(tmp.path().join("index.html"), "desktop").unwrap();
        let server = StaticServer::start(tmp.path(), None).unwrap();
        let addr = server.address;
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut out = String::new();
        stream.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(out.ends_with("\r\n\r\ndesktop"));
        drop(server);
        assert!(TcpStream::connect(addr).is_err());
    }

    #[test]
    fn release_v2_server_serves_offline_fixture_boot_tree_release_switch_and_overrides() {
        let tmp = TempDir::new("os-release-v2-srv").unwrap();
        let dist = tmp.path().join("dist");
        let bundle = tmp.path().join("bundle");
        let blob_sha = "a".repeat(96);
        fs::create_dir_all(&dist).unwrap();
        fs::create_dir_all(bundle.join("releases/rel-a")).unwrap();
        fs::create_dir_all(bundle.join("images")).unwrap();
        fs::create_dir_all(bundle.join("blobs")).unwrap();
        fs::write(dist.join("index.html"), "<h1>desktop</h1>").unwrap();
        fs::write(dist.join("pqc-verify.js"), "export function verify_ml_dsa_87(){}").unwrap();
        fs::write(dist.join("pqc_verify_bg.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(bundle.join("releases/rel-a/manifest.json"), r#"{"id":"rel-a"}"#).unwrap();
        fs::write(bundle.join("releases/rel-a/kernel.json"), r#"{"kind":"os.wasm.kernel"}"#).unwrap();
        fs::write(bundle.join("releases/rel-a/kernel.sig"), r#"{"alg":"ml-dsa-87"}"#).unwrap();
        fs::write(
            bundle.join("releases/rel-a/initramfs.json"),
            r#"{"kind":"os.wasm.initramfs"}"#,
        )
        .unwrap();
        fs::write(
            bundle.join("releases/rel-a/initramfs.sig"),
            r#"{"alg":"ml-dsa-87","scope":"initramfs"}"#,
        )
        .unwrap();
        fs::write(bundle.join("images/img1.sig"), r#"{"sig":"ok"}"#).unwrap();
        fs::write(bundle.join("blobs").join(&blob_sha), b"0123456789abcdef").unwrap();

        let trust_a = json!({"format": "os.trust", "version": 3, "epoch": 1, "min_release_seq": 0, "root_mldsa_keys": {}, "root_slh_keys": {}, "release_keys": {}, "revoked": []});
        let srv = StaticServer::start_release_v2(&dist, &bundle, "rel-a", trust_a).unwrap();
        let mut http = HttpClient::new(&srv.url()).unwrap();

        // Embedded /offline-boot.html fixture with COOP/COEP and SHA-384 only (no SHA-256 fallback)
        let fixture = http.get("/offline-boot.html", &[]).unwrap();
        assert_eq!(fixture.status, 200);
        assert_eq!(fixture.header("Cross-Origin-Opener-Policy"), Some("same-origin"));
        assert_eq!(fixture.header("Cross-Origin-Embedder-Policy"), Some("require-corp"));
        let fixture_text = fixture.text();
        assert!(fixture_text.contains("globalThis.osOffline"));
        assert!(fixture_text.contains("client_kernel_sha384"));
        assert!(fixture_text.contains("pqc_verify_sha384"));
        assert!(!fixture_text.contains("client_kernel_sha256"));

        // Serves pqc-verify assets with strict MIME + isolation headers
        let pqc_js = http.get("/pqc-verify.js", &[]).unwrap();
        assert_eq!(pqc_js.status, 200);
        assert_eq!(pqc_js.header("Content-Type"), Some("text/javascript; charset=utf-8"));
        let pqc_wasm = http.get("/pqc_verify_bg.wasm", &[]).unwrap();
        assert_eq!(pqc_wasm.status, 200);
        assert_eq!(pqc_wasm.header("Content-Type"), Some("application/wasm"));

        // /boot/entries returns active Release v4 JSON + trust_b64
        let entries = http.get("/boot/entries", &[]).unwrap().json().unwrap();
        assert_eq!(entries["format"], "os.boot");
        assert_eq!(entries["version"], os_image::RELEASE_VERSION);
        assert_eq!(entries["default"], "rel-a");
        assert_eq!(entries["trust"]["epoch"], 1);
        assert!(entries["trust_b64"].as_str().is_some_and(|s| !s.is_empty()));

        // /boot/releases (manifest + kernel.json + kernel.sig), /boot/images, and /boot/blobs Range + If-Range
        assert_eq!(
            http.get("/boot/releases/rel-a/manifest.json", &[])
                .unwrap()
                .json()
                .unwrap()["id"],
            "rel-a"
        );
        assert_eq!(
            http.get("/boot/releases/rel-a/kernel.json", &[])
                .unwrap()
                .json()
                .unwrap()["kind"],
            "os.wasm.kernel"
        );
        assert_eq!(
            http.get("/boot/releases/rel-a/kernel.sig", &[])
                .unwrap()
                .json()
                .unwrap()["alg"],
            "ml-dsa-87"
        );
        let initramfs_json = http.get("/boot/releases/rel-a/initramfs.json", &[]).unwrap();
        assert_eq!(initramfs_json.status, 200);
        assert_eq!(
            initramfs_json.header("Content-Type"),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(initramfs_json.json().unwrap()["kind"], "os.wasm.initramfs");
        let initramfs_sig = http.get("/boot/releases/rel-a/initramfs.sig", &[]).unwrap();
        assert_eq!(initramfs_sig.status, 200);
        assert_eq!(
            initramfs_sig.header("Content-Type"),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(initramfs_sig.json().unwrap()["scope"], "initramfs");
        assert_eq!(
            http.get("/boot/images/img1.sig", &[]).unwrap().json().unwrap()["sig"],
            "ok"
        );
        let blob_range = http
            .get(
                &format!("/boot/blobs/{blob_sha}"),
                &[("Range", "bytes=2-5"), ("If-Range", &format!("\"{blob_sha}\""))],
            )
            .unwrap();
        assert_eq!(blob_range.status, 206);
        assert_eq!(blob_range.text(), "2345");

        // Live release switch updates /boot/entries atomically
        let trust_b = json!({"format": "os.trust", "version": 3, "epoch": 2, "min_release_seq": 1, "root_mldsa_keys": {}, "root_slh_keys": {}, "release_keys": {}, "revoked": ["b".repeat(96)]});
        srv.set_active_release("rel-b", trust_b);
        let switched = http.get("/boot/entries", &[]).unwrap().json().unwrap();
        assert_eq!(switched["default"], "rel-b");
        assert_eq!(switched["trust"]["epoch"], 2);
        assert_eq!(switched["trust"]["revoked"], json!(["b".repeat(96)]));

        // Mutable route override + clear
        srv.set_route_override("/offline-boot.html", 404, "text/plain", b"not found".to_vec());
        assert_eq!(http.get("/offline-boot.html", &[]).unwrap().status, 404);
        srv.clear_route_override("/offline-boot.html");
        assert_eq!(http.get("/offline-boot.html", &[]).unwrap().status, 200);

        // Request hit tracking
        assert!(srv.hits().iter().any(|h| h == "GET /boot/entries"));
        srv.clear_hits();
        assert!(srv.hits().is_empty());
    }
}
