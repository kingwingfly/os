//! Linux local helper (`os-local-helper`): HTTP loopback server + confined host VFS engine.

pub mod fs;
pub mod locks;
pub mod store;
pub mod sys;
#[cfg(test)]
mod tests;

use abi::Errno;
use abi::local_helper::{CONTROL_MAX, Request};
use bytes::Bytes;
use fs::HelperEngine;
use http::{Method, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use serde_json::{Value, json};
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

const MAX_INFLIGHT_HTTP: usize = 32;
const HEADER_MAX: usize = 64 * 1024;
const BODY_READ_DEADLINE: Duration = Duration::from_secs(10);
const ENGINE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

pub struct Config {
    pub root: PathBuf,
    pub origin: String,
    pub port: u16,
    pub write: bool,
    pub execute: bool,
    pub state_dir: PathBuf,
}

fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut root: Option<PathBuf> = None;
    let mut origin: Option<String> = None;
    let mut port: u16 = 0;
    let mut write = false;
    let mut execute = false;
    let mut state_dir: Option<PathBuf> = None;

    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--root" => {
                root = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| "missing --root path".to_owned())?,
                ));
            }
            "--origin" => {
                origin = Some(
                    iter.next()
                        .ok_or_else(|| "missing --origin value".to_owned())?
                        .clone(),
                );
            }
            "--port" => {
                let raw = iter
                    .next()
                    .ok_or_else(|| "missing --port value".to_owned())?;
                port = raw
                    .parse::<u16>()
                    .map_err(|_| format!("invalid --port value: {raw}"))?;
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| "missing --state-dir path".to_owned())?,
                ));
            }
            "--write" => write = true,
            "--execute" => execute = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    let raw_root = root.ok_or_else(|| {
        "usage: os-local-helper --root DIR --origin ORIGIN [--port PORT] [--state-dir DIR] [--write] [--execute]".to_owned()
    })?;
    let origin = origin.ok_or_else(|| "missing --origin".to_owned())?;
    let canonical_root = std::fs::canonicalize(&raw_root).map_err(|e| {
        format!(
            "failed to canonicalize --root '{}': {e}",
            raw_root.display()
        )
    })?;
    let state_dir = match state_dir {
        Some(dir) => dir,
        None => store::default_state_dir()?,
    };
    let validated_state = store::validate_state_dir_outside_root(&canonical_root, &state_dir)?;

    Ok(Config {
        root: canonical_root,
        origin,
        port,
        write,
        execute,
        state_dir: validated_state,
    })
}

pub fn open_root_dir(path: &Path) -> Result<OwnedFd, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| format!("failed to open root '{}': {e}", path.display()))?;
    let fd: OwnedFd = file.into();
    sys::check_openat2(std::os::fd::AsFd::as_fd(&fd))?;
    Ok(fd)
}

pub fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    let cfg = parse_args(&args)?;
    let root_fd = open_root_dir(&cfg.root)?;
    let mut engine = HelperEngine::open(&cfg.root, &cfg.state_dir, root_fd, cfg.write, cfg.execute)
        .map_err(|e| format!("failed to initialize helper store: {} ({e:?})", e.text()))?;

    let token = Arc::new(sys::hex_encode(
        &sys::random_bytes::<32>()
            .map_err(|e| format!("failed to mint helper token: {}", e.text()))?,
    ));
    let allowed_origin = Arc::new(cfg.origin.clone());
    let addr = format!("127.0.0.1:{}", cfg.port);
    let listener = TcpListener::bind(&addr).map_err(|e| format!("failed to bind {addr}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect listener address: {e}"))?;

    println!(
        "{}",
        json!({
            "url": format!("http://{local_addr}"),
            "token": token.as_str(),
            "root": cfg.root,
            "write": cfg.write,
            "execute": cfg.execute,
            "fs": engine.fs_id().0,
        })
    );

    let (tx, rx) = mpsc::sync_channel::<(Request, mpsc::SyncSender<Result<Value, Errno>>)>(64);
    std::thread::Builder::new()
        .name("os-local-helper-engine".into())
        .spawn(move || {
            let mut last_sweep = Instant::now();
            loop {
                match rx.recv_timeout(ENGINE_SWEEP_INTERVAL) {
                    Ok((parsed, reply)) => {
                        let res = engine.handle_request(parsed);
                        let _ = reply.send(res);
                        if last_sweep.elapsed() >= ENGINE_SWEEP_INTERVAL {
                            engine.sweep_expired();
                            engine.flush_if_dirty();
                            last_sweep = Instant::now();
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        engine.sweep_expired();
                        engine.flush_if_dirty();
                        last_sweep = Instant::now();
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .map_err(|e| format!("failed to spawn helper engine thread: {e}"))?;

    let inflight = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                dispatch_http(stream, &allowed_origin, &token, &tx, &inflight);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("helper server receive error: {err}")),
        }
    }
    Ok(())
}

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn try_acquire_worker(inflight: &Arc<AtomicUsize>) -> Option<InflightGuard> {
    let mut cur = inflight.load(Ordering::Relaxed);
    loop {
        if cur >= MAX_INFLIGHT_HTTP {
            return None;
        }
        match inflight.compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return Some(InflightGuard(Arc::clone(inflight))),
            Err(actual) => cur = actual,
        }
    }
}

fn dispatch_http(
    mut stream: TcpStream,
    allowed_origin: &Arc<String>,
    master_token: &Arc<String>,
    tx: &mpsc::SyncSender<(Request, mpsc::SyncSender<Result<Value, Errno>>)>,
    inflight: &Arc<AtomicUsize>,
) {
    let Some(guard) = try_acquire_worker(inflight) else {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(20)));
        let _ = write_err_response(
            &mut stream,
            503,
            allowed_origin,
            Errno::EBUSY,
            "helper busy",
        );
        return;
    };

    let allowed_origin = Arc::clone(allowed_origin);
    let master_token = Arc::clone(master_token);
    let tx = tx.clone();
    let _ = std::thread::Builder::new()
        .name("os-local-helper-http".into())
        .spawn(move || {
            let _guard = guard;
            serve_http_connection(
                stream,
                &allowed_origin,
                &master_token,
                &tx,
                BODY_READ_DEADLINE,
            );
        });
}

struct DeadlineSyncIo<'a> {
    stream: &'a mut TcpStream,
    want_read: Arc<AtomicBool>,
    want_write: Arc<AtomicBool>,
    service_responded: Arc<AtomicBool>,
    wrote_final_response: Arc<AtomicBool>,
}

impl hyper::rt::Read for DeadlineSyncIo<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let mut tmp = [0u8; 8192];
        let max_len = buf.remaining().min(tmp.len());
        loop {
            match self.stream.read(&mut tmp[..max_len]) {
                Ok(n) => {
                    buf.put_slice(&tmp[..n]);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.want_read.store(true, Ordering::Relaxed);
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl hyper::rt::Write for DeadlineSyncIo<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.stream.write(buf) {
                Ok(n) => {
                    if n > 0
                        && (self.service_responded.load(Ordering::Acquire)
                            || !buf.starts_with(b"HTTP/1.1 1"))
                    {
                        self.wrote_final_response.store(true, Ordering::Relaxed);
                    }
                    return Poll::Ready(Ok(n));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.want_write.store(true, Ordering::Relaxed);
                    return Poll::Pending;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.stream.flush() {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.stream.flush();
        Poll::Ready(Ok(()))
    }
}

fn cors_response_builder(status: StatusCode, origin: &str) -> http::response::Builder {
    Response::builder()
        .status(status)
        .header("Access-Control-Allow-Origin", origin)
        .header("Access-Control-Allow-Methods", "POST, OPTIONS")
        .header(
            "Access-Control-Allow-Headers",
            "Content-Type, Authorization",
        )
        .header("Access-Control-Allow-Private-Network", "true")
        .header("Vary", "Origin")
        .header("Connection", "close")
}

fn json_http_response(status: StatusCode, origin: &str, body: Value) -> Response<Full<Bytes>> {
    let bytes = Bytes::from(body.to_string().into_bytes());
    cors_response_builder(status, origin)
        .header("Content-Type", "application/json")
        .header("Content-Length", bytes.len().to_string())
        .body(Full::new(bytes))
        .expect("valid helper HTTP response")
}

fn err_http_response(
    status: StatusCode,
    origin: &str,
    errno: Errno,
    detail: &str,
) -> Response<Full<Bytes>> {
    json_http_response(
        status,
        origin,
        json!({
            "errno": errno,
            "error": detail,
        }),
    )
}

async fn handle_helper_request(
    req: http::Request<hyper::body::Incoming>,
    allowed_origin: &str,
    master_token: &str,
    tx: &mpsc::SyncSender<(Request, mpsc::SyncSender<Result<Value, Errno>>)>,
) -> Result<Response<Full<Bytes>>, std::convert::Infallible> {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok());
    if origin != Some(allowed_origin) {
        return Ok(err_http_response(
            StatusCode::FORBIDDEN,
            allowed_origin,
            Errno::EACCES,
            "origin mismatch",
        ));
    }

    if *req.method() == Method::OPTIONS {
        return Ok(cors_response_builder(StatusCode::NO_CONTENT, allowed_origin)
            .body(Full::new(Bytes::new()))
            .expect("valid OPTIONS response"));
    }

    if *req.method() != Method::POST {
        return Ok(err_http_response(
            StatusCode::METHOD_NOT_ALLOWED,
            allowed_origin,
            Errno::EINVAL,
            "POST required",
        ));
    }

    let provided = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !sys::constant_time_eq(provided.as_bytes(), master_token.as_bytes()) {
        return Ok(err_http_response(
            StatusCode::UNAUTHORIZED,
            allowed_origin,
            Errno::EACCES,
            "unauthorized",
        ));
    }

    if let Some(len) = req
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        && len > CONTROL_MAX
    {
        return Ok(err_http_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            allowed_origin,
            Errno::E2BIG,
            "request body exceeds maximum",
        ));
    }

    let raw = match Limited::new(req.into_body(), CONTROL_MAX).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => {
            if err.downcast_ref::<LengthLimitError>().is_some() {
                return Ok(err_http_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    allowed_origin,
                    Errno::E2BIG,
                    "request body exceeds maximum",
                ));
            }
            return Ok(err_http_response(
                StatusCode::BAD_REQUEST,
                allowed_origin,
                Errno::EIO,
                "failed reading body",
            ));
        }
    };

    let parsed: Request = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(_) => {
            // Distinguish legacy/unknown protocol frames (`{"op": ...}`, unknown versioned envelopes)
            // from syntactically invalid JSON so callers fail with EPROTONOSUPPORT cleanly.
            let (errno, msg) = match serde_json::from_slice::<Value>(&raw) {
                Ok(val) if val.is_object() => {
                    (Errno::EPROTONOSUPPORT, "unsupported local-helper protocol")
                }
                _ => (Errno::EINVAL, "invalid JSON request"),
            };
            return Ok(err_http_response(
                StatusCode::BAD_REQUEST,
                allowed_origin,
                errno,
                msg,
            ));
        }
    };

    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if tx.send((parsed, reply_tx)).is_err() {
        return Ok(err_http_response(
            StatusCode::SERVICE_UNAVAILABLE,
            allowed_origin,
            Errno::ENODEV,
            "helper engine unavailable",
        ));
    }
    match reply_rx.recv() {
        Ok(Ok(value)) => Ok(json_http_response(StatusCode::OK, allowed_origin, value)),
        Ok(Err(errno)) => Ok(err_http_response(
            StatusCode::BAD_REQUEST,
            allowed_origin,
            errno,
            errno.text(),
        )),
        Err(_) => Ok(err_http_response(
            StatusCode::SERVICE_UNAVAILABLE,
            allowed_origin,
            Errno::ENODEV,
            "helper engine disconnected",
        )),
    }
}

pub(crate) fn serve_http_connection(
    mut stream: TcpStream,
    allowed_origin: &str,
    master_token: &str,
    tx: &mpsc::SyncSender<(Request, mpsc::SyncSender<Result<Value, Errno>>)>,
    deadline: Duration,
) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_nonblocking(true);
    let fd = stream.as_raw_fd();
    let start = Instant::now();
    let want_read = Arc::new(AtomicBool::new(false));
    let want_write = Arc::new(AtomicBool::new(false));
    let service_responded = Arc::new(AtomicBool::new(false));
    let wrote_final_response = Arc::new(AtomicBool::new(false));

    let io = DeadlineSyncIo {
        stream: &mut stream,
        want_read: Arc::clone(&want_read),
        want_write: Arc::clone(&want_write),
        service_responded: Arc::clone(&service_responded),
        wrote_final_response: Arc::clone(&wrote_final_response),
    };
    let svc = hyper::service::service_fn(move |req| {
        let service_responded = Arc::clone(&service_responded);
        async move {
            let resp = handle_helper_request(req, allowed_origin, master_token, tx).await;
            service_responded.store(true, Ordering::Release);
            resp
        }
    });

    let mut conn = pin!(
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .max_buf_size(HEADER_MAX)
            .title_case_headers(true)
            .serve_connection(io, svc)
    );
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut timed_out = false;
    let conn_res = loop {
        want_read.store(false, Ordering::Relaxed);
        want_write.store(false, Ordering::Relaxed);
        match conn.as_mut().poll(&mut cx) {
            Poll::Ready(res) => break Some(res),
            Poll::Pending => {
                let mut events: libc::c_short = 0;
                if want_read.load(Ordering::Relaxed) {
                    events |= libc::POLLIN;
                }
                if want_write.load(Ordering::Relaxed) {
                    events |= libc::POLLOUT;
                }
                if events == 0 {
                    continue;
                }
                let Some(remaining) = deadline.checked_sub(start.elapsed()) else {
                    timed_out = true;
                    break None;
                };
                if remaining.is_zero() {
                    timed_out = true;
                    break None;
                }
                let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if rc == 0 && start.elapsed() >= deadline {
                    timed_out = true;
                    break None;
                }
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break None;
                }
            }
        }
    };
    drop(conn);

    if !wrote_final_response.load(Ordering::Relaxed) {
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        if timed_out {
            let _ = write_err_response(
                &mut stream,
                408,
                allowed_origin,
                Errno::ETIMEDOUT,
                "request read timed out",
            );
        } else if let Some(Err(err)) = conn_res
            && (err.is_parse_too_large() || err.is_parse())
        {
            let _ = write_err_response(
                &mut stream,
                400,
                allowed_origin,
                Errno::EINVAL,
                "malformed HTTP request",
            );
        }
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    origin: &str,
    json_body: Option<&[u8]>,
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\n\
         Access-Control-Allow-Origin: {origin}\r\n\
         Access-Control-Allow-Methods: POST, OPTIONS\r\n\
         Access-Control-Allow-Headers: Content-Type, Authorization\r\n\
         Access-Control-Allow-Private-Network: true\r\n\
         Vary: Origin\r\n\
         Connection: close\r\n",
        reason_phrase(status),
    );
    if let Some(body) = json_body {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ));
        stream.write_all(head.as_bytes())?;
        stream.write_all(body)?;
    } else {
        head.push_str("\r\n");
        stream.write_all(head.as_bytes())?;
    }
    stream.flush()
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    origin: &str,
    body: Value,
) -> io::Result<()> {
    let bytes = body.to_string();
    write_http_response(stream, status, origin, Some(bytes.as_bytes()))
}

fn write_err_response(
    stream: &mut TcpStream,
    status: u16,
    origin: &str,
    errno: Errno,
    detail: &str,
) -> io::Result<()> {
    write_json_response(
        stream,
        status,
        origin,
        json!({
            "errno": errno,
            "error": detail,
        }),
    )
}

// Unused helper keepalive guard for non-server tests if needed.
#[allow(dead_code)]
fn _keep_file_ref(_f: &File) {}
