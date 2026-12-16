//! Host-native OCI Distribution v1.1 CLI (`cargo xtask oci ...`) built on pure-Rust std
//! `TcpStream` HTTP/1.1 + native `rustls` TLS 1.3 (`https://`) with zero external HTTP crates
//! (`docs/architecture/contract.md` §2.15; #81).

use crate::tls::{self, TlsProfile};
use abi::Errno;
use abi::fs::{OpenOptions, Timespec, WriteAt};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cowfs::native_sqlite::{NativePackStore, NativeSqliteHeadStore};
use cowfs::oci_client::verify_pqc_referrers_dual_at;
use cowfs::{
    CowFs, CowFsConfig, CowFsOpenMode, OciClient, OciHttpReply, OciPushOptions,
    OciTarExportOptions, OciTarImportOptions, OciTarLayerInput, OciTransport, SetuidPolicy,
    SymlinkPolicy, attach_pqc_signature, export_and_push_oci_image, export_cowfs_oci_tar_layer,
    import_oci_tar_layers, mirror_oci_artifact, push_cowfs_snapshot,
};
use cowtree::{VolumeId, WriterMode};
use os_image::{
    ALG_ML_DSA_87, ALG_SLH_DSA_SHA2_256S, ML_DSA_87_SEED_LEN, SIGNING_DOMAIN_OCI_ARTIFACT_V4,
    SLH_DSA_SHA2_256S_SECRET_KEY_LEN, Trust, sign_dual_v4, unhex,
};
use os_oci::OciReference;
use rustls::ClientConfig;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vfs::{BoxFuture, Cred, Filesystem};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const OCI_HELP: &str = "\
cargo xtask oci push-snapshot --store DIR --volume VOL [--snapshot SNAP] --registry URL --ref REPO:TAG [--shard-max N] [AUTH] [TLS]\n\
cargo xtask oci pull-snapshot --store DIR --volume VOL [--snapshot NAME] --registry URL --ref REPO:TAG (--trust FILE | --allow-unsigned-dev) [AUTH] [TLS]\n\
cargo xtask oci import-tar --store DIR --volume VOL [--snapshot NAME] [--strip-setuid] [--rooted-symlinks] [--max-bytes N] [--max-inodes N] [--max-entries N] --tar FILE [--tar FILE ...] [--diff-id SHA256]\n\
cargo xtask oci export-tar --store DIR --volume VOL [--snapshot SNAP] --out FILE [--uncompressed]\n\
cargo xtask oci push-tar (--store DIR --volume VOL [--snapshot SNAP] | --root DIR) --registry URL --ref REPO:TAG [--arch ARCH] [--os OS] [--uncompressed] [AUTH] [TLS]\n\
cargo xtask oci sign --registry URL --ref REPO:TAG --key-file MLDSA_SEED --slh-key-file SLH_SK [AUTH] [TLS]\n\
cargo xtask oci verify --registry URL --ref REPO:TAG --trust FILE [--now SECS] [AUTH] [TLS]\n\
cargo xtask oci mirror --src-registry URL --src-ref REPO:TAG --dst-registry URL --dst-ref REPO:TAG [--referrers] [SRC/DST AUTH] [SRC/DST TLS]\n\
AUTH: [--user U --password P] | [--token T --instance I]\n\
TLS:  [--tls-profile third-party|os-strict] [--ca-cert FILE] (os-strict requires --ca-cert)";

#[derive(Clone, Debug, Default)]
pub struct NativeAuth {
    pub user: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
    pub instance: Option<String>,
}

impl NativeAuth {
    fn has_credentials(&self) -> bool {
        (self.token.is_some() && self.instance.is_some())
            || (self.user.is_some() && self.password.is_some())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scheme {
    Http,
    Https,
}

impl Scheme {
    const fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// Pure-Rust `std::net::TcpStream` HTTP/1.1 + native `rustls` TLS 1.3 [`OciTransport`] for
/// local and remote OCI Distribution v1.1 registries.
pub struct NativeOciTransport {
    base_scheme: Scheme,
    base_host: String,
    base_port: u16,
    auth: NativeAuth,
    tls_config: Option<Arc<ClientConfig>>,
}

const MAX_HTTP_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_HEADER_LINE_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_HEADERS: usize = 512;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const TLS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);
const MIRROR_ONLY_TLS_FLAGS: [&str; 4] = [
    "--src-tls-profile",
    "--src-ca-cert",
    "--dst-tls-profile",
    "--dst-ca-cert",
];

impl NativeOciTransport {
    pub fn new(base_url: &str, auth: NativeAuth) -> Result<Self> {
        let (scheme, host, port, _) = parse_http_url(base_url)?;
        if scheme == Scheme::Https {
            tls::parse_server_name(&host)?;
        }
        if scheme == Scheme::Http && !is_loopback_host(&host) && auth.has_credentials() {
            return Err(format!(
                "refusing to transmit registry credentials over cleartext http:// to non-loopback host '{host}' (use https://)"
            )
            .into());
        }
        Ok(Self {
            base_scheme: scheme,
            base_host: host,
            base_port: port,
            auth,
            tls_config: None,
        })
    }

    /// Override the TLS 1.3 [`ClientConfig`] used for `https://` requests (defaults to
    /// [`tls::third_party_tls_config`]`(None)` when unset).
    pub fn with_tls_config(mut self, tls_config: Arc<ClientConfig>) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    fn execute(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> vfs::Result<OciHttpReply> {
        if !is_valid_http_token(method)
            || url.is_empty()
            || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#')
        {
            return Err(Errno::EINVAL);
        }
        let (scheme, host, port, path_and_query) = if has_http_or_https_scheme(url) {
            parse_http_url(url).map_err(|_| Errno::EINVAL)?
        } else if url.starts_with("//") {
            return Err(Errno::EINVAL);
        } else if url.starts_with('/') {
            (
                self.base_scheme,
                self.base_host.clone(),
                self.base_port,
                url.to_string(),
            )
        } else {
            return Err(Errno::EPROTONOSUPPORT);
        };

        // Never allow downgrading an https:// base transport to cleartext http://.
        if self.base_scheme == Scheme::Https && scheme == Scheme::Http {
            return Err(Errno::EACCES);
        }

        let same_origin = scheme == self.base_scheme
            && hosts_match(&host, &self.base_host)
            && port == self.base_port;
        let mut has_auth_header = false;
        for (k, v) in headers {
            if !is_valid_header_name(k)
                || k.eq_ignore_ascii_case("host")
                || v.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(Errno::EINVAL);
            }
            if !same_origin && is_cross_origin_restricted_header(k) {
                return Err(Errno::EACCES);
            }
            if is_sensitive_auth_header(k) {
                has_auth_header = true;
                if scheme == Scheme::Http && !is_loopback_host(&host) {
                    return Err(Errno::EACCES);
                }
            }
        }

        let host_header = format_host_header(scheme, &host, port);
        let mut req = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
        );
        let mut has_len = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-length") {
                has_len = true;
            }
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        if !has_len && (!body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH")) {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");

        match scheme {
            Scheme::Http => {
                let require_loopback = is_loopback_host(&host)
                    || has_auth_header
                    || (same_origin && self.auth.has_credentials());
                let deadline = Instant::now() + CONNECT_TIMEOUT;
                let mut stream = connect_tcp_with_deadline(
                    &host,
                    port,
                    deadline,
                    require_loopback,
                    Some(IO_TIMEOUT),
                )?;
                let reply = round_trip_http(&mut stream, method, req.as_bytes(), body);
                let _ = stream.shutdown(Shutdown::Both);
                reply
            }
            Scheme::Https => {
                let tls_cfg = match &self.tls_config {
                    Some(cfg) => Arc::clone(cfg),
                    None => tls::third_party_tls_config(None).map_err(|_| Errno::EIO)?,
                };
                let server_name = tls::parse_server_name(&host).map_err(|_| Errno::EINVAL)?;
                let deadline = Instant::now() + CONNECT_TIMEOUT;
                let tcp = connect_tcp_with_deadline(&host, port, deadline, false, None)?;
                let conn =
                    rustls::ClientConnection::new(tls_cfg, server_name).map_err(|_| Errno::EIO)?;
                let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
                complete_tls_handshake_with_deadline(&mut tls_stream, deadline)?;
                let reply = round_trip_http(&mut tls_stream, method, req.as_bytes(), body);
                // Always emit best-effort close_notify even if HTTP parsing failed on a healthy
                // TLS stream, so peers reading to EOF do not observe unexpected truncation.
                shutdown_tls_stream(&mut tls_stream);
                reply
            }
        }
    }
}

fn remaining_until(deadline: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
}

fn resolve_socket_addrs_with_deadline(
    host: &str,
    port: u16,
    deadline: Instant,
) -> vfs::Result<Vec<SocketAddr>> {
    let rem = remaining_until(deadline).ok_or(Errno::ETIMEDOUT)?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let host_owned = host.to_string();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let res = (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(Iterator::collect::<Vec<_>>);
        let _ = tx.send(res);
    });
    match rx.recv_timeout(rem) {
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(Errno::ENOTCONN),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(Errno::ETIMEDOUT),
    }
}

fn verify_loopback_peer_addr(peer: std::io::Result<SocketAddr>) -> vfs::Result<()> {
    let addr = peer.map_err(|_| Errno::EACCES)?;
    if !is_loopback_ip(addr.ip()) {
        return Err(Errno::EACCES);
    }
    Ok(())
}

fn connect_tcp_addrs_with_deadline(
    addrs: &[SocketAddr],
    deadline: Instant,
    require_loopback: bool,
    post_connect_timeout: Option<Duration>,
) -> vfs::Result<TcpStream> {
    if addrs.is_empty() {
        return Err(Errno::ENOTCONN);
    }
    if require_loopback && addrs.iter().any(|a| !is_loopback_ip(a.ip())) {
        return Err(Errno::EACCES);
    }
    let mut timed_out = false;
    for addr in addrs {
        let rem = remaining_until(deadline).ok_or(Errno::ETIMEDOUT)?;
        match TcpStream::connect_timeout(addr, rem) {
            Ok(stream) => {
                if require_loopback {
                    verify_loopback_peer_addr(stream.peer_addr())?;
                }
                if let Some(io_timeout) = post_connect_timeout {
                    stream
                        .set_read_timeout(Some(io_timeout))
                        .map_err(|_| Errno::EIO)?;
                    stream
                        .set_write_timeout(Some(io_timeout))
                        .map_err(|_| Errno::EIO)?;
                }
                return Ok(stream);
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                timed_out = true;
            }
            Err(_) => {}
        }
    }
    if timed_out || remaining_until(deadline).is_none() {
        Err(Errno::ETIMEDOUT)
    } else {
        Err(Errno::ENOTCONN)
    }
}

fn connect_tcp_with_deadline(
    host: &str,
    port: u16,
    deadline: Instant,
    require_loopback: bool,
    post_connect_timeout: Option<Duration>,
) -> vfs::Result<TcpStream> {
    let addrs = resolve_socket_addrs_with_deadline(host, port, deadline)?;
    connect_tcp_addrs_with_deadline(&addrs, deadline, require_loopback, post_connect_timeout)
}

fn complete_tls_handshake_with_deadline(
    tls_stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    deadline: Instant,
) -> vfs::Result<()> {
    // Drive write_tls / read_tls one syscall per iteration instead of `complete_io`'s internal
    // loop so intermittent slow-drip progress cannot keep resetting socket timeouts past `deadline`.
    while tls_stream.conn.is_handshaking() {
        let rem = remaining_until(deadline).ok_or(Errno::ETIMEDOUT)?;
        let sock_timeout = rem.max(Duration::from_micros(1));
        if tls_stream.conn.wants_write() {
            tls_stream
                .sock
                .set_write_timeout(Some(sock_timeout))
                .map_err(|_| Errno::EIO)?;
            match tls_stream.conn.write_tls(&mut tls_stream.sock) {
                Ok(0) => return Err(Errno::ENOTCONN),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    if remaining_until(deadline).is_none() {
                        return Err(Errno::ETIMEDOUT);
                    }
                }
                Err(_) => return Err(Errno::ENOTCONN),
            }
            continue;
        }
        if !tls_stream.conn.wants_read() {
            break;
        }
        tls_stream
            .sock
            .set_read_timeout(Some(sock_timeout))
            .map_err(|_| Errno::EIO)?;
        match tls_stream.conn.read_tls(&mut tls_stream.sock) {
            Ok(0) => return Err(Errno::ENOTCONN),
            Ok(_) => {
                if tls_stream.conn.process_new_packets().is_err() {
                    if let Some(alert_rem) = remaining_until(deadline) {
                        let alert_to = alert_rem
                            .min(TLS_SHUTDOWN_TIMEOUT)
                            .max(Duration::from_micros(1));
                        let _ = tls_stream.sock.set_write_timeout(Some(alert_to));
                        while tls_stream.conn.wants_write() {
                            match tls_stream.conn.write_tls(&mut tls_stream.sock) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                    }
                    return Err(Errno::EACCES);
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                if remaining_until(deadline).is_none() {
                    return Err(Errno::ETIMEDOUT);
                }
            }
            Err(_) => return Err(Errno::ENOTCONN),
        }
    }
    // Flush any remaining client handshake flight (e.g. TLS 1.3 Finished) under the same deadline.
    while tls_stream.conn.wants_write() {
        let rem = remaining_until(deadline).ok_or(Errno::ETIMEDOUT)?;
        let sock_timeout = rem.max(Duration::from_micros(1));
        tls_stream
            .sock
            .set_write_timeout(Some(sock_timeout))
            .map_err(|_| Errno::EIO)?;
        match tls_stream.conn.write_tls(&mut tls_stream.sock) {
            Ok(0) => return Err(Errno::ENOTCONN),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                if remaining_until(deadline).is_none() {
                    return Err(Errno::ETIMEDOUT);
                }
            }
            Err(_) => return Err(Errno::ENOTCONN),
        }
    }
    // Restore normal HTTP I/O timeouts once the TLS handshake completes.
    tls_stream
        .sock
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|_| Errno::EIO)?;
    tls_stream
        .sock
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|_| Errno::EIO)?;
    Ok(())
}

fn shutdown_tls_stream(
    tls_stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
) {
    let _ = tls_stream
        .sock
        .set_write_timeout(Some(TLS_SHUTDOWN_TIMEOUT));
    tls_stream.conn.send_close_notify();
    while tls_stream.conn.wants_write() {
        match tls_stream.conn.write_tls(&mut tls_stream.sock) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = tls_stream.sock.flush();
    let _ = tls_stream.sock.shutdown(Shutdown::Write);
}

fn round_trip_http<S: Read + Write>(
    stream: &mut S,
    method: &str,
    req_head: &[u8],
    body: &[u8],
) -> vfs::Result<OciHttpReply> {
    stream.write_all(req_head).map_err(|_| Errno::ENOTCONN)?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|_| Errno::ENOTCONN)?;
    }
    stream.flush().map_err(|_| Errno::ENOTCONN)?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if read_bounded_line(&mut reader, &mut status_line, MAX_HEADER_LINE_BYTES)? == 0 {
        return Err(Errno::EIO);
    }
    let mut parts = status_line.split_ascii_whitespace();
    let http_ver = parts.next().ok_or(Errno::EIO)?;
    if !http_ver.starts_with("HTTP/1.") {
        return Err(Errno::EIO);
    }
    let status: u16 = parts
        .next()
        .filter(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse().ok())
        .filter(|&code| (100..=599).contains(&code))
        .ok_or(Errno::EIO)?;

    let mut resp_headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = read_bounded_line(&mut reader, &mut line, MAX_HEADER_LINE_BYTES)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if resp_headers.len() >= MAX_RESPONSE_HEADERS {
            return Err(Errno::EIO);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed: usize = val.parse().map_err(|_| Errno::EIO)?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(Errno::EIO);
                }
                content_length = Some(parsed);
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            resp_headers.push((key, val));
        }
    }

    let resp_body = if method.eq_ignore_ascii_case("HEAD")
        || status == 204
        || status == 304
        || (100..200).contains(&status)
    {
        Vec::new()
    } else if chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(Errno::EFBIG);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|_| Errno::EIO)?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_BODY_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|_| Errno::EIO)?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(Errno::EFBIG);
        }
        buf
    };

    Ok(OciHttpReply {
        status,
        headers: resp_headers,
        body: resp_body,
    })
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> vfs::Result<usize> {
    out.clear();
    let mut raw = Vec::new();
    let n = reader
        .take((max_bytes as u64) + 1)
        .read_until(b'\n', &mut raw)
        .map_err(|_| Errno::EIO)?;
    if raw.len() > max_bytes {
        return Err(Errno::EIO);
    }
    let text = String::from_utf8(raw).map_err(|_| Errno::EIO)?;
    *out = text;
    Ok(n)
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_valid_header_name(s: &str) -> bool {
    is_valid_http_token(s)
}

fn is_sensitive_auth_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("authorization")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("x-process-token")
        || name.eq_ignore_ascii_case("cookie")
}

fn is_cross_origin_restricted_header(name: &str) -> bool {
    is_sensitive_auth_header(name) || name.eq_ignore_ascii_case("x-os-instance")
}

fn hosts_match(a: &str, b: &str) -> bool {
    let na = a.strip_suffix('.').unwrap_or(a);
    let nb = b.strip_suffix('.').unwrap_or(b);
    na.eq_ignore_ascii_case(nb)
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`,
/// `::ffff:127.0.0.0/8`), where local cleartext development/test registries are permitted.
fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .eq_ignore_ascii_case("localhost")
    {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

fn format_host_header(scheme: Scheme, host: &str, port: u16) -> String {
    let formatted_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == scheme.default_port() {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

fn strip_ascii_scheme_prefix<'a>(url: &'a str, prefix: &[u8]) -> Option<&'a str> {
    let head = url.as_bytes().get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        url.get(prefix.len()..)
    } else {
        None
    }
}

fn has_http_or_https_scheme(url: &str) -> bool {
    strip_ascii_scheme_prefix(url, b"http://").is_some()
        || strip_ascii_scheme_prefix(url, b"https://").is_some()
}

impl OciTransport for NativeOciTransport {
    fn request<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, OciHttpReply> {
        Box::pin(async move { self.execute(method, url, headers, body) })
    }

    fn token_auth_headers(&self) -> Vec<(String, String)> {
        if let (Some(tok), Some(inst)) = (&self.auth.token, &self.auth.instance) {
            return vec![
                ("X-Process-Token".into(), tok.clone()),
                ("X-OS-Instance".into(), inst.clone()),
            ];
        }
        if let (Some(user), Some(pass)) = (&self.auth.user, &self.auth.password) {
            let encoded = STANDARD.encode(format!("{user}:{pass}"));
            return vec![("Authorization".into(), format!("Basic {encoded}"))];
        }
        Vec::new()
    }
}

fn parse_http_url(url: &str) -> Result<(Scheme, String, u16, String)> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#') {
        return Err(format!("invalid characters in URL {url:?}").into());
    }
    let (scheme, rest) = if let Some(rest) = strip_ascii_scheme_prefix(url, b"https://") {
        (Scheme::Https, rest)
    } else if let Some(rest) = strip_ascii_scheme_prefix(url, b"http://") {
        (Scheme::Http, rest)
    } else {
        return Err(
            format!("only http:// and https:// URLs are supported by xtask oci (got {url})")
                .into(),
        );
    };
    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(format!("empty host in URL {url}").into());
    }
    if authority.contains('@') || authority.contains('\\') {
        return Err(format!("invalid authority in URL {url}").into());
    }
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_raw, tail)) = after_open.split_once(']') else {
            return Err(format!("unclosed IPv6 bracket in URL {url}").into());
        };
        let v6: Ipv6Addr = ipv6_raw
            .parse()
            .map_err(|_| format!("invalid IPv6 host in URL {url}"))?;
        let port = if tail.is_empty() {
            scheme.default_port()
        } else if let Some(port_raw) = tail.strip_prefix(':') {
            parse_nonzero_port(port_raw, url)?
        } else {
            return Err(format!("invalid IPv6 authority suffix in URL {url}").into());
        };
        (v6.to_string(), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(format!("unexpected bracket in URL {url}").into());
        }
        match authority.rsplit_once(':') {
            Some((h, p)) => {
                if h.contains(':') {
                    return Err(format!("IPv6 literal must be bracketed in URL {url}").into());
                }
                (h.to_string(), parse_nonzero_port(p, url)?)
            }
            None => (authority.to_string(), scheme.default_port()),
        }
    };
    if host.is_empty() {
        return Err(format!("empty host in URL {url}").into());
    }
    Ok((scheme, host, port, path))
}

fn parse_nonzero_port(raw: &str, url: &str) -> Result<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port '{raw}' in URL {url}").into());
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| format!("invalid port '{raw}' in URL {url}"))?;
    if port == 0 {
        return Err(format!("port 0 is not allowed in URL {url}").into());
    }
    Ok(port)
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> vfs::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        if read_bounded_line(reader, &mut size_line, MAX_HEADER_LINE_BYTES)? == 0 {
            return Err(Errno::EIO);
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| Errno::EIO)?;
        if chunk_len == 0 {
            for _ in 0..=MAX_RESPONSE_HEADERS {
                let mut trailer = String::new();
                let n = read_bounded_line(reader, &mut trailer, MAX_HEADER_LINE_BYTES)?;
                if n == 0 || trailer == "\r\n" || trailer == "\n" {
                    return Ok(out);
                }
            }
            return Err(Errno::EIO);
        }
        let start = out.len();
        let end = start.checked_add(chunk_len).ok_or(Errno::EFBIG)?;
        if end > MAX_HTTP_BODY_BYTES {
            return Err(Errno::EFBIG);
        }
        out.resize(end, 0);
        reader
            .read_exact(&mut out[start..end])
            .map_err(|_| Errno::EIO)?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|_| Errno::EIO)?;
        if crlf != *b"\r\n" {
            return Err(Errno::EIO);
        }
    }
}

fn now_timespec() -> Timespec {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Timespec {
        sec: dur.as_secs(),
        nsec: dur.subsec_nanos(),
    }
}

fn run_sync<T>(fut: impl std::future::Future<Output = vfs::Result<T>>) -> Result<T> {
    match vfs::now_or_never(fut) {
        Some(Ok(v)) => Ok(v),
        Some(Err(e)) => Err(format!("cowfs/oci error: {e:?}").into()),
        None => Err("unexpected pending future in native xtask oci".into()),
    }
}

fn open_native_stores(dir: &Path) -> Result<(Rc<NativeSqliteHeadStore>, Rc<NativePackStore>)> {
    fs::create_dir_all(dir)?;
    let head =
        Rc::new(NativeSqliteHeadStore::open(dir).map_err(|e| format!("open head store: {e:?}"))?);
    let packs = Rc::new(NativePackStore::open(dir).map_err(|e| format!("open pack store: {e:?}"))?);
    Ok((head, packs))
}

fn load_mldsa87_seed(path: &Path) -> Result<[u8; ML_DSA_87_SEED_LEN]> {
    let mut bytes = fs::read(path)?;
    let seed: [u8; ML_DSA_87_SEED_LEN] = if bytes.len() == ML_DSA_87_SEED_LEN {
        bytes.as_slice().try_into()?
    } else {
        unhex(std::str::from_utf8(&bytes)?.trim())?
    };
    bytes.fill(0);
    Ok(seed)
}

fn load_slh_dsa_sk(path: &Path) -> Result<[u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN]> {
    let mut bytes = fs::read(path)?;
    let sk: [u8; SLH_DSA_SHA2_256S_SECRET_KEY_LEN] =
        if bytes.len() == SLH_DSA_SHA2_256S_SECRET_KEY_LEN {
            bytes.as_slice().try_into()?
        } else {
            unhex(std::str::from_utf8(&bytes)?.trim())?
        };
    bytes.fill(0);
    Ok(sk)
}

fn populate_cowfs_from_host_dir(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    host_root: &Path,
) -> Result<()> {
    let mut cred = Cred::root();
    cred.umask = 0;
    populate_dir_rec(fs, &cred, fs.root(), host_root)?;
    run_sync(fs.commit_tx_group())?;
    Ok(())
}

fn populate_dir_rec(
    fs: &CowFs<NativeSqliteHeadStore, NativePackStore>,
    cred: &Cred,
    dir_handle: abi::fs::Handle,
    host_dir: &Path,
) -> Result<()> {
    let mut entries: Vec<_> =
        fs::read_dir(host_dir)?.collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF-8 filename in --root")?;
        let meta = entry.metadata()?;
        let path = entry.path();
        if meta.is_dir() {
            let child = run_sync(fs.mkdir(cred, &dir_handle, &name, 0o755))?;
            populate_dir_rec(fs, cred, child.handle, &path)?;
        } else if meta.is_file() {
            let data = fs::read(&path)?;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                (meta.permissions().mode() & 0o777) as u16
            };
            #[cfg(not(unix))]
            let mode = 0o644u16;
            let mut create_opts = OpenOptions::new();
            create_opts.read(true).write(true).create_new(true);
            let (_, open_ref) = run_sync(fs.create(cred, &dir_handle, &name, mode, &create_opts))?;
            run_sync(fs.write_at(&open_ref, &data, WriteAt::Offset(0)))?;
            run_sync(fs.release(&open_ref))?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            let target_str = target
                .to_str()
                .ok_or("non-UTF-8 symlink target in --root")?;
            run_sync(fs.symlink(cred, &dir_handle, &name, target_str))?;
        }
    }
    Ok(())
}

fn parse_cli_opts(rest: &[String]) -> Result<BTreeMap<String, Vec<String>>> {
    let mut opts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--strip-setuid"
            | "--rooted-symlinks"
            | "--uncompressed"
            | "--referrers"
            | "--allow-unsigned-dev"
            | "--allow-public-unencrypted" => {
                opts.entry(arg.clone()).or_default().push("true".into());
            }
            k if k.starts_with("--") => {
                if let Some((flag, val)) = k.split_once('=') {
                    opts.entry(flag.to_string())
                        .or_default()
                        .push(val.to_string());
                } else {
                    let val = iter
                        .next()
                        .ok_or_else(|| format!("missing value for {k}"))?;
                    opts.entry(k.to_string()).or_default().push(val.clone());
                }
            }
            other => return Err(format!("unexpected argument {other}").into()),
        }
    }
    Ok(opts)
}

fn parse_bool_flag(opts: &BTreeMap<String, Vec<String>>, flag: &str) -> Result<bool> {
    let Some(vals) = opts.get(flag) else {
        return Ok(false);
    };
    let mut parsed = false;
    for raw in vals {
        match raw.as_str() {
            "true" => parsed = true,
            "false" => parsed = false,
            other => {
                return Err(format!(
                    "invalid boolean value '{other}' for {flag} (expected 'true' or 'false')"
                )
                .into());
            }
        }
    }
    Ok(parsed)
}

fn get_unique_opt<'a>(
    opts: &'a BTreeMap<String, Vec<String>>,
    flag: &str,
) -> Result<Option<&'a str>> {
    let Some(vals) = opts.get(flag) else {
        return Ok(None);
    };
    if vals.len() > 1 {
        return Err(format!("duplicate option {flag}").into());
    }
    Ok(vals.first().map(String::as_str))
}

fn reject_mirror_only_tls_flags(
    subcommand: &str,
    opts: &BTreeMap<String, Vec<String>>,
) -> Result<()> {
    if subcommand == "mirror" {
        return Ok(());
    }
    for flag in MIRROR_ONLY_TLS_FLAGS {
        if opts.contains_key(flag) {
            return Err(format!(
                "option {flag} is only valid for 'oci mirror', not 'oci {subcommand}' (use --tls-profile / --ca-cert)"
            )
            .into());
        }
    }
    Ok(())
}

fn parse_tls_options(
    opts: &BTreeMap<String, Vec<String>>,
    prefix: &str,
) -> Result<(TlsProfile, Option<PathBuf>)> {
    if prefix.is_empty() {
        for flag in MIRROR_ONLY_TLS_FLAGS {
            if opts.contains_key(flag) {
                return Err(format!(
                    "option {flag} is only valid for 'oci mirror' (use --tls-profile / --ca-cert)"
                )
                .into());
            }
        }
    }
    let profile_flag = format!("--{prefix}tls-profile");
    let ca_flag = format!("--{prefix}ca-cert");
    let raw_profile = match get_unique_opt(opts, &profile_flag)? {
        Some(v) => Some(v),
        None if !prefix.is_empty() => get_unique_opt(opts, "--tls-profile")?,
        None => None,
    };
    let profile = match raw_profile {
        Some(raw) => TlsProfile::parse(raw).map_err(Box::<dyn std::error::Error>::from)?,
        None => TlsProfile::ThirdParty,
    };
    let raw_ca = match get_unique_opt(opts, &ca_flag)? {
        Some(v) => Some(v),
        None if !prefix.is_empty() => get_unique_opt(opts, "--ca-cert")?,
        None => None,
    };
    if let Some(path) = raw_ca
        && path.is_empty()
    {
        return Err(format!("empty value for {ca_flag}").into());
    }
    if profile == TlsProfile::OsStrict && raw_ca.is_none() {
        let required_ca = if prefix.is_empty() {
            "--ca-cert".to_string()
        } else {
            format!("--{prefix}ca-cert (or --ca-cert)")
        };
        return Err(format!(
            "{profile_flag} os-strict requires {required_ca} <path> (pinned ML-DSA-87 trust anchor)"
        )
        .into());
    }
    Ok((profile, raw_ca.map(PathBuf::from)))
}

fn build_transport_from_opts(
    registry: &str,
    auth: NativeAuth,
    opts: &BTreeMap<String, Vec<String>>,
    prefix: &str,
) -> Result<NativeOciTransport> {
    let (profile, ca_cert) = parse_tls_options(opts, prefix)?;
    let tls_cfg = tls::client_config_for_profile(profile, ca_cert.as_deref())
        .map_err(Box::<dyn std::error::Error>::from)?;
    Ok(NativeOciTransport::new(registry, auth)?.with_tls_config(tls_cfg))
}

pub fn run(args: Vec<String>) -> Result<()> {
    let Some((sub, rest)) = args.split_first() else {
        println!("{OCI_HELP}");
        return Ok(());
    };
    if matches!(sub.as_str(), "help" | "--help" | "-h") {
        println!("{OCI_HELP}");
        return Ok(());
    }

    let opts = parse_cli_opts(rest)?;
    if matches!(
        sub.as_str(),
        "push-snapshot"
            | "pull-snapshot"
            | "import-tar"
            | "export-tar"
            | "push-tar"
            | "sign"
            | "verify"
    ) {
        reject_mirror_only_tls_flags(sub, &opts)?;
    }

    let get = |k: &str| opts.get(k).and_then(|v| v.first()).map(String::as_str);
    let req = |k: &str| get(k).ok_or_else(|| format!("missing required option {k}"));
    let auth_for = |prefix: &str| NativeAuth {
        user: get(&format!("--{prefix}user")).map(str::to_owned),
        password: get(&format!("--{prefix}password")).map(str::to_owned),
        token: get(&format!("--{prefix}token")).map(str::to_owned),
        instance: get(&format!("--{prefix}instance")).map(str::to_owned),
    };

    match sub.as_str() {
        "push-snapshot" => {
            let (head, packs) = open_native_stores(Path::new(req("--store")?))?;
            let vol = VolumeId(req("--volume")?.to_string());
            let registry = req("--registry")?;
            let oci_ref = OciReference::parse(req("--ref")?).ok_or("invalid --ref")?;
            let shard_max = get("--shard-max")
                .map(|s| s.parse::<usize>())
                .transpose()?
                .unwrap_or(128);
            let allow_public_unencrypted = parse_bool_flag(&opts, "--allow-public-unencrypted")?;
            let client = OciClient::new(
                registry,
                Rc::new(build_transport_from_opts(registry, auth_for(""), &opts, "")?),
            );
            let resp = run_sync(push_cowfs_snapshot(
                &*head,
                &*packs,
                &vol,
                get("--snapshot"),
                &client,
                &oci_ref.repo,
                &oci_ref.reference,
                OciPushOptions {
                    max_layers_per_shard: shard_max,
                    allow_public_unencrypted,
                    strict_encryption_policy: true,
                    ..OciPushOptions::default()
                },
            ))?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        "pull-snapshot" => {
            let (head, packs) = open_native_stores(Path::new(req("--store")?))?;
            let vol = VolumeId(req("--volume")?.to_string());
            let registry = req("--registry")?;
            let oci_ref = OciReference::parse(req("--ref")?).ok_or("invalid --ref")?;
            let allow_unsigned_dev = parse_bool_flag(&opts, "--allow-unsigned-dev")?;
            let allow_public_unencrypted = parse_bool_flag(&opts, "--allow-public-unencrypted")?;
            let trust: Option<Trust> = get("--trust")
                .map(|p| -> Result<Trust> { Ok(Trust::parse(&fs::read(p)?)?) })
                .transpose()?;
            if trust.is_none() && !allow_unsigned_dev {
                return Err(
                    "pull-snapshot requires --trust FILE (or explicit --allow-unsigned-dev for development)"
                        .into(),
                );
            }
            let client = OciClient::new(
                registry,
                Rc::new(build_transport_from_opts(registry, auth_for(""), &opts, "")?),
            );
            let resp = run_sync(cowfs::oci_snapshot::pull_cowfs_snapshot_with_options(
                &client,
                &oci_ref.repo,
                &oci_ref.reference,
                &*head,
                &*packs,
                &vol,
                get("--snapshot"),
                now_timespec(),
                trust.as_ref(),
                allow_unsigned_dev,
                cowfs::oci_snapshot::OciPullOptions {
                    allow_public_unencrypted,
                    crypto: None,
                    initial_epoch: None,
                },
            ))?;
            println!("{}", serde_json::to_string_pretty(&resp)?);
        }
        "import-tar" => {
            if opts.contains_key("--tls-profile") || opts.contains_key("--ca-cert") {
                let (profile, ca_cert) = parse_tls_options(&opts, "")?;
                let _ = tls::client_config_for_profile(profile, ca_cert.as_deref())
                    .map_err(Box::<dyn std::error::Error>::from)?;
            }
            let (head, packs) = open_native_stores(Path::new(req("--store")?))?;
            let vol = VolumeId(req("--volume")?.to_string());
            let tar_paths = opts.get("--tar").ok_or("missing required option --tar")?;
            let diff_ids = opts.get("--diff-id").cloned().unwrap_or_default();
            let mut raw_layers: Vec<Vec<u8>> = Vec::with_capacity(tar_paths.len());
            for p in tar_paths {
                raw_layers.push(fs::read(p)?);
            }
            let inputs: Vec<OciTarLayerInput<'_>> = raw_layers
                .iter()
                .enumerate()
                .map(|(i, b)| OciTarLayerInput {
                    bytes: b.as_slice(),
                    expected_diff_id: diff_ids.get(i).map(String::as_str),
                })
                .collect();
            let mut import_opts = OciTarImportOptions {
                setuid_policy: if parse_bool_flag(&opts, "--strip-setuid")? {
                    SetuidPolicy::Strip
                } else {
                    SetuidPolicy::Reject
                },
                symlink_policy: if parse_bool_flag(&opts, "--rooted-symlinks")? {
                    SymlinkPolicy::RootedAbsolute
                } else {
                    SymlinkPolicy::StrictConfined
                },
                ..Default::default()
            };
            if let Some(raw) = get("--max-bytes") {
                let limit = raw.parse::<u64>()?;
                if limit == 0 {
                    return Err("--max-bytes must be >= 1".into());
                }
                import_opts.max_layer_uncompressed_bytes = limit;
                import_opts.max_total_uncompressed_bytes = limit;
                import_opts.max_file_bytes = import_opts.max_file_bytes.min(limit);
            }
            if let Some(raw) = get("--max-inodes") {
                let limit = raw.parse::<usize>()?;
                if limit == 0 {
                    return Err("--max-inodes must be >= 1".into());
                }
                import_opts.max_inodes = limit;
            }
            if let Some(raw) = get("--max-entries") {
                let limit = raw.parse::<usize>()?;
                if limit == 0 {
                    return Err("--max-entries must be >= 1".into());
                }
                import_opts.max_entries = limit;
            }
            let cfg = CowFsConfig::local_native(Rc::new(now_timespec));
            let report = run_sync(import_oci_tar_layers(
                head,
                packs,
                vol,
                &inputs,
                &import_opts,
                get("--snapshot"),
                cfg,
            ))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "volume": report.volume,
                    "root": report.root,
                    "epoch": report.epoch,
                    "snapshot": report.snapshot,
                    "diff_ids": report.diff_ids,
                    "entries_imported": report.entries_imported,
                    "uncompressed_bytes": report.uncompressed_bytes,
                }))?
            );
        }
        "export-tar" => {
            if opts.contains_key("--tls-profile") || opts.contains_key("--ca-cert") {
                let (profile, ca_cert) = parse_tls_options(&opts, "")?;
                let _ = tls::client_config_for_profile(profile, ca_cert.as_deref())
                    .map_err(Box::<dyn std::error::Error>::from)?;
            }
            let (head, packs) = open_native_stores(Path::new(req("--store")?))?;
            let vol = VolumeId(req("--volume")?.to_string());
            let mode = match get("--snapshot") {
                Some(s) => CowFsOpenMode::Snapshot(s.to_string()),
                None => CowFsOpenMode::ReadOnly,
            };
            let cfg = CowFsConfig::local_native(Rc::new(now_timespec));
            let fs = run_sync(CowFs::open(head, packs, vol, mode, cfg))?;
            let export_opts = OciTarExportOptions {
                compress: !parse_bool_flag(&opts, "--uncompressed")?,
                reproducible: true,
                ..Default::default()
            };
            let layer = run_sync(export_cowfs_oci_tar_layer(&fs, &export_opts))?;
            let _ = run_sync(fs.close_clean());
            fs::write(req("--out")?, &layer.bytes)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "media_type": layer.media_type,
                    "diff_id": layer.diff_id,
                    "blob_digest": layer.blob_digest,
                    "blob_size": layer.blob_size,
                    "uncompressed_size": layer.uncompressed_size,
                    "entries_exported": layer.entries_exported,
                }))?
            );
        }
        "push-tar" => {
            let registry = req("--registry")?;
            let oci_ref = OciReference::parse(req("--ref")?).ok_or("invalid --ref")?;
            let client = OciClient::new(
                registry,
                Rc::new(build_transport_from_opts(registry, auth_for(""), &opts, "")?),
            );
            let export_opts = OciTarExportOptions {
                compress: !parse_bool_flag(&opts, "--uncompressed")?,
                reproducible: true,
                ..Default::default()
            };
            let arch = get("--arch").unwrap_or("amd64");
            let os = get("--os").unwrap_or("linux");

            if let Some(root_dir) = get("--root") {
                let tmp_dir = std::env::temp_dir().join(format!(
                    "xtask-oci-push-tar-{}-{}",
                    std::process::id(),
                    now_timespec().nsec
                ));
                let _ = fs::remove_dir_all(&tmp_dir);
                let (head, packs) = open_native_stores(&tmp_dir)?;
                let vol = VolumeId("push-tar-tmp".into());
                run_sync(CowFs::format_volume(
                    &*head,
                    &*packs,
                    vol.clone(),
                    0,
                    0,
                    0o755,
                    now_timespec(),
                ))?;
                let cfg = CowFsConfig::local_native(Rc::new(now_timespec));
                let cowfs = run_sync(CowFs::open(
                    head,
                    packs,
                    vol,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                ))?;
                populate_cowfs_from_host_dir(&cowfs, Path::new(root_dir))?;
                let resp = run_sync(export_and_push_oci_image(
                    &cowfs,
                    &client,
                    &oci_ref.repo,
                    &oci_ref.reference,
                    &export_opts,
                    arch,
                    os,
                    None,
                ))?;
                let _ = run_sync(cowfs.close_clean());
                let _ = fs::remove_dir_all(&tmp_dir);
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                let (head, packs) = open_native_stores(Path::new(req("--store")?))?;
                let vol = VolumeId(req("--volume")?.to_string());
                let mode = match get("--snapshot") {
                    Some(s) => CowFsOpenMode::Snapshot(s.to_string()),
                    None => CowFsOpenMode::ReadOnly,
                };
                let cfg = CowFsConfig::local_native(Rc::new(now_timespec));
                let cowfs = run_sync(CowFs::open(head, packs, vol, mode, cfg))?;
                let resp = run_sync(export_and_push_oci_image(
                    &cowfs,
                    &client,
                    &oci_ref.repo,
                    &oci_ref.reference,
                    &export_opts,
                    arch,
                    os,
                    None,
                ))?;
                let _ = run_sync(cowfs.close_clean());
                println!("{}", serde_json::to_string_pretty(&resp)?);
            }
        }
        "sign" => {
            let registry = req("--registry")?;
            let oci_ref = OciReference::parse(req("--ref")?).ok_or("invalid --ref")?;
            let mut seed = load_mldsa87_seed(Path::new(req("--key-file")?))?;
            let mut slh_sk = match load_slh_dsa_sk(Path::new(req("--slh-key-file")?)) {
                Ok(sk) => sk,
                Err(e) => {
                    seed.fill(0);
                    return Err(e);
                }
            };
            let client = OciClient::new(
                registry,
                Rc::new(build_transport_from_opts(registry, auth_for(""), &opts, "")?),
            );
            let (subject_digest, subject_mt, subject_bytes) =
                run_sync(client.get_manifest(&oci_ref.repo, &oci_ref.reference))?;
            let dual = sign_dual_v4(
                SIGNING_DOMAIN_OCI_ARTIFACT_V4,
                &subject_bytes,
                &seed,
                &slh_sk,
            );
            seed.fill(0);
            slh_sk.fill(0);
            let dual = dual?;
            let mldsa_key = dual.mldsa.key.clone();
            let slh_key = dual.slh.key.clone();
            let sig_payload = serde_json::to_vec(&dual)?;
            let ref_digest = run_sync(attach_pqc_signature(
                &client,
                &oci_ref.repo,
                &subject_digest,
                &subject_mt,
                subject_bytes.len() as u64,
                &sig_payload,
            ))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "version": os_image::SIGNATURE_VERSION,
                    "domain": SIGNING_DOMAIN_OCI_ARTIFACT_V4,
                    "artifact_type": os_oci::OS_SIGNATURE_ARTIFACT_TYPE_V4,
                    "subject_digest": subject_digest,
                    "referrer_digest": ref_digest,
                    "alg": format!("{ALG_ML_DSA_87}+{ALG_SLH_DSA_SHA2_256S}"),
                    "key": mldsa_key,
                    "mldsa_key": mldsa_key,
                    "slh_key": slh_key,
                }))?
            );
        }
        "verify" => {
            let registry = req("--registry")?;
            let oci_ref = OciReference::parse(req("--ref")?).ok_or("invalid --ref")?;
            let trust = Trust::parse(&fs::read(req("--trust")?)?)?;
            let now = get("--now").map(|r| r.parse::<u64>()).transpose()?;
            let client = OciClient::new(
                registry,
                Rc::new(build_transport_from_opts(registry, auth_for(""), &opts, "")?),
            );
            let (subject_digest, mldsa_key, slh_key) = run_sync(verify_pqc_referrers_dual_at(
                &client,
                &oci_ref.repo,
                &oci_ref.reference,
                &trust,
                now,
            ))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "verified": true,
                    "version": os_image::SIGNATURE_VERSION,
                    "domain": SIGNING_DOMAIN_OCI_ARTIFACT_V4,
                    "subject_digest": subject_digest,
                    "alg": format!("{ALG_ML_DSA_87}+{ALG_SLH_DSA_SHA2_256S}"),
                    "key": mldsa_key,
                    "mldsa_key": mldsa_key,
                    "slh_key": slh_key,
                }))?
            );
        }
        "mirror" => {
            let src_reg = req("--src-registry")?;
            let dst_reg = req("--dst-registry")?;
            let src_ref = OciReference::parse(req("--src-ref")?).ok_or("invalid --src-ref")?;
            let dst_ref = OciReference::parse(req("--dst-ref")?).ok_or("invalid --dst-ref")?;
            let src_client = OciClient::new(
                src_reg,
                Rc::new(build_transport_from_opts(
                    src_reg,
                    auth_for("src-"),
                    &opts,
                    "src-",
                )?),
            );
            let dst_client = OciClient::new(
                dst_reg,
                Rc::new(build_transport_from_opts(
                    dst_reg,
                    auth_for("dst-"),
                    &opts,
                    "dst-",
                )?),
            );
            let digest = run_sync(mirror_oci_artifact(
                &src_client,
                &src_ref.repo,
                &src_ref.reference,
                &dst_client,
                &dst_ref.repo,
                &dst_ref.reference,
                parse_bool_flag(&opts, "--referrers")?,
            ))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "mirrored_digest": digest,
                    "dst_repo": dst_ref.repo,
                    "dst_reference": dst_ref.reference,
                }))?
            );
        }
        other => return Err(format!("unknown oci subcommand {other}\n{OCI_HELP}").into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn explicit_boolean_flag_parsing_handles_bare_true_false_and_bogus() {
        for flag in ["--allow-public-unencrypted", "--allow-unsigned-dev"] {
            let empty = parse_cli_opts(&sv(&[])).unwrap();
            assert!(!parse_bool_flag(&empty, flag).unwrap());

            let bare = parse_cli_opts(&sv(&[flag])).unwrap();
            assert!(parse_bool_flag(&bare, flag).unwrap());

            let eq_true = parse_cli_opts(&sv(&[&format!("{flag}=true")])).unwrap();
            assert!(parse_bool_flag(&eq_true, flag).unwrap());

            let eq_false = parse_cli_opts(&sv(&[&format!("{flag}=false")])).unwrap();
            assert!(
                !parse_bool_flag(&eq_false, flag).unwrap(),
                "{flag}=false MUST evaluate to false"
            );

            let override_false = parse_cli_opts(&sv(&[flag, &format!("{flag}=false")])).unwrap();
            assert!(!parse_bool_flag(&override_false, flag).unwrap());

            for bad in ["bogus", "1", "0", "yes", "TRUE", ""] {
                let bogus = parse_cli_opts(&sv(&[&format!("{flag}={bad}")])).unwrap();
                let err = parse_bool_flag(&bogus, flag).unwrap_err();
                assert!(
                    err.to_string().contains("invalid boolean value"),
                    "unexpected error for {flag}={bad}: {err}"
                );
            }

            let bad_then_good =
                parse_cli_opts(&sv(&[&format!("{flag}=bogus"), &format!("{flag}=true")])).unwrap();
            assert!(parse_bool_flag(&bad_then_good, flag).is_err());
        }
    }

    #[test]
    fn url_parsing_and_host_header_elide_default_ports_and_preserve_ipv6() {
        let (s, h, p, path) = parse_http_url("https://registry.example.com/v2/").unwrap();
        assert_eq!((s, h.as_str(), p, path.as_str()), (Scheme::Https, "registry.example.com", 443, "/v2/"));
        assert_eq!(format_host_header(s, &h, p), "registry.example.com");

        let (s, h, p, path) = parse_http_url("https://registry.example.com:8443/v2/app").unwrap();
        assert_eq!((s, h.as_str(), p, path.as_str()), (Scheme::Https, "registry.example.com", 8443, "/v2/app"));
        assert_eq!(format_host_header(s, &h, p), "registry.example.com:8443");

        let (s, h, p, path) = parse_http_url("http://127.0.0.1?q=1").unwrap();
        assert_eq!((s, h.as_str(), p, path.as_str()), (Scheme::Http, "127.0.0.1", 80, "/?q=1"));
        assert_eq!(format_host_header(s, &h, p), "127.0.0.1");

        let (s, h, p, path) = parse_http_url("https://[::1]/v2/").unwrap();
        assert_eq!((s, h.as_str(), p, path.as_str()), (Scheme::Https, "::1", 443, "/v2/"));
        assert_eq!(format_host_header(s, &h, p), "[::1]");

        let (s, h, p, _) = parse_http_url("https://[::1]:9443/v2/").unwrap();
        assert_eq!(format_host_header(s, &h, p), "[::1]:9443");

        for bad in [
            "ftp://example.com/v2/",
            "https://user:pass@example.com/v2/",
            "https://example.com:0/v2/",
            "https://[::1/v2/",
            "https://::1/v2/",
            "https://example.com/v2/\r\nX-Injected: 1",
            "https://example.com/v2/\x00",
            "https://example.com/v2/#frag",
            "https://example.com\\evil/v2/",
        ] {
            assert!(parse_http_url(bad).is_err(), "expected URL rejection for {bad:?}");
        }
    }

    #[test]
    fn loopback_host_classification() {
        for allowed in [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "127.0.0.1",
            "127.255.254.1",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "[::ffff:127.0.0.42]",
        ] {
            assert!(is_loopback_host(allowed), "expected loopback for {allowed:?}");
        }
        for remote in [
            "registry.example.com",
            "evil.localhost",
            "localhost.evil.com",
            "10.0.0.1",
            "192.168.1.1",
            "128.0.0.1",
            "::",
            "::ffff:10.0.0.1",
            "2001:db8::1",
        ] {
            assert!(!is_loopback_host(remote), "expected non-loopback for {remote:?}");
        }
    }

    #[test]
    fn tls_cli_option_parsing_and_os_strict_requires_ca_cert() {
        let empty = parse_cli_opts(&sv(&[])).unwrap();
        assert_eq!(parse_tls_options(&empty, "").unwrap(), (TlsProfile::ThirdParty, None));

        let missing_ca = parse_cli_opts(&sv(&["--tls-profile", "os-strict"])).unwrap();
        let err = parse_tls_options(&missing_ca, "").unwrap_err().to_string();
        assert!(err.contains("--ca-cert"), "unexpected error: {err}");

        let strict_alias_missing = parse_cli_opts(&sv(&["--tls-profile=strict"])).unwrap();
        assert!(parse_tls_options(&strict_alias_missing, "").is_err());

        let strict_ok =
            parse_cli_opts(&sv(&["--tls-profile", "os-strict", "--ca-cert", "/tmp/ca.pem"]))
                .unwrap();
        assert_eq!(
            parse_tls_options(&strict_ok, "").unwrap(),
            (TlsProfile::OsStrict, Some(PathBuf::from("/tmp/ca.pem")))
        );

        let third_party_ca =
            parse_cli_opts(&sv(&["--tls-profile=third-party", "--ca-cert=/tmp/extra.pem"]))
                .unwrap();
        assert_eq!(
            parse_tls_options(&third_party_ca, "").unwrap(),
            (TlsProfile::ThirdParty, Some(PathBuf::from("/tmp/extra.pem")))
        );

        let bogus = parse_cli_opts(&sv(&["--tls-profile", "tls12"])).unwrap();
        assert!(parse_tls_options(&bogus, "").is_err());

        let dup =
            parse_cli_opts(&sv(&["--tls-profile", "third-party", "--tls-profile", "os-strict"]))
                .unwrap();
        assert!(parse_tls_options(&dup, "").is_err());

        // Mirror inherits shared --tls-profile / --ca-cert unless overridden per side.
        let mirror_opts = parse_cli_opts(&sv(&[
            "--tls-profile",
            "os-strict",
            "--ca-cert",
            "/etc/os/ca.pem",
            "--dst-tls-profile",
            "third-party",
        ]))
        .unwrap();
        assert_eq!(
            parse_tls_options(&mirror_opts, "src-").unwrap(),
            (TlsProfile::OsStrict, Some(PathBuf::from("/etc/os/ca.pem")))
        );
        assert_eq!(
            parse_tls_options(&mirror_opts, "dst-").unwrap(),
            (TlsProfile::ThirdParty, Some(PathBuf::from("/etc/os/ca.pem")))
        );

        let mirror_src_missing_ca = parse_cli_opts(&sv(&[
            "--src-tls-profile",
            "os-strict",
            "--dst-ca-cert",
            "/etc/os/dst.pem",
        ]))
        .unwrap();
        assert!(parse_tls_options(&mirror_src_missing_ca, "src-").is_err());
    }

    #[test]
    fn refuses_cleartext_non_loopback_auth_downgrade_cross_origin_and_crlf() {
        let authed = NativeAuth {
            user: Some("alice".into()),
            password: Some("secret".into()),
            ..NativeAuth::default()
        };
        assert!(NativeOciTransport::new("http://registry.example.com", authed.clone()).is_err());

        let token_authed = NativeAuth {
            token: Some("tok".into()),
            instance: Some("inst".into()),
            ..NativeAuth::default()
        };
        assert!(NativeOciTransport::new("http://10.0.0.5:5000", token_authed).is_err());

        // Direct Authorization header to non-loopback http:// must fail BEFORE connecting.
        let plain_remote =
            NativeOciTransport::new("http://registry.example.com", NativeAuth::default()).unwrap();
        assert_eq!(
            plain_remote
                .execute(
                    "GET",
                    "/v2/",
                    &[("Authorization".into(), "Bearer secret".into())],
                    &[],
                )
                .unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(
            plain_remote
                .execute(
                    "GET",
                    "/v2/",
                    &[("X-Process-Token".into(), "secret".into())],
                    &[],
                )
                .unwrap_err(),
            Errno::EACCES
        );

        // https:// base transport refuses downgrade to http:// and cross-origin Authorization.
        let https_remote =
            NativeOciTransport::new("https://registry.example.com", authed).unwrap();
        assert_eq!(
            https_remote
                .execute("GET", "http://registry.example.com/v2/", &[], &[])
                .unwrap_err(),
            Errno::EACCES
        );
        assert_eq!(
            https_remote
                .execute(
                    "GET",
                    "https://other.example.com/v2/",
                    &[("Authorization".into(), "Bearer secret".into())],
                    &[],
                )
                .unwrap_err(),
            Errno::EACCES
        );

        // CRLF and control characters in method, URL, and headers are rejected.
        assert_eq!(
            https_remote.execute("GET\r\n", "/v2/", &[], &[]).unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            https_remote
                .execute("GET", "/v2/\r\nX-Evil: 1", &[], &[])
                .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            https_remote
                .execute("GET", "//evil.example.com/v2/", &[], &[])
                .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            https_remote
                .execute("GET", "/v2/", &[("X-Bad\r\n".into(), "v".into())], &[])
                .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            https_remote
                .execute("GET", "/v2/", &[("X-Ok".into(), "bad\x00val".into())], &[])
                .unwrap_err(),
            Errno::EINVAL
        );
        assert_eq!(
            https_remote
                .execute("GET", "/v2/", &[("Host".into(), "spoof.example".into())], &[])
                .unwrap_err(),
            Errno::EINVAL
        );
    }

    #[test]
    fn allows_cleartext_loopback_http_with_authorization() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut req_lines = Vec::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                req_lines.push(line);
            }
            let body = b"{\"ok\":true}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            sock.write_all(resp.as_bytes()).unwrap();
            sock.write_all(body).unwrap();
            sock.flush().unwrap();
            req_lines
        });

        let auth = NativeAuth {
            user: Some("dev".into()),
            password: Some("pass".into()),
            ..NativeAuth::default()
        };
        let transport = NativeOciTransport::new(&format!("http://127.0.0.1:{port}"), auth).unwrap();
        let hdrs = transport.token_auth_headers();
        let reply = transport.execute("GET", "/v2/", &hdrs, &[]).unwrap();
        let req_lines = server.join().unwrap();

        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"{\"ok\":true}");
        assert!(
            req_lines
                .iter()
                .any(|l| l.eq_ignore_ascii_case(&format!("Host: 127.0.0.1:{port}\r\n"))),
            "missing expected Host header: {req_lines:?}"
        );
        assert!(
            req_lines
                .iter()
                .any(|l| l.starts_with("Authorization: Basic ")),
            "expected loopback Authorization header: {req_lines:?}"
        );
    }

    #[test]
    fn loopback_https_os_strict_mldsa87_mlkem1024_roundtrip_and_untrusted_rejection() {
        let bundle = tls::test_certs::generate_mldsa87_self_signed(
            "localhost",
            &["localhost"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );
        let server_cfg =
            tls::os_strict_server_config(vec![bundle.cert_der.clone()], bundle.key_der).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_cfg_clone = Arc::clone(&server_cfg);
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(server_cfg_clone).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            let kx = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
            let cipher = tls.conn.negotiated_cipher_suite();
            let version = tls.conn.protocol_version();

            let mut reader = BufReader::new(&mut tls);
            let mut req_lines = Vec::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                req_lines.push(line);
            }
            drop(reader);

            let body = b"{\"schemaVersion\":2,\"pqc\":\"os-strict\"}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nDocker-Distribution-Api-Version: registry/2.0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(resp.as_bytes()).unwrap();
            tls.write_all(body).unwrap();
            tls.flush().unwrap();
            tls.conn.send_close_notify();
            while tls.conn.wants_write() {
                if tls.conn.write_tls(&mut tls.sock).is_err() {
                    break;
                }
            }
            let _ = tls.sock.flush();
            (version, cipher, kx, req_lines)
        });

        let client_tls = tls::os_strict_tls_config_from_pem(&bundle.cert_pem).unwrap();
        let transport = NativeOciTransport::new(
            &format!("https://127.0.0.1:{port}"),
            NativeAuth {
                user: Some("pqc".into()),
                password: Some("secret".into()),
                ..NativeAuth::default()
            },
        )
        .unwrap()
        .with_tls_config(client_tls);

        let hdrs = transport.token_auth_headers();
        let reply = transport.execute("GET", "/v2/", &hdrs, &[]).unwrap();
        let (version, cipher, kx, req_lines) = server.join().unwrap();

        assert_eq!(reply.status, 200);
        assert_eq!(reply.body, b"{\"schemaVersion\":2,\"pqc\":\"os-strict\"}");
        assert_eq!(version, Some(rustls::ProtocolVersion::TLSv1_3));
        assert_eq!(
            cipher,
            Some(rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384)
        );
        assert_eq!(kx, Some(rustls::NamedGroup::MLKEM1024));
        assert!(
            req_lines
                .iter()
                .any(|l| l.starts_with("Authorization: Basic "))
        );

        // Untrusted ML-DSA-87 server cert must fail closed during TLS handshake.
        let untrusted_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let untrusted_port = untrusted_listener.local_addr().unwrap().port();
        let server_cfg_untrusted = Arc::clone(&server_cfg);
        let untrusted_server = std::thread::spawn(move || {
            let Ok((tcp, _)) = untrusted_listener.accept() else {
                return;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(server_cfg_untrusted).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 16];
            let _ = tls.read(&mut buf);
        });

        let other_ca = tls::test_certs::generate_mldsa87_self_signed(
            "localhost",
            &["localhost"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );
        let wrong_client_tls = tls::os_strict_tls_config_from_pem(&other_ca.cert_pem).unwrap();
        let wrong_transport = NativeOciTransport::new(
            &format!("https://127.0.0.1:{untrusted_port}"),
            NativeAuth::default(),
        )
        .unwrap()
        .with_tls_config(wrong_client_tls);

        let err = wrong_transport.execute("GET", "/v2/", &[], &[]).unwrap_err();
        let _ = untrusted_server.join();
        assert_eq!(err, Errno::EACCES, "expected EACCES on untrusted TLS cert");

        // Verify default third_party_tls_config(None) rejects self-signed cert too.
        let default_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let default_port = default_listener.local_addr().unwrap().port();
        let server_cfg_default = Arc::clone(&server_cfg);
        let default_server = std::thread::spawn(move || {
            let Ok((tcp, _)) = default_listener.accept() else {
                return;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(server_cfg_default).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 16];
            let _ = tls.read(&mut buf);
        });
        let default_transport = NativeOciTransport::new(
            &format!("https://127.0.0.1:{default_port}"),
            NativeAuth::default(),
        )
        .unwrap();
        let default_err = default_transport
            .execute("GET", "/v2/", &[], &[])
            .unwrap_err();
        let _ = default_server.join();
        assert_eq!(
            default_err,
            Errno::EACCES,
            "default third_party trust roots must reject untrusted self-signed cert"
        );

        // Verify build_transport_from_opts end-to-end with --tls-profile os-strict --ca-cert FILE.
        let ca_path = std::env::temp_dir().join(format!(
            "xtask-oci-test-ca-{}-{}.pem",
            std::process::id(),
            now_timespec().nsec
        ));
        fs::write(&ca_path, &bundle.cert_pem).unwrap();
        let cli_opts = parse_cli_opts(&sv(&[
            "--tls-profile",
            "os-strict",
            "--ca-cert",
            ca_path.to_str().unwrap(),
        ]))
        .unwrap();
        let cli_transport = build_transport_from_opts(
            &format!("https://127.0.0.1:{default_port}"),
            NativeAuth::default(),
            &cli_opts,
            "",
        );
        let _ = fs::remove_file(&ca_path);
        assert!(cli_transport.is_ok(), "expected os-strict --ca-cert build to succeed");
    }

    #[test]
    fn cleartext_loopback_peer_addr_and_resolved_addrs_verified() {
        for good in ["127.0.0.1", "127.200.1.2", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = good.parse().unwrap();
            assert!(is_loopback_ip(ip), "expected loopback for {good}");
            assert!(verify_loopback_peer_addr(Ok(SocketAddr::new(ip, 5000))).is_ok());
        }
        for bad in [
            "0.0.0.0",
            "10.0.0.1",
            "93.184.216.34",
            "::",
            "2001:db8::1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(!is_loopback_ip(ip), "expected non-loopback for {bad}");
            assert_eq!(
                verify_loopback_peer_addr(Ok(SocketAddr::new(ip, 5000))).unwrap_err(),
                Errno::EACCES
            );
        }
        assert_eq!(
            verify_loopback_peer_addr(Err(std::io::Error::other("no peer"))).unwrap_err(),
            Errno::EACCES
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let lo_addr = listener.local_addr().unwrap();
        let remote_addr: SocketAddr = "93.184.216.34:5000".parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        assert_eq!(
            connect_tcp_addrs_with_deadline(&[lo_addr, remote_addr], deadline, true, None)
                .unwrap_err(),
            Errno::EACCES
        );
        let accept = std::thread::spawn(move || listener.accept().unwrap());
        let sock = connect_tcp_addrs_with_deadline(
            &[lo_addr],
            deadline,
            true,
            Some(IO_TIMEOUT),
        )
        .expect("pure loopback connect must succeed");
        assert!(is_loopback_ip(sock.peer_addr().unwrap().ip()));
        assert_eq!(sock.read_timeout().unwrap(), Some(IO_TIMEOUT));
        assert_eq!(sock.write_timeout().unwrap(), Some(IO_TIMEOUT));
        drop(sock);
        let _ = accept.join().unwrap();
    }

    #[test]
    fn connection_and_tls_handshake_enforce_single_overall_deadline() {
        let expired = Instant::now() - Duration::from_millis(1);
        let addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        ];
        assert_eq!(
            connect_tcp_addrs_with_deadline(&addrs, expired, false, None).unwrap_err(),
            Errno::ETIMEDOUT
        );
        assert_eq!(
            resolve_socket_addrs_with_deadline("127.0.0.1", 443, expired).unwrap_err(),
            Errno::ETIMEDOUT
        );

        // Slow-drip server sending 1 byte of a TLS record header/body periodically must NOT
        // keep `complete_tls_handshake_with_deadline` alive past the single overall deadline.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_millis(50)));
            let mut sink = [0u8; 2048];
            let _ = sock.read(&mut sink);
            // Valid TLS record header advertising 512 bytes of handshake payload, then drip 1 byte
            // every 15ms so individual reads keep making progress while handshake never finishes.
            let header = [0x16u8, 0x03, 0x03, 0x02, 0x00];
            if sock.write_all(&header).is_err() {
                return;
            }
            let _ = sock.flush();
            for _ in 0..100 {
                std::thread::sleep(Duration::from_millis(15));
                if sock.write_all(&[0x00]).is_err() {
                    break;
                }
                let _ = sock.flush();
            }
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let client_tls = tls::third_party_tls_config(None).unwrap();
        let server_name = tls::parse_server_name("127.0.0.1").unwrap();
        let conn = rustls::ClientConnection::new(client_tls, server_name).unwrap();
        let mut tls_stream = rustls::StreamOwned::new(conn, tcp);
        let start = Instant::now();
        let deadline = start + Duration::from_millis(120);
        let err = complete_tls_handshake_with_deadline(&mut tls_stream, deadline).unwrap_err();
        let elapsed = start.elapsed();
        drop(tls_stream);
        let _ = server.join();
        assert_eq!(err, Errno::ETIMEDOUT, "expected ETIMEDOUT on slow-drip TLS handshake");
        assert!(
            elapsed < Duration::from_millis(900),
            "handshake exceeded overall deadline despite slow-drip peer: {elapsed:?}"
        );

        // Positive case: successful handshake restores normal IO_TIMEOUT on the socket.
        let bundle = tls::test_certs::generate_mldsa87_self_signed(
            "localhost",
            &["localhost"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );
        let srv_cfg =
            tls::os_strict_server_config(vec![bundle.cert_der.clone()], bundle.key_der).unwrap();
        let ok_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let ok_srv = std::thread::spawn(move || {
            let (tcp, _) = ok_listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            while tls.conn.is_handshaking() {
                let _ = tls.conn.complete_io(&mut tls.sock);
            }
            let mut buf = [0u8; 8];
            let _ = tls.read(&mut buf);
        });
        let ok_tcp = TcpStream::connect(ok_addr).unwrap();
        let ok_cli = tls::os_strict_tls_config_from_pem(&bundle.cert_pem).unwrap();
        let ok_conn =
            rustls::ClientConnection::new(ok_cli, tls::parse_server_name("127.0.0.1").unwrap())
                .unwrap();
        let mut ok_stream = rustls::StreamOwned::new(ok_conn, ok_tcp);
        complete_tls_handshake_with_deadline(&mut ok_stream, Instant::now() + Duration::from_secs(5))
            .expect("loopback TLS handshake should succeed");
        assert_eq!(ok_stream.sock.read_timeout().unwrap(), Some(IO_TIMEOUT));
        assert_eq!(ok_stream.sock.write_timeout().unwrap(), Some(IO_TIMEOUT));
        shutdown_tls_stream(&mut ok_stream);
        let _ = ok_srv.join();
    }

    #[test]
    fn https_sends_close_notify_even_on_http_parse_error() {
        let bundle = tls::test_certs::generate_mldsa87_self_signed(
            "localhost",
            &["localhost"],
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );
        let srv_cfg =
            tls::os_strict_server_config(vec![bundle.cert_der.clone()], bundle.key_der).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            while tls.conn.is_handshaking() {
                tls.conn.complete_io(&mut tls.sock).unwrap();
            }
            let mut reader = BufReader::new(&mut tls);
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            drop(reader);
            // Send invalid HTTP status line over an otherwise healthy TLS 1.3 connection.
            tls.write_all(b"NOT_HTTP_RESPONSE\r\n").unwrap();
            tls.flush().unwrap();
            let mut eof_buf = [0u8; 8];
            let eof_res = tls.read(&mut eof_buf);
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(&mut tls.sock);
            eof_res
        });

        let client_tls = tls::os_strict_tls_config_from_pem(&bundle.cert_pem).unwrap();
        let transport = NativeOciTransport::new(
            &format!("https://127.0.0.1:{port}"),
            NativeAuth::default(),
        )
        .unwrap()
        .with_tls_config(client_tls);
        let err = transport.execute("GET", "/v2/", &[], &[]).unwrap_err();
        assert_eq!(err, Errno::EIO);

        let eof_res = server.join().unwrap();
        assert_eq!(
            eof_res.expect("peer must receive clean TLS close_notify instead of UnexpectedEof"),
            0
        );
    }

    #[test]
    fn rejects_misplaced_mirror_tls_flags_on_single_registry_commands() {
        for sub in [
            "push-snapshot",
            "pull-snapshot",
            "import-tar",
            "export-tar",
            "push-tar",
            "sign",
            "verify",
        ] {
            for flag in MIRROR_ONLY_TLS_FLAGS {
                let err = run(sv(&[sub, flag, "os-strict"])).unwrap_err().to_string();
                assert!(
                    err.contains(flag) && err.contains("oci mirror"),
                    "sub={sub} flag={flag}: unexpected err={err}"
                );
                let eq_err = run(sv(&[sub, &format!("{flag}=os-strict")]))
                    .unwrap_err()
                    .to_string();
                assert!(
                    eq_err.contains(flag) && eq_err.contains("oci mirror"),
                    "sub={sub} flag={flag}=...: unexpected err={eq_err}"
                );
            }
        }
        for flag in MIRROR_ONLY_TLS_FLAGS {
            let opts = parse_cli_opts(&sv(&[flag, "os-strict"])).unwrap();
            assert!(
                parse_tls_options(&opts, "").is_err(),
                "parse_tls_options with empty prefix must reject {flag}"
            );
        }
    }

    #[test]
    fn scheme_parsing_handles_multibyte_utf8_without_panicking() {
        for weird in [
            "éééé://example.com/v2/",
            "https:é/example.com/v2/",
            "http:/é/example.com/v2/",
            "🦀🦀🦀://example.com/v2/",
            "aééééé",
            "http://é",
        ] {
            let has = has_http_or_https_scheme(weird);
            if weird == "http://é" {
                assert!(has);
                let (scheme, host, port, path) = parse_http_url(weird).unwrap();
                assert_eq!((scheme, host.as_str(), port, path.as_str()), (Scheme::Http, "é", 80, "/"));
            } else {
                assert!(!has, "expected false for {weird:?}");
                assert!(parse_http_url(weird).is_err(), "expected Err for {weird:?}");
            }
        }
    }
}
