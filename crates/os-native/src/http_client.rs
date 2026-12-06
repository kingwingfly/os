//! Bounded HTTP/1.1 + RFC-6455 client WebSocket over `tokio::net::TcpStream` and native TLS 1.3
//! (`tokio-rustls`) for `os-native` kubelet control-plane, OCI registry, overlay uplink, and
//! remote-volume calls.

use crate::dev_backend::fill_os_random;
use crate::seat_server::{
    WS_HDR_LINE_MAX, WsEvent, WsFragState, read_bounded_line, ws_accept_key, ws_read_event,
    ws_write_frame,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;

pub const DEFAULT_HTTP_MAX_BODY: usize = 64 * 1024 * 1024;
const MAX_HEADER_LINES: usize = 128;
const TLS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

/// Returns `true` strictly for IPv4 loopback (`127.0.0.0/8`), IPv6 loopback (`::1`), or
/// IPv4-mapped IPv6 loopback (`::ffff:127.0.0.0/8`).
pub(crate) fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Returns `true` ONLY when `host` identifies a strictly local loopback interface
/// (`localhost`, `127.0.0.0/8`, `::1`, or IPv4-mapped loopback `::ffff:127.x.x.x`).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if unbracketed
        .strip_suffix('.')
        .unwrap_or(unbracketed)
        .eq_ignore_ascii_case("localhost")
    {
        return true;
    }
    unbracketed.parse::<IpAddr>().is_ok_and(is_loopback_ip)
}

pub(crate) fn verify_loopback_peer_addr(
    peer: io::Result<SocketAddr>,
    host: &str,
) -> Result<(), String> {
    let addr = peer.map_err(|e| {
        format!("refusing cleartext connection without verified loopback peer_addr for '{host}': {e}")
    })?;
    if !is_loopback_ip(addr.ip()) {
        return Err(format!(
            "refusing cleartext connection to non-loopback peer {} for host '{host}'",
            addr.ip()
        ));
    }
    Ok(())
}

fn has_sensitive_auth_header(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("x-process-token")
            || k.eq_ignore_ascii_case("cookie")
    })
}

async fn connect_tcp_addrs(
    host: &str,
    addrs: Vec<SocketAddr>,
    require_loopback: bool,
) -> Result<TcpStream, String> {
    if addrs.is_empty() {
        return Err(format!("connect {host}: DNS lookup returned zero addresses"));
    }
    if require_loopback {
        for addr in &addrs {
            if !is_loopback_ip(addr.ip()) {
                return Err(format!(
                    "refusing cleartext connection to non-loopback address {} for host '{host}'",
                    addr.ip()
                ));
            }
        }
    }
    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(tcp) => {
                if require_loopback {
                    verify_loopback_peer_addr(tcp.peer_addr(), host)?;
                }
                return Ok(tcp);
            }
            Err(e) => last_err = Some(e),
        }
    }
    match last_err {
        Some(e) => Err(format!("connect {host}: {e}")),
        None => Err(format!("connect {host}: failed to connect")),
    }
}

/// Unified plain TCP or TLS 1.3 client stream implementing [`AsyncRead`] and [`AsyncWrite`].
pub(crate) enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ParsedHttpUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub origin: String,
    pub host_header: String,
}

impl ParsedHttpUrl {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
            || raw.contains('#')
        {
            return Err(format!(
                "invalid URL {raw:?}: contains control characters, whitespace, backslash, or fragment"
            ));
        }

        let (tls, rest) = if let Some(r) = raw.strip_prefix("http://") {
            (false, r)
        } else if let Some(r) = raw.strip_prefix("ws://") {
            (false, r)
        } else if let Some(r) = raw.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = raw.strip_prefix("wss://") {
            (true, r)
        } else {
            return Err(format!(
                "invalid URL '{raw}': expected http://, https://, ws://, or wss://"
            ));
        };

        let (authority, path_and_query) = match rest.find(['/', '?']) {
            Some(idx) => {
                let auth = &rest[..idx];
                let pq = &rest[idx..];
                let pq = if pq.starts_with('/') {
                    pq.to_string()
                } else {
                    format!("/{pq}")
                };
                (auth, pq)
            }
            None => (rest, "/".to_string()),
        };
        if authority.is_empty() {
            return Err(format!("missing host in URL '{raw}'"));
        }
        if authority.contains('@') {
            return Err(format!("userinfo not permitted in URL '{raw}'"));
        }

        let default_port = if tls { 443u16 } else { 80u16 };
        let (host, port, host_header) = if let Some(after_lbr) = authority.strip_prefix('[') {
            let close = after_lbr
                .find(']')
                .ok_or_else(|| format!("unterminated IPv6 host in '{raw}'"))?;
            let ip = &after_lbr[..close];
            if ip.is_empty() || ip.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(format!("invalid IPv6 host in '{raw}'"));
            }
            let tail = &after_lbr[close + 1..];
            let port = if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| format!("invalid port in '{raw}'"))?
            } else if tail.is_empty() {
                default_port
            } else {
                return Err(format!("invalid authority in '{raw}'"));
            };
            if port == 0 {
                return Err(format!("invalid port 0 in '{raw}'"));
            }
            let hh = if port == default_port {
                format!("[{ip}]")
            } else {
                format!("[{ip}]:{port}")
            };
            (ip.to_string(), port, hh)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err(format!("invalid host in '{raw}'"));
            }
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in '{raw}'"))?;
            if port == 0 {
                return Err(format!("invalid port 0 in '{raw}'"));
            }
            let hh = if port == default_port {
                h.to_string()
            } else {
                format!("{h}:{port}")
            };
            (h.to_string(), port, hh)
        } else {
            (authority.to_string(), default_port, authority.to_string())
        };

        let origin_scheme = if tls { "https" } else { "http" };
        let origin = format!("{origin_scheme}://{host_header}");
        Ok(Self {
            tls,
            host,
            port,
            path_and_query,
            origin,
            host_header,
        })
    }

    pub fn connect_addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Bounded HTTP/1.1 client over `tokio::net::TcpStream` with native TLS 1.3 support.
///
/// Note: redirects (`3xx`) are returned directly to the caller and never followed automatically.
#[derive(Clone, Debug)]
pub struct HttpClient {
    pub timeout: Duration,
    pub max_body_bytes: usize,
    /// Optional TLS 1.3 client configuration for `https://` and `wss://` dials.
    /// Defaults to [`crate::tls::default_third_party_tls_config`] when `None`.
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// When `true`, cleartext `http://` and `ws://` dials are rejected unless the host is
    /// loopback and the connected socket's `peer_addr().ip()` is strictly loopback.
    pub require_loopback_cleartext: bool,
}

impl Default for HttpClient {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_body_bytes: DEFAULT_HTTP_MAX_BODY,
            tls_config: None,
            require_loopback_cleartext: false,
        }
    }
}

impl HttpClient {
    pub fn with_tls_config(mut self, cfg: Arc<rustls::ClientConfig>) -> Self {
        self.tls_config = Some(cfg);
        self
    }

    pub fn with_loopback_only_cleartext(mut self) -> Self {
        self.require_loopback_cleartext = true;
        self
    }

    pub fn resolve_url(base_url: &str, path_or_url: &str) -> String {
        if path_or_url.starts_with("http://") || path_or_url.starts_with("https://") {
            path_or_url.to_string()
        } else {
            let base = base_url.trim_end_matches('/');
            if path_or_url.starts_with('/') {
                format!("{base}{path_or_url}")
            } else {
                format!("{base}/{path_or_url}")
            }
        }
    }

    async fn connect_stream(
        &self,
        parsed: &ParsedHttpUrl,
        require_loopback: bool,
    ) -> Result<MaybeTlsStream, String> {
        let server_name = if parsed.tls {
            Some(crate::tls::parse_server_name(&parsed.host)?)
        } else {
            None
        };
        let tls_cfg = if parsed.tls {
            Some(match &self.tls_config {
                Some(cfg) => Arc::clone(cfg),
                None => crate::tls::default_third_party_tls_config()?,
            })
        } else {
            None
        };
        let tcp = if !parsed.tls && require_loopback {
            if !is_loopback_host(&parsed.host) {
                return Err(format!(
                    "refusing cleartext connection to non-loopback host '{}'",
                    parsed.host
                ));
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(parsed.connect_addr())
                .await
                .map_err(|e| format!("resolve {}: {e}", parsed.connect_addr()))?
                .collect();
            connect_tcp_addrs(&parsed.host, addrs, true).await?
        } else {
            TcpStream::connect(parsed.connect_addr())
                .await
                .map_err(|e| format!("connect {}: {e}", parsed.connect_addr()))?
        };
        let _ = tcp.set_nodelay(true);
        if let (Some(cfg), Some(sni)) = (tls_cfg, server_name) {
            let tls = tokio_rustls::TlsConnector::from(cfg)
                .connect(sni, tcp)
                .await
                .map_err(|e| format!("TLS handshake {}: {e}", parsed.connect_addr()))?;
            Ok(MaybeTlsStream::Tls(Box::new(tls)))
        } else {
            Ok(MaybeTlsStream::Plain(tcp))
        }
    }

    pub async fn request(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<HttpResponse, String> {
        if method.is_empty()
            || method
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(format!("invalid HTTP method {method:?}"));
        }
        let parsed = ParsedHttpUrl::parse(url)?;
        tokio::time::timeout(
            self.timeout,
            self.request_inner(method, &parsed, headers, body),
        )
        .await
        .map_err(|_| format!("HTTP {method} {url} timed out"))?
    }

    async fn request_inner(
        &self,
        method: &str,
        parsed: &ParsedHttpUrl,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<HttpResponse, String> {
        let mut req_head = String::with_capacity(256 + headers.len() * 48);
        req_head.push_str(method);
        req_head.push(' ');
        req_head.push_str(&parsed.path_and_query);
        req_head.push_str(" HTTP/1.1\r\n");
        req_head.push_str("Host: ");
        req_head.push_str(&parsed.host_header);
        req_head.push_str("\r\nConnection: close\r\n");

        let mut has_content_length = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("connection") {
                continue;
            }
            if k.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
            // Reject CR/LF header injection.
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("invalid CRLF in HTTP header".into());
            }
            req_head.push_str(k);
            req_head.push_str(": ");
            req_head.push_str(v);
            req_head.push_str("\r\n");
        }
        if !has_content_length && (!body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH")) {
            req_head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req_head.push_str("\r\n");

        let require_loopback = !parsed.tls
            && (self.require_loopback_cleartext
                || is_loopback_host(&parsed.host)
                || has_sensitive_auth_header(headers));
        let mut stream = self.connect_stream(parsed, require_loopback).await?;
        let is_tls = matches!(stream, MaybeTlsStream::Tls(_));
        let result = round_trip_http_stream(
            &mut stream,
            method,
            req_head.as_bytes(),
            body,
            self.max_body_bytes,
        )
        .await;
        if is_tls {
            let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, stream.shutdown()).await;
        }
        result
    }

    /// Connect to an RFC-6455 WebSocket endpoint (`ws://` or `wss://`) with optional custom HTTP
    /// headers, bounding TCP connect, TLS 1.3 handshake, and HTTP 101 upgrade under `self.timeout`.
    pub async fn connect_ws(
        &self,
        url: &str,
        extra_headers: &[(String, String)],
    ) -> Result<WsClientConn, String> {
        let parsed = ParsedHttpUrl::parse(url)?;
        tokio::time::timeout(
            self.timeout,
            self.connect_ws_inner(&parsed, extra_headers),
        )
        .await
        .map_err(|_| format!("ws connect {url} timed out"))?
    }

    async fn connect_ws_inner(
        &self,
        parsed: &ParsedHttpUrl,
        extra_headers: &[(String, String)],
    ) -> Result<WsClientConn, String> {
        let mut nonce = [0u8; 16];
        fill_os_random(&mut nonce).map_err(|e| format!("WebSocket nonce: {e:?}"))?;
        let key = B64.encode(nonce);
        let mut req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n",
            parsed.path_and_query, parsed.host_header
        );
        for (k, v) in extra_headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("invalid CRLF in WS header".into());
            }
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        let require_loopback = !parsed.tls
            && (self.require_loopback_cleartext
                || is_loopback_host(&parsed.host)
                || has_sensitive_auth_header(extra_headers));
        let stream = self
            .connect_stream(parsed, require_loopback)
            .await
            .map_err(|e| format!("ws {e}"))?;
        let is_tls = matches!(stream, MaybeTlsStream::Tls(_));
        let (r, mut w) = tokio::io::split(stream);
        let mut reader = BufReader::new(r);

        w.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("ws handshake write: {e}"))?;
        w.flush()
            .await
            .map_err(|e| format!("ws handshake flush: {e}"))?;

        let mut status_line = String::new();
        let mut status_ok = false;
        let mut accept_ok = false;
        let mut saw_end = false;
        let expected_accept = ws_accept_key(&key);
        for i in 0..MAX_HEADER_LINES {
            let Some(line) = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
                .await
                .map_err(|e| format!("ws handshake read: {e}"))?
            else {
                if is_tls {
                    let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, w.shutdown()).await;
                }
                return Err("unexpected EOF in WS handshake response".into());
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                saw_end = true;
                break;
            }
            if i == 0 {
                status_line = trimmed.to_string();
                if trimmed.contains(" 101 ") || trimmed.ends_with(" 101") {
                    status_ok = true;
                }
            } else if let Some((k, v)) = trimmed.split_once(':')
                && k.eq_ignore_ascii_case("sec-websocket-accept")
                && v.trim() == expected_accept
            {
                accept_ok = true;
            }
        }
        if !saw_end || !status_ok || !accept_ok {
            if is_tls {
                let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, w.shutdown()).await;
            }
            return Err(format!("websocket upgrade rejected ({status_line})"));
        }

        Ok(WsClientConn {
            reader,
            writer: w,
            frag_buf: None,
        })
    }
}

async fn round_trip_http_stream(
    stream: &mut MaybeTlsStream,
    method: &str,
    req_head: &[u8],
    body: &[u8],
    max_body_bytes: usize,
) -> Result<HttpResponse, String> {
    stream
        .write_all(req_head)
        .await
        .map_err(|e| format!("http write headers: {e}"))?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .await
            .map_err(|e| format!("http write body: {e}"))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| format!("http flush: {e}"))?;

    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
        .await
        .map_err(|e| format!("http read status: {e}"))?
        .ok_or_else(|| "unexpected EOF reading HTTP status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let _proto = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {status_line:?}"))?;
    let status_str = parts
        .next()
        .ok_or_else(|| format!("missing HTTP status code: {status_line:?}"))?;
    let status = status_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code: {status_str:?}"))?;

    let mut resp_headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut saw_end = false;
    for _ in 0..MAX_HEADER_LINES {
        let Some(line) = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
            .await
            .map_err(|e| format!("http read header: {e}"))?
        else {
            break;
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            saw_end = true;
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            resp_headers.push((key, val));
        }
    }
    if !saw_end {
        return Err("HTTP response headers exceeded limit or truncated".into());
    }

    let resp_body =
        if method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304) {
            Vec::new()
        } else if chunked {
            read_chunked_body(&mut reader, max_body_bytes).await?
        } else if let Some(len) = content_length {
            if len > max_body_bytes {
                return Err(format!("HTTP body {len} exceeds max {max_body_bytes}"));
            }
            let mut buf = vec![0u8; len];
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("http read exact body: {e}"))?;
            buf
        } else {
            read_to_eof_bounded(&mut reader, max_body_bytes).await?
        };

    Ok(HttpResponse {
        status,
        headers: resp_headers,
        body: resp_body,
    })
}

async fn read_chunked_body<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(size_line) = read_bounded_line(reader, 1024)
            .await
            .map_err(|e| format!("http chunk size: {e}"))?
        else {
            return Err("unexpected EOF reading HTTP chunk size".into());
        };
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid HTTP chunk size: {hex:?}"))?;
        if chunk_len == 0 {
            // Drain optional trailing headers until blank line.
            for _ in 0..32 {
                let Some(line) = read_bounded_line(reader, WS_HDR_LINE_MAX)
                    .await
                    .map_err(|e| format!("http chunk trailer: {e}"))?
                else {
                    break;
                };
                if line.trim().is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("chunked HTTP body exceeds max {max_bytes}"));
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .await
            .map_err(|e| format!("http chunk data: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(|e| format!("http chunk crlf: {e}"))?;
    }
    Ok(out)
}

async fn read_to_eof_bounded<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .await
            .map_err(|e| format!("http read eof body: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(format!("HTTP body exceeds max {max_bytes}"));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Active RFC-6455 client WebSocket connection (plain or TLS 1.3).
pub struct WsClientConn {
    reader: BufReader<tokio::io::ReadHalf<MaybeTlsStream>>,
    writer: tokio::io::WriteHalf<MaybeTlsStream>,
    frag_buf: Option<WsFragState>,
}

/// Split reader half of a client WebSocket connection (for full-duplex text + binary pumping).
pub struct WsClientReader {
    reader: BufReader<tokio::io::ReadHalf<MaybeTlsStream>>,
    frag_buf: Option<WsFragState>,
}

/// Split writer half of a client WebSocket connection.
pub struct WsClientWriter {
    writer: tokio::io::WriteHalf<MaybeTlsStream>,
}

/// High-level client WebSocket message event.
pub enum WsClientMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Close,
}

impl WsClientReader {
    pub async fn recv_message(&mut self) -> Result<Option<WsClientMessage>, String> {
        match ws_read_event(&mut self.reader, false, &mut self.frag_buf).await? {
            Some(WsEvent::Text(s)) => Ok(Some(WsClientMessage::Text(s))),
            Some(WsEvent::Binary(b)) => Ok(Some(WsClientMessage::Binary(b))),
            Some(WsEvent::Ping(p)) => Ok(Some(WsClientMessage::Ping(p))),
            Some(WsEvent::Close) => Ok(Some(WsClientMessage::Close)),
            None => Ok(None),
        }
    }
}

impl WsClientWriter {
    pub async fn send_text(&mut self, text: &str) -> Result<(), String> {
        ws_write_frame(&mut self.writer, 0x1, text.as_bytes(), true).await
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), String> {
        ws_write_frame(&mut self.writer, 0x2, data, true).await
    }

    pub async fn send_pong(&mut self, data: &[u8]) -> Result<(), String> {
        ws_write_frame(&mut self.writer, 0xA, data, true).await
    }

    pub async fn close(&mut self) {
        let _ = ws_write_frame(&mut self.writer, 0x8, &[], true).await;
        let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, self.writer.shutdown()).await;
    }
}

impl WsClientConn {
    pub fn into_split(self) -> (WsClientReader, WsClientWriter) {
        (
            WsClientReader {
                reader: self.reader,
                frag_buf: self.frag_buf,
            },
            WsClientWriter {
                writer: self.writer,
            },
        )
    }

    pub async fn send_text(&mut self, text: &str) -> Result<(), String> {
        ws_write_frame(&mut self.writer, 0x1, text.as_bytes(), true).await
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), String> {
        ws_write_frame(&mut self.writer, 0x2, data, true).await
    }

    pub async fn recv_message(&mut self) -> Result<Option<WsClientMessage>, String> {
        loop {
            match ws_read_event(&mut self.reader, false, &mut self.frag_buf).await? {
                Some(WsEvent::Text(s)) => return Ok(Some(WsClientMessage::Text(s))),
                Some(WsEvent::Binary(b)) => return Ok(Some(WsClientMessage::Binary(b))),
                Some(WsEvent::Ping(p)) => {
                    let _ = ws_write_frame(&mut self.writer, 0xA, &p, true).await;
                }
                Some(WsEvent::Close) | None => return Ok(None),
            }
        }
    }

    pub async fn recv_text(&mut self) -> Result<Option<String>, String> {
        loop {
            match ws_read_event(&mut self.reader, false, &mut self.frag_buf).await? {
                Some(WsEvent::Text(s)) => return Ok(Some(s)),
                Some(WsEvent::Binary(_)) => continue,
                Some(WsEvent::Ping(p)) => {
                    let _ = ws_write_frame(&mut self.writer, 0xA, &p, true).await;
                }
                Some(WsEvent::Close) | None => return Ok(None),
            }
        }
    }

    pub async fn close(&mut self) {
        let _ = ws_write_frame(&mut self.writer, 0x8, &[], true).await;
        let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, self.writer.shutdown()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::test_certs::loopback_ml_dsa_87_bundle;
    use crate::tls::{os_strict_server_config, os_strict_tls_config};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn parsed_http_url_handles_tls_defaults_ipv6_and_rejects_bad_input() {
        let https = ParsedHttpUrl::parse("https://example.com/v2/").unwrap();
        assert!(https.tls);
        assert_eq!(https.host, "example.com");
        assert_eq!(https.port, 443);
        assert_eq!(https.host_header, "example.com");
        assert_eq!(https.origin, "https://example.com");
        assert_eq!(https.path_and_query, "/v2/");

        let https_explicit = ParsedHttpUrl::parse("https://example.com:443?a=1").unwrap();
        assert!(https_explicit.tls);
        assert_eq!(https_explicit.port, 443);
        assert_eq!(https_explicit.host_header, "example.com");
        assert_eq!(https_explicit.path_and_query, "/?a=1");

        let wss_custom = ParsedHttpUrl::parse("wss://[::1]:8443/ws").unwrap();
        assert!(wss_custom.tls);
        assert_eq!(wss_custom.host, "::1");
        assert_eq!(wss_custom.port, 8443);
        assert_eq!(wss_custom.host_header, "[::1]:8443");
        assert_eq!(wss_custom.origin, "https://[::1]:8443");
        assert_eq!(wss_custom.connect_addr(), "[::1]:8443");

        let wss_default = ParsedHttpUrl::parse("wss://[::1]/ws").unwrap();
        assert!(wss_default.tls);
        assert_eq!(wss_default.port, 443);
        assert_eq!(wss_default.host_header, "[::1]");
        assert_eq!(wss_default.origin, "https://[::1]");

        let http_default = ParsedHttpUrl::parse("http://127.0.0.1:80/x").unwrap();
        assert!(!http_default.tls);
        assert_eq!(http_default.port, 80);
        assert_eq!(http_default.host_header, "127.0.0.1");
        assert_eq!(http_default.origin, "http://127.0.0.1");

        for bad in [
            "ftp://example.com/",
            "https://",
            "https://:443/",
            "https://user@example.com/",
            "https://example.com:0/",
            "https://example.com/a#frag",
            "https://example.com/a\r\nX-Bad: 1",
            "https://example.com/a b",
            "https://example.com\\evil",
            "https://[::1/",
            "https://[not-ipv6]/",
            "https://::1/",
        ] {
            assert!(ParsedHttpUrl::parse(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[tokio::test]
    async fn loopback_https_get_post_and_untrusted_rejection_os_strict() {
        let bundle = loopback_ml_dsa_87_bundle();
        let other = loopback_ml_dsa_87_bundle();
        let srv_cfg =
            os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key()).unwrap();
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    continue;
                };
                let mut reader = BufReader::new(&mut tls);
                let req_line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
                    .await
                    .unwrap()
                    .unwrap();
                let mut cl = 0usize;
                loop {
                    let line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
                        .await
                        .unwrap()
                        .unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        cl = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; cl];
                if cl > 0 {
                    reader.read_exact(&mut body).await.unwrap();
                }
                let reply_body = if req_line.starts_with("GET /hello ") {
                    b"hello-pqc".to_vec()
                } else if req_line.starts_with("POST /echo ") {
                    body
                } else {
                    b"not-found".to_vec()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply_body.len()
                );
                tls.write_all(head.as_bytes()).await.unwrap();
                tls.write_all(&reply_body).await.unwrap();
                tls.flush().await.unwrap();
                let _ = tls.shutdown().await;
            }
        });

        let client = HttpClient::default()
            .with_tls_config(os_strict_tls_config(bundle.root_store()).unwrap());

        let get_resp = client
            .request("GET", &format!("https://127.0.0.1:{port}/hello"), &[], &[])
            .await
            .expect("https GET");
        assert_eq!(get_resp.status, 200);
        assert_eq!(get_resp.body, b"hello-pqc");

        let post_resp = client
            .request(
                "POST",
                &format!("https://127.0.0.1:{port}/echo"),
                &[("Content-Type".into(), "application/octet-stream".into())],
                b"cnsa-2.0-payload",
            )
            .await
            .expect("https POST");
        assert_eq!(post_resp.status, 200);
        assert_eq!(post_resp.body, b"cnsa-2.0-payload");

        // Untrusted CA must fail closed!
        let bad_client = HttpClient::default()
            .with_tls_config(os_strict_tls_config(other.root_store()).unwrap());
        assert!(
            bad_client
                .request("GET", &format!("https://127.0.0.1:{port}/hello"), &[], &[])
                .await
                .is_err()
        );

        srv.await.unwrap();
    }

    #[tokio::test]
    async fn loopback_wss_echo_os_strict() {
        let bundle = loopback_ml_dsa_87_bundle();
        let srv_cfg =
            os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key()).unwrap();
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(sock).await.unwrap();
            let (r, mut w) = tokio::io::split(tls);
            let mut reader = BufReader::new(r);
            let mut ws_key = String::new();
            loop {
                let line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
                    .await
                    .unwrap()
                    .unwrap();
                let t = line.trim();
                if t.is_empty() {
                    break;
                }
                if let Some((k, v)) = t.split_once(':')
                    && k.eq_ignore_ascii_case("sec-websocket-key")
                {
                    ws_key = v.trim().to_string();
                }
            }
            let accept = ws_accept_key(&ws_key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            w.write_all(resp.as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            let mut frag = None;
            while let Some(evt) = ws_read_event(&mut reader, true, &mut frag).await.unwrap() {
                match evt {
                    WsEvent::Text(s) => {
                        ws_write_frame(&mut w, 0x1, s.as_bytes(), false)
                            .await
                            .unwrap();
                    }
                    WsEvent::Binary(b) => {
                        ws_write_frame(&mut w, 0x2, &b, false).await.unwrap();
                    }
                    WsEvent::Ping(p) => {
                        ws_write_frame(&mut w, 0xA, &p, false).await.unwrap();
                    }
                    WsEvent::Close => {
                        let _ = ws_write_frame(&mut w, 0x8, &[], false).await;
                        break;
                    }
                }
            }
            let _ = w.shutdown().await;
        });

        let client = HttpClient::default()
            .with_tls_config(os_strict_tls_config(bundle.root_store()).unwrap());
        let mut ws = client
            .connect_ws(&format!("wss://127.0.0.1:{port}/echo"), &[])
            .await
            .expect("wss connect");

        ws.send_text("hello-wss-pqc").await.unwrap();
        assert_eq!(ws.recv_text().await.unwrap().as_deref(), Some("hello-wss-pqc"));

        ws.send_binary(&[0xde, 0xad, 0xbe, 0xef]).await.unwrap();
        match ws.recv_message().await.unwrap() {
            Some(WsClientMessage::Binary(b)) => assert_eq!(b, vec![0xde, 0xad, 0xbe, 0xef]),
            _ => panic!("expected echoed binary frame"),
        }

        ws.close().await;
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn cleartext_loopback_peer_addr_verification_fails_closed() {
        for good in ["127.0.0.1", "127.42.9.1", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = good.parse().unwrap();
            assert!(is_loopback_ip(ip), "expected loopback IP for {good}");
            assert!(verify_loopback_peer_addr(Ok(SocketAddr::new(ip, 80)), "localhost").is_ok());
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
            assert!(!is_loopback_ip(ip), "expected non-loopback IP for {bad}");
            let err =
                verify_loopback_peer_addr(Ok(SocketAddr::new(ip, 80)), "localhost").unwrap_err();
            assert!(err.contains("non-loopback"), "{err}");
        }
        assert!(
            verify_loopback_peer_addr(Err(io::Error::other("no peer")), "localhost").is_err(),
            "missing peer_addr must fail closed"
        );

        // A poisoned resolver result mixing loopback + non-loopback must fail before dialing.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lo_addr = listener.local_addr().unwrap();
        let remote_addr: SocketAddr = "93.184.216.34:80".parse().unwrap();
        let err = connect_tcp_addrs("localhost", vec![lo_addr, remote_addr], true)
            .await
            .unwrap_err();
        assert!(err.contains("non-loopback"), "{err}");
        assert!(
            connect_tcp_addrs("localhost", vec![remote_addr], true)
                .await
                .unwrap_err()
                .contains("non-loopback")
        );

        // Pure loopback succeeds and passes peer_addr verification.
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = connect_tcp_addrs("localhost", vec![lo_addr], true)
            .await
            .expect("pure loopback connect must succeed");
        assert!(is_loopback_ip(stream.peer_addr().unwrap().ip()));
        drop(stream);
        let _ = accept.await.unwrap();

        // Direct HTTP/WS calls with credentials or require_loopback_cleartext fail before dial.
        let err = HttpClient::default()
            .request(
                "GET",
                "http://93.184.216.34:80/",
                &[("Authorization".into(), "Bearer secret".into())],
                &[],
            )
            .await
            .unwrap_err();
        assert!(err.contains("non-loopback"), "{err}");
        let Err(err) = HttpClient::default()
            .connect_ws(
                "ws://93.184.216.34:80/watch",
                &[("X-Process-Token".into(), "secret".into())],
            )
            .await
        else {
            panic!("expected non-loopback ws:// with token header to fail");
        };
        assert!(err.contains("non-loopback"), "{err}");
        let err = HttpClient::default()
            .with_loopback_only_cleartext()
            .request("GET", "http://93.184.216.34:80/", &[], &[])
            .await
            .unwrap_err();
        assert!(err.contains("non-loopback"), "{err}");
    }

    #[tokio::test]
    async fn https_client_sends_tls_close_notify_on_success_and_parse_error() {
        let bundle = loopback_ml_dsa_87_bundle();
        let srv_cfg =
            os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key()).unwrap();
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let mut peer_eof_results = Vec::new();
            for reply in [
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice(),
                b"MALFORMED_STATUS\r\n".as_slice(),
            ] {
                let (sock, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(sock).await.unwrap();
                let mut reader = BufReader::new(&mut tls);
                loop {
                    let line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
                        .await
                        .unwrap()
                        .unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                }
                tls.write_all(reply).await.unwrap();
                tls.flush().await.unwrap();
                // Wait for client's TLS close_notify alert (clean Ok(0), not UnexpectedEof).
                let mut eof_buf = [0u8; 8];
                let eof_res = tls.read(&mut eof_buf).await;
                peer_eof_results.push(eof_res);
                let _ = tls.shutdown().await;
            }
            peer_eof_results
        });

        let client = HttpClient::default()
            .with_tls_config(os_strict_tls_config(bundle.root_store()).unwrap());

        let ok = client
            .request("GET", &format!("https://127.0.0.1:{port}/ok"), &[], &[])
            .await
            .expect("valid https response");
        assert_eq!(ok.body, b"ok");

        assert!(
            client
                .request("GET", &format!("https://127.0.0.1:{port}/bad"), &[], &[])
                .await
                .is_err(),
            "malformed HTTP response must return Err"
        );

        let eof_results = srv.await.unwrap();
        assert_eq!(eof_results.len(), 2);
        for (idx, res) in eof_results.into_iter().enumerate() {
            assert_eq!(
                res.expect("server must observe clean TLS close_notify (not UnexpectedEof)"),
                0,
                "case {idx}: expected clean EOF after close_notify"
            );
        }
    }
}
