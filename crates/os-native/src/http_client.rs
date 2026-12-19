//! Bounded HTTP/1.1 (`hyper`) + RFC-6455 client WebSocket (`tokio-tungstenite`) over
//! `tokio::net::TcpStream` and native TLS 1.3 (`tokio-rustls`) for `os-native` kubelet
//! control-plane, OCI registry, overlay uplink, and remote-volume calls.

use crate::seat_server::FRAME_TEXT_MAX;
use bytes::Bytes;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use http::header::{CONNECTION, CONTENT_LENGTH, HOST, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper_util::rt::TokioIo;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::{Error as WsError, ProtocolError};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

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

        let parsed = url::Url::parse(raw).map_err(|e| format!("invalid URL '{raw}': {e}"))?;
        let tls = match parsed.scheme() {
            "http" | "ws" => false,
            "https" | "wss" => true,
            _ => {
                return Err(format!(
                    "invalid URL '{raw}': expected http://, https://, ws://, or wss://"
                ));
            }
        };

        let raw_authority = raw
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?']).next().unwrap_or(""))
            .unwrap_or("");
        if raw_authority.is_empty() {
            return Err(format!("missing host in URL '{raw}'"));
        }
        if raw_authority.contains('@')
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(format!("userinfo not permitted in URL '{raw}'"));
        }
        if parsed.port() == Some(0) {
            return Err(format!("invalid port 0 in '{raw}'"));
        }

        let default_port = if tls { 443u16 } else { 80u16 };
        let port = parsed.port_or_known_default().unwrap_or(default_port);
        let (host, host_header) = match parsed.host() {
            Some(url::Host::Ipv6(ip)) => {
                let hh = if port == default_port {
                    format!("[{ip}]")
                } else {
                    format!("[{ip}]:{port}")
                };
                (ip.to_string(), hh)
            }
            Some(url::Host::Ipv4(ip)) => {
                let h = ip.to_string();
                let hh = if port == default_port {
                    h.clone()
                } else {
                    format!("{h}:{port}")
                };
                (h, hh)
            }
            Some(url::Host::Domain(d)) if !d.is_empty() => {
                let h = d.to_string();
                let hh = if port == default_port {
                    h.clone()
                } else {
                    format!("{h}:{port}")
                };
                (h, hh)
            }
            _ => return Err(format!("missing host in URL '{raw}'")),
        };

        let path_and_query = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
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
        let http_method = Method::from_bytes(method.as_bytes())
            .map_err(|_| format!("invalid HTTP method {method:?}"))?;
        let mut builder = Request::builder()
            .method(http_method)
            .uri(&parsed.path_and_query)
            .header(HOST, &parsed.host_header)
            .header(CONNECTION, "close");

        let mut has_content_length = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("connection") {
                continue;
            }
            if k.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("invalid CRLF in HTTP header".into());
            }
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| format!("invalid HTTP header name {k:?}: {e}"))?;
            let val = HeaderValue::from_str(v)
                .map_err(|e| format!("invalid HTTP header value for {k:?}: {e}"))?;
            builder = builder.header(name, val);
        }
        if !has_content_length && (!body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH")) {
            builder = builder.header(CONTENT_LENGTH, body.len().to_string());
        }
        let req = builder
            .body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(|e| format!("build HTTP request: {e}"))?;

        let require_loopback = !parsed.tls
            && (self.require_loopback_cleartext
                || is_loopback_host(&parsed.host)
                || has_sensitive_auth_header(headers));
        let stream = self.connect_stream(parsed, require_loopback).await?;
        let is_tls = matches!(stream, MaybeTlsStream::Tls(_));
        round_trip_http_stream(stream, is_tls, method, req, self.max_body_bytes).await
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
        let scheme = if parsed.tls { "wss" } else { "ws" };
        let ws_uri = format!("{scheme}://{}{}", parsed.host_header, parsed.path_and_query);
        let mut req = ws_uri
            .as_str()
            .into_client_request()
            .map_err(|e| format!("invalid WS request {ws_uri:?}: {e}"))?;
        for (k, v) in extra_headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err("invalid CRLF in WS header".into());
            }
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| format!("invalid WS header name {k:?}: {e}"))?;
            let val = HeaderValue::from_str(v)
                .map_err(|e| format!("invalid WS header value for {k:?}: {e}"))?;
            req.headers_mut().append(name, val);
        }

        let require_loopback = !parsed.tls
            && (self.require_loopback_cleartext
                || is_loopback_host(&parsed.host)
                || has_sensitive_auth_header(extra_headers));
        let stream = self
            .connect_stream(parsed, require_loopback)
            .await
            .map_err(|e| format!("ws {e}"))?;

        let cfg = WebSocketConfig::default()
            .max_message_size(Some(FRAME_TEXT_MAX))
            .max_frame_size(Some(FRAME_TEXT_MAX));
        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let wrapped = ShutdownableStream {
            inner: stream,
            shutdown_requested: Arc::clone(&shutdown_requested),
        };
        let (ws, _resp) = tokio_tungstenite::client_async_with_config(req, wrapped, Some(cfg))
            .await
            .map_err(|e| format!("websocket upgrade rejected ({e})"))?;

        Ok(WsClientConn {
            inner: ws,
            shutdown_requested,
        })
    }
}

async fn round_trip_http_stream(
    stream: MaybeTlsStream,
    is_tls: bool,
    method: &str,
    req: Request<Full<Bytes>>,
    max_body_bytes: usize,
) -> Result<HttpResponse, String> {
    let (mut sender, mut conn) = hyper::client::conn::http1::Builder::new()
        .max_headers(MAX_HEADER_LINES)
        .title_case_headers(true)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|e| format!("http1 handshake: {e}"))?;

    let mut conn_done: Option<Result<(), hyper::Error>> = None;
    let resp_res = {
        let send_fut = sender.send_request(req);
        tokio::pin!(send_fut);
        loop {
            if conn_done.is_some() {
                break send_fut.await;
            }
            tokio::select! {
                biased;
                res = &mut send_fut => break res,
                res = &mut conn => {
                    conn_done = Some(res);
                }
            }
        }
    };

    let result = match resp_res {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let resp_headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            if method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304) {
                Ok(HttpResponse {
                    status,
                    headers: resp_headers,
                    body: Vec::new(),
                })
            } else if let Some(cl) = resp
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<usize>().ok())
                && cl > max_body_bytes
            {
                Err(format!("HTTP body {cl} exceeds max {max_body_bytes}"))
            } else {
                let collect_fut = Limited::new(resp.into_body(), max_body_bytes).collect();
                tokio::pin!(collect_fut);
                let body_res = loop {
                    if conn_done.is_some() {
                        break collect_fut.await;
                    }
                    tokio::select! {
                        biased;
                        res = &mut collect_fut => break res,
                        res = &mut conn => {
                            conn_done = Some(res);
                        }
                    }
                };
                match body_res {
                    Ok(collected) => Ok(HttpResponse {
                        status,
                        headers: resp_headers,
                        body: collected.to_bytes().to_vec(),
                    }),
                    Err(err) => {
                        if err.downcast_ref::<LengthLimitError>().is_some() {
                            Err(format!("HTTP body exceeds max {max_body_bytes}"))
                        } else {
                            Err(format!("http read body: {err}"))
                        }
                    }
                }
            }
        }
        Err(err) => Err(format!("http request: {err}")),
    };

    drop(sender);
    let mut stream = conn.into_parts().io.into_inner();
    if is_tls {
        let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, stream.shutdown()).await;
    }
    result
}

struct ShutdownableStream {
    inner: MaybeTlsStream,
    shutdown_requested: Arc<AtomicBool>,
}

impl AsyncRead for ShutdownableStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShutdownableStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                if this.shutdown_requested.load(Ordering::Acquire) {
                    Pin::new(&mut this.inner).poll_shutdown(cx)
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Active RFC-6455 client WebSocket connection (plain or TLS 1.3).
pub struct WsClientConn {
    inner: WebSocketStream<ShutdownableStream>,
    shutdown_requested: Arc<AtomicBool>,
}

/// Split reader half of a client WebSocket connection (for full-duplex text + binary pumping).
pub struct WsClientReader {
    stream: SplitStream<WebSocketStream<ShutdownableStream>>,
}

/// Split writer half of a client WebSocket connection.
pub struct WsClientWriter {
    sink: SplitSink<WebSocketStream<ShutdownableStream>, Message>,
    shutdown_requested: Arc<AtomicBool>,
}

/// High-level client WebSocket message event.
pub enum WsClientMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Close,
}

fn map_ws_err(err: WsError) -> Result<Option<WsClientMessage>, String> {
    match err {
        WsError::ConnectionClosed
        | WsError::AlreadyClosed
        | WsError::Protocol(ProtocolError::ResetWithoutClosingHandshake) => Ok(None),
        other => Err(format!("ws read: {other}")),
    }
}

impl WsClientReader {
    pub async fn recv_message(&mut self) -> Result<Option<WsClientMessage>, String> {
        loop {
            match self.stream.next().await {
                Some(Ok(Message::Text(s))) => return Ok(Some(WsClientMessage::Text(s.to_string()))),
                Some(Ok(Message::Binary(b))) => return Ok(Some(WsClientMessage::Binary(b.to_vec()))),
                Some(Ok(Message::Ping(p))) => return Ok(Some(WsClientMessage::Ping(p.to_vec()))),
                Some(Ok(Message::Close(_))) => return Ok(Some(WsClientMessage::Close)),
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Err(e)) => return map_ws_err(e),
                None => return Ok(None),
            }
        }
    }
}

impl WsClientWriter {
    pub async fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.sink
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| format!("ws write: {e}"))
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), String> {
        self.sink
            .send(Message::Binary(Bytes::copy_from_slice(data)))
            .await
            .map_err(|e| format!("ws write: {e}"))
    }

    pub async fn send_pong(&mut self, data: &[u8]) -> Result<(), String> {
        self.sink
            .send(Message::Pong(Bytes::copy_from_slice(data)))
            .await
            .map_err(|e| format!("ws write: {e}"))
    }

    pub async fn close(&mut self) {
        self.shutdown_requested.store(true, Ordering::Release);
        let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, async {
            let _ = self.sink.close().await;
            let _ = self.sink.flush().await;
        })
        .await;
    }
}

impl WsClientConn {
    pub fn into_split(self) -> (WsClientReader, WsClientWriter) {
        let (sink, stream) = self.inner.split();
        (
            WsClientReader { stream },
            WsClientWriter {
                sink,
                shutdown_requested: self.shutdown_requested,
            },
        )
    }

    pub async fn send_text(&mut self, text: &str) -> Result<(), String> {
        self.inner
            .send(Message::Text(text.into()))
            .await
            .map_err(|e| format!("ws write: {e}"))
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> Result<(), String> {
        self.inner
            .send(Message::Binary(Bytes::copy_from_slice(data)))
            .await
            .map_err(|e| format!("ws write: {e}"))
    }

    pub async fn recv_message(&mut self) -> Result<Option<WsClientMessage>, String> {
        loop {
            match self.inner.next().await {
                Some(Ok(Message::Text(s))) => return Ok(Some(WsClientMessage::Text(s.to_string()))),
                Some(Ok(Message::Binary(b))) => return Ok(Some(WsClientMessage::Binary(b.to_vec()))),
                Some(Ok(Message::Ping(p))) => {
                    let _ = self.inner.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(e)) => return map_ws_err(e),
            }
        }
    }

    pub async fn recv_text(&mut self) -> Result<Option<String>, String> {
        loop {
            match self.inner.next().await {
                Some(Ok(Message::Text(s))) => return Ok(Some(s.to_string())),
                Some(Ok(Message::Binary(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Ping(p))) => {
                    let _ = self.inner.send(Message::Pong(p)).await;
                }
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Err(e)) => match map_ws_err(e)? {
                    None => return Ok(None),
                    Some(_) => continue,
                },
            }
        }
    }

    pub async fn close(&mut self) {
        self.shutdown_requested.store(true, Ordering::Release);
        let _ = tokio::time::timeout(TLS_SHUTDOWN_TIMEOUT, async {
            let _ = self.inner.close(None).await;
            let _ = self.inner.get_mut().inner.shutdown().await;
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seat_server::{
        WS_HDR_LINE_MAX, WsEvent, read_bounded_line, ws_accept_key, ws_read_event, ws_write_frame,
    };
    use crate::tls::test_certs::loopback_ml_dsa_87_bundle;
    use crate::tls::{os_strict_server_config, os_strict_tls_config};
    use tokio::io::{AsyncReadExt, BufReader};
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

    #[tokio::test]
    async fn wss_client_sends_tls_close_notify_on_unsplit_and_split_close() {
        let bundle = loopback_ml_dsa_87_bundle();
        let srv_cfg =
            os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key()).unwrap();
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let srv = tokio::spawn(async move {
            let mut eof_results = Vec::new();
            for _ in 0..2 {
                let (sock, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(sock).await.unwrap();
                let mut reader = BufReader::new(&mut tls);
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
                reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                reader.get_mut().flush().await.unwrap();

                let mut frag = None;
                let evt = ws_read_event(&mut reader, true, &mut frag).await.unwrap();
                assert!(matches!(evt, Some(WsEvent::Close)));

                // Drain until TLS close_notify (clean Ok(0), not UnexpectedEof).
                let mut eof_buf = [0u8; 8];
                let eof_res = reader.read(&mut eof_buf).await;
                eof_results.push(eof_res);
                let _ = reader.into_inner().shutdown().await;
            }
            eof_results
        });

        let client = HttpClient::default()
            .with_tls_config(os_strict_tls_config(bundle.root_store()).unwrap());

        // Case 0: unsplit WsClientConn::close()
        let mut ws_unsplit = client
            .connect_ws(&format!("wss://127.0.0.1:{port}/unsplit"), &[])
            .await
            .expect("wss unsplit connect");
        ws_unsplit.close().await;

        // Case 1: split WsClientWriter::close()
        let ws_split = client
            .connect_ws(&format!("wss://127.0.0.1:{port}/split"), &[])
            .await
            .expect("wss split connect");
        let (_reader, mut writer) = ws_split.into_split();
        writer.close().await;

        let eof_results = srv.await.unwrap();
        assert_eq!(eof_results.len(), 2);
        for (idx, res) in eof_results.into_iter().enumerate() {
            assert_eq!(
                res.expect("server must observe clean TLS close_notify on WSS close"),
                0,
                "wss case {idx}: expected clean EOF after close_notify"
            );
        }
    }
}
