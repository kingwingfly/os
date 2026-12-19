//! HTTP/1.1 client (`hyper` + `http-body-util` + `url`, with cookie jar and streaming/aborted PUT),
//! RFC 6455 WebSocket client (`tungstenite`), and RFC 9964 ML-DSA-87 (+ RS256 test fixture)
//! JWT/JWK helpers over `std::net::TcpStream`.
use super::{CdpError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method};
use http_body_util::{BodyExt, Empty, Full};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error as StdError;
use std::future::Future;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tungstenite::client::IntoClientRequest;
use tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tungstenite::{Message, WebSocket};
use url::Url;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_WS_MESSAGE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self> {
        let parsed = Url::parse(raw)
            .map_err(|err| CdpError::Message(format!("invalid URL {raw}: {err}")))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" | "ws" => 80,
            "https" | "wss" => 443,
            _ => {
                return Err(CdpError::Message(format!(
                    "unsupported URL scheme {scheme:?} in {raw}"
                )));
            }
        };
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| CdpError::Message(format!("missing host in URL: {raw}")))?
            .to_owned();
        let port = parsed.port().unwrap_or(default_port);
        let mut path_and_query = parsed.path().to_owned();
        if path_and_query.is_empty() {
            path_and_query.push('/');
        }
        if let Some(q) = parsed.query() {
            path_and_query.push('?');
            path_and_query.push_str(q);
        }
        Ok(Self {
            scheme,
            host,
            port,
            path_and_query,
        })
    }

    fn host_header(&self) -> String {
        let is_default = matches!(
            (self.scheme.as_str(), self.port),
            ("http" | "ws", 80) | ("https" | "wss", 443)
        );
        if is_default {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn connect_host(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&self.host)
    }

    fn origin(&self) -> String {
        let origin_scheme = match self.scheme.as_str() {
            "ws" => "http",
            "wss" => "https",
            other => other,
        };
        format!("{origin_scheme}://{}", self.host_header())
    }
}

fn connect_tcp(parsed: &ParsedUrl, timeout: Duration) -> Result<TcpStream> {
    if matches!(parsed.scheme.as_str(), "https" | "wss") {
        return Err(CdpError::Message(format!(
            "pure-Rust TcpStream client only supports plain http/ws, got {}",
            parsed.scheme
        )));
    }
    let addrs: Vec<_> = (parsed.connect_host(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| {
            CdpError::Message(format!(
                "resolve {}:{}: {e}",
                parsed.connect_host(),
                parsed.port
            ))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(CdpError::Message(format!(
            "no addresses resolved for {}:{}",
            parsed.connect_host(),
            parsed.port
        )));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => {
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(CdpError::Io(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotConnected, "failed to connect")
    })))
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn text_strict(&self) -> Result<String> {
        String::from_utf8(self.body.clone())
            .map_err(|e| CdpError::Message(format!("invalid UTF-8 response body: {e}")))
    }

    pub fn json(&self) -> Result<Value> {
        serde_json::from_slice(&self.body).map_err(|e| {
            CdpError::Message(format!(
                "invalid JSON response (status {}): {e}: {}",
                self.status,
                self.text()
            ))
        })
    }
}

#[derive(Debug, Default, Clone)]
pub struct CookieJar {
    cookies: BTreeMap<String, String>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.cookies.insert(name.into(), value.into());
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.cookies.get(name).map(String::as_str)
    }

    pub fn remove(&mut self, name: &str) {
        self.cookies.remove(name);
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    pub fn entries(&self) -> &BTreeMap<String, String> {
        &self.cookies
    }

    pub fn header_value(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        Some(
            self.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    pub fn apply_set_cookie(&mut self, header: &str) {
        let mut parts = header.split(';');
        let Some(first) = parts.next() else {
            return;
        };
        let Some((raw_name, raw_value)) = first.split_once('=') else {
            return;
        };
        let name = raw_name.trim();
        let value = raw_value.trim();
        if name.is_empty() {
            return;
        }
        let mut expired = value.is_empty();
        for attr in parts {
            let attr = attr.trim();
            if let Some((k, v)) = attr.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if (key.eq_ignore_ascii_case("max-age") && val.parse::<i64>().is_ok_and(|n| n <= 0))
                    || (key.eq_ignore_ascii_case("expires")
                        && (val.contains("1970") || val.contains("1969")))
                {
                    expired = true;
                }
            }
        }
        if expired {
            self.cookies.remove(name);
        } else {
            self.cookies.insert(name.to_owned(), value.to_owned());
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpClient {
    base_url: String,
    base: ParsedUrl,
    cookies: CookieJar,
    default_headers: Vec<(String, String)>,
    timeout: Duration,
}

impl HttpClient {
    pub fn new(base_url: &str) -> Result<Self> {
        let trimmed = base_url.trim_end_matches('/').to_owned();
        let base = ParsedUrl::parse(&trimmed)?;
        Ok(Self {
            base_url: trimmed,
            base,
            cookies: CookieJar::new(),
            default_headers: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_default_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        self.set_default_header(name, value);
        self
    }

    pub fn set_default_header(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let value = value.into();
        self.default_headers
            .retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        self.default_headers.push((name, value));
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn origin(&self) -> String {
        self.base.origin()
    }

    pub fn cookies(&self) -> &CookieJar {
        &self.cookies
    }

    pub fn cookies_mut(&mut self) -> &mut CookieJar {
        &mut self.cookies
    }

    pub fn cookie_header(&self) -> Option<String> {
        self.cookies.header_value()
    }

    pub fn clear_cookies(&mut self) {
        self.cookies.clear();
    }

    fn resolve_url(&self, url_or_path: &str) -> Result<ParsedUrl> {
        if url_or_path.contains("://") {
            ParsedUrl::parse(url_or_path)
        } else if url_or_path.starts_with('/') {
            ParsedUrl::parse(&format!("{}{}", self.base_url, url_or_path))
        } else {
            ParsedUrl::parse(&format!("{}/{}", self.base_url, url_or_path))
        }
    }

    fn build_request_head(
        &self,
        method: &str,
        parsed: &ParsedUrl,
        headers: &[(&str, &str)],
        content_length: Option<usize>,
    ) -> Vec<u8> {
        let mut merged: Vec<(String, String)> = Vec::new();
        let has_header = |list: &[(String, String)], name: &str| {
            list.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
        };
        let has_explicit = |name: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));

        // Caller-supplied headers take precedence over defaults.
        for (k, v) in &self.default_headers {
            if !has_explicit(k) {
                merged.push((k.clone(), v.clone()));
            }
        }
        for (k, v) in headers {
            merged.push(((*k).to_owned(), (*v).to_owned()));
        }

        let mut head = String::new();
        head.push_str(&format!(
            "{} {} HTTP/1.1\r\n",
            method.to_ascii_uppercase(),
            parsed.path_and_query
        ));
        if !has_header(&merged, "Host") {
            head.push_str(&format!("Host: {}\r\n", parsed.host_header()));
        }
        if !has_header(&merged, "Connection") {
            head.push_str("Connection: close\r\n");
        }
        if !has_header(&merged, "Accept-Encoding") {
            head.push_str("Accept-Encoding: identity\r\n");
        }
        if !has_header(&merged, "Cookie")
            && let Some(cookie) = self.cookies.header_value()
        {
            head.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        if let Some(len) = content_length
            && !has_header(&merged, "Content-Length")
        {
            head.push_str(&format!("Content-Length: {len}\r\n"));
        }
        for (k, v) in merged {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        head.into_bytes()
    }

    pub fn request(
        &mut self,
        method: &str,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<HttpResponse> {
        self.request_with_timeout(method, url_or_path, headers, body, self.timeout)
    }

    pub fn request_with_timeout(
        &mut self,
        method: &str,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<HttpResponse> {
        let parsed = self.resolve_url(url_or_path)?;
        let mut stream = connect_tcp(&parsed, timeout)?;
        let content_length = match body {
            Some(bytes) => Some(bytes.len()),
            None if matches!(
                method.to_ascii_uppercase().as_str(),
                "POST" | "PUT" | "PATCH"
            ) =>
            {
                Some(0)
            }
            None => None,
        };
        let req = self.build_hyper_request(method, &parsed, headers, content_length, body)?;
        let response = run_hyper_sync(&mut stream, req)?;
        for cookie in response.headers_all("Set-Cookie") {
            self.cookies.apply_set_cookie(cookie);
        }
        Ok(response)
    }

    fn build_hyper_request(
        &self,
        method: &str,
        parsed: &ParsedUrl,
        headers: &[(&str, &str)],
        content_length: Option<usize>,
        body: Option<&[u8]>,
    ) -> Result<http::Request<Full<Bytes>>> {
        let mut merged: Vec<(String, String)> = Vec::new();
        let has_header = |list: &[(String, String)], name: &str| {
            list.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
        };
        let has_explicit = |name: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));

        for (k, v) in &self.default_headers {
            if !has_explicit(k) {
                merged.push((k.clone(), v.clone()));
            }
        }
        for (k, v) in headers {
            merged.push(((*k).to_owned(), (*v).to_owned()));
        }

        let http_method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
            .map_err(|e| CdpError::Message(format!("invalid HTTP method {method:?}: {e}")))?;
        let mut builder = http::Request::builder()
            .method(http_method)
            .uri(&parsed.path_and_query);
        if !has_header(&merged, "Host") {
            builder = builder.header("Host", parsed.host_header());
        }
        if !has_header(&merged, "Connection") {
            builder = builder.header("Connection", "close");
        }
        if !has_header(&merged, "Accept-Encoding") {
            builder = builder.header("Accept-Encoding", "identity");
        }
        if !has_header(&merged, "Cookie")
            && let Some(cookie) = self.cookies.header_value()
        {
            builder = builder.header("Cookie", cookie);
        }
        if let Some(len) = content_length
            && !has_header(&merged, "Content-Length")
        {
            builder = builder.header("Content-Length", len.to_string());
        }
        for (k, v) in merged {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| CdpError::Message(format!("invalid HTTP header name {k:?}: {e}")))?;
            let val = HeaderValue::from_str(&v)
                .map_err(|e| CdpError::Message(format!("invalid HTTP header value {v:?}: {e}")))?;
            builder = builder.header(name, val);
        }
        let body_bytes = body.map(Bytes::copy_from_slice).unwrap_or_default();
        builder
            .body(Full::new(body_bytes))
            .map_err(|e| CdpError::Message(format!("build HTTP request: {e}")))
    }

    pub fn get(&mut self, url_or_path: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
        self.request("GET", url_or_path, headers, None)
    }

    pub fn head(&mut self, url_or_path: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
        self.request("HEAD", url_or_path, headers, None)
    }

    pub fn delete(&mut self, url_or_path: &str, headers: &[(&str, &str)]) -> Result<HttpResponse> {
        self.request("DELETE", url_or_path, headers, None)
    }

    pub fn post_bytes(
        &mut self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse> {
        self.request("POST", url_or_path, headers, Some(body))
    }

    pub fn post_json(
        &mut self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<HttpResponse> {
        let bytes = serde_json::to_vec(body)
            .map_err(|e| CdpError::Message(format!("serialize JSON body: {e}")))?;
        let mut with_ct: Vec<(&str, &str)> = headers.to_vec();
        if !with_ct
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        {
            with_ct.push(("Content-Type", "application/json"));
        }
        self.request("POST", url_or_path, &with_ct, Some(&bytes))
    }

    pub fn put_bytes(
        &mut self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse> {
        self.request("PUT", url_or_path, headers, Some(body))
    }

    pub fn put_json(
        &mut self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<HttpResponse> {
        let bytes = serde_json::to_vec(body)
            .map_err(|e| CdpError::Message(format!("serialize JSON body: {e}")))?;
        let mut with_ct: Vec<(&str, &str)> = headers.to_vec();
        if !with_ct
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        {
            with_ct.push(("Content-Type", "application/json"));
        }
        self.request("PUT", url_or_path, &with_ct, Some(&bytes))
    }

    pub fn patch_bytes(
        &mut self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<HttpResponse> {
        self.request("PATCH", url_or_path, headers, Some(body))
    }

    pub fn patch_json(
        &mut self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        body: &Value,
    ) -> Result<HttpResponse> {
        let bytes = serde_json::to_vec(body)
            .map_err(|e| CdpError::Message(format!("serialize JSON body: {e}")))?;
        let mut with_ct: Vec<(&str, &str)> = headers.to_vec();
        if !with_ct
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
        {
            with_ct.push(("Content-Type", "application/json"));
        }
        self.request("PATCH", url_or_path, &with_ct, Some(&bytes))
    }

    /// Open a streaming HTTP request (e.g., slow or intentionally aborted `PUT /api/pwrite`),
    /// sending the request headers with an explicit `Content-Length` and leaving the socket open
    /// for incremental writes via [`StreamingRequest::write_chunk`], [`StreamingRequest::finish`],
    /// or [`StreamingRequest::abort`].
    pub fn start_streaming_request(
        &self,
        method: &str,
        url_or_path: &str,
        headers: &[(&str, &str)],
        content_length: usize,
    ) -> Result<StreamingRequest> {
        let parsed = self.resolve_url(url_or_path)?;
        let mut stream = connect_tcp(&parsed, self.timeout)?;
        let head = self.build_request_head(method, &parsed, headers, Some(content_length));
        stream.write_all(&head)?;
        stream.flush()?;
        Ok(StreamingRequest {
            stream,
            is_head: method.eq_ignore_ascii_case("HEAD"),
        })
    }

    pub fn start_streaming_put(
        &self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        content_length: usize,
    ) -> Result<StreamingRequest> {
        self.start_streaming_request("PUT", url_or_path, headers, content_length)
    }

    /// Convenience helper for slow streaming PUT tests: sends each chunk separated by `delay`.
    pub fn put_stream_slow(
        &mut self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        chunks: &[&[u8]],
        delay: Duration,
    ) -> Result<HttpResponse> {
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        let mut req = self.start_streaming_put(url_or_path, headers, total)?;
        for (idx, chunk) in chunks.iter().enumerate() {
            req.write_chunk(chunk)?;
            if idx + 1 < chunks.len() && !delay.is_zero() {
                std::thread::sleep(delay);
            }
        }
        let response = req.finish(self.timeout)?;
        for cookie in response.headers_all("Set-Cookie") {
            self.cookies.apply_set_cookie(cookie);
        }
        Ok(response)
    }

    /// Convenience helper for interrupted PUT tests: declares `declared_len`, writes `partial`,
    /// optionally lingers, and abruptly drops the TCP connection without finishing the body.
    pub fn put_stream_abort(
        &self,
        url_or_path: &str,
        headers: &[(&str, &str)],
        declared_len: usize,
        partial: &[u8],
        linger: Duration,
    ) -> Result<()> {
        let mut req = self.start_streaming_put(url_or_path, headers, declared_len)?;
        if !partial.is_empty() {
            req.write_chunk(partial)?;
        }
        if !linger.is_zero() {
            std::thread::sleep(linger);
        }
        req.abort();
        Ok(())
    }
}

pub struct StreamingRequest {
    stream: TcpStream,
    is_head: bool,
}

impl StreamingRequest {
    pub fn write_chunk(&mut self, data: &[u8]) -> Result<()> {
        self.stream.write_all(data)?;
        self.stream.flush()?;
        Ok(())
    }

    pub fn finish(mut self, timeout: Duration) -> Result<HttpResponse> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.flush()?;
        let dummy_method = if self.is_head {
            Method::HEAD
        } else {
            Method::PUT
        };
        let dummy_req = http::Request::builder()
            .method(dummy_method)
            .uri("/")
            .header("Connection", "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| CdpError::Message(format!("build response reader request: {e}")))?;
        run_hyper_sync_io(ResponseOnlySyncIo::new(&mut self.stream), dummy_req)
    }

    pub fn abort(self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        drop(self.stream);
    }
}

/// Runtime-agnostic synchronous `hyper::rt::{Read, Write}` adapter over any blocking `Read + Write`.
///
/// Defers blocking reads until the HTTP/1.1 request has been flushed (`poll_flush`), preventing
/// `hyper`'s eager idle/pre-write `poll_read` probe from deadlocking on a blocking socket.
pub(crate) struct SyncIo<'a, S> {
    inner: &'a mut S,
    request_flushed: bool,
}

impl<'a, S> SyncIo<'a, S> {
    pub(crate) fn new(inner: &'a mut S) -> Self {
        Self {
            inner,
            request_flushed: false,
        }
    }
}

impl<S: Read + Unpin> hyper::rt::Read for SyncIo<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.request_flushed {
            return Poll::Pending;
        }
        let mut tmp = [0u8; 8192];
        let max_len = buf.remaining().min(tmp.len());
        loop {
            match self.inner.read(&mut tmp[..max_len]) {
                Ok(n) => {
                    buf.put_slice(&tmp[..n]);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl<S: Write + Unpin> hyper::rt::Write for SyncIo<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inner.write(buf) {
                Ok(n) => return Poll::Ready(Ok(n)),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.inner.flush() {
                Ok(()) => {
                    self.request_flushed = true;
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.inner.flush();
        self.request_flushed = true;
        Poll::Ready(Ok(()))
    }
}

/// Sync `hyper` IO wrapper that sinks writes (request already transmitted) and reads the HTTP/1.1
/// response from an already-written `TcpStream`.
struct ResponseOnlySyncIo<'a> {
    inner: &'a mut TcpStream,
    request_flushed: bool,
}

impl<'a> ResponseOnlySyncIo<'a> {
    fn new(inner: &'a mut TcpStream) -> Self {
        Self {
            inner,
            request_flushed: false,
        }
    }
}

impl hyper::rt::Read for ResponseOnlySyncIo<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.request_flushed {
            return Poll::Pending;
        }
        let mut tmp = [0u8; 8192];
        let max_len = buf.remaining().min(tmp.len());
        loop {
            match self.inner.read(&mut tmp[..max_len]) {
                Ok(n) => {
                    buf.put_slice(&tmp[..n]);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl hyper::rt::Write for ResponseOnlySyncIo<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.request_flushed = true;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.request_flushed = true;
        Poll::Ready(Ok(()))
    }
}

fn map_hyper_err(err: hyper::Error) -> CdpError {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(&err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<io::Error>() {
            if matches!(
                io_err.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ) {
                return CdpError::Timeout(io_err.to_string());
            }
            return CdpError::Io(io::Error::new(io_err.kind(), io_err.to_string()));
        }
        cur = e.source();
    }
    CdpError::Message(format!("HTTP error: {err}"))
}

fn run_hyper_sync(
    stream: &mut TcpStream,
    req: http::Request<Full<Bytes>>,
) -> Result<HttpResponse> {
    run_hyper_sync_io(SyncIo::new(stream), req)
}

fn run_hyper_sync_io<T, B>(io: T, req: http::Request<B>) -> Result<HttpResponse>
where
    T: hyper::rt::Read + hyper::rt::Write + Unpin,
    B: hyper::body::Body<Data = Bytes> + Unpin + 'static,
    B::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    let (mut sender, conn) = {
        let mut hs = pin!(
            hyper::client::conn::http1::Builder::new()
                .title_case_headers(true)
                .handshake(io)
        );
        match hs.as_mut().poll(&mut cx) {
            Poll::Ready(res) => res.map_err(map_hyper_err)?,
            Poll::Pending => {
                return Err(CdpError::Message(
                    "unexpected pending state during HTTP/1.1 handshake".into(),
                ));
            }
        }
    };

    let mut conn = pin!(conn);
    let mut conn_done = false;
    let resp = {
        let mut send_fut = pin!(sender.send_request(req));
        loop {
            if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
                break res.map_err(map_hyper_err)?;
            }
            if !conn_done {
                match conn.as_mut().poll(&mut cx) {
                    Poll::Ready(Ok(())) => conn_done = true,
                    Poll::Ready(Err(e)) => return Err(map_hyper_err(e)),
                    Poll::Pending => {}
                }
            }
            if let Poll::Ready(res) = send_fut.as_mut().poll(&mut cx) {
                break res.map_err(map_hyper_err)?;
            }
            if conn_done {
                return Err(CdpError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before HTTP response headers",
                )));
            }
        }
    };
    drop(sender);

    let (parts, body) = resp.into_parts();
    let status = parts.status.as_u16();
    let reason = parts.status.canonical_reason().unwrap_or("").to_owned();
    let headers: Vec<(String, String)> = parts
        .headers
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();

    let body_bytes = {
        let mut collect_fut = pin!(body.collect());
        loop {
            if let Poll::Ready(res) = collect_fut.as_mut().poll(&mut cx) {
                break res.map_err(map_hyper_err)?.to_bytes().to_vec();
            }
            if !conn_done {
                match conn.as_mut().poll(&mut cx) {
                    Poll::Ready(Ok(())) => conn_done = true,
                    Poll::Ready(Err(e)) => return Err(map_hyper_err(e)),
                    Poll::Pending => {}
                }
            }
            if let Poll::Ready(res) = collect_fut.as_mut().poll(&mut cx) {
                break res.map_err(map_hyper_err)?.to_bytes().to_vec();
            }
            if conn_done {
                return Err(CdpError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before HTTP response body completed",
                )));
            }
        }
    };

    Ok(HttpResponse {
        status,
        reason,
        headers,
        body: body_bytes,
    })
}

pub fn ws_accept_key(client_key: &str) -> String {
    tungstenite::handshake::derive_accept_key(client_key.as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsFrame {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: Option<u16>, reason: String },
}

struct DeadlineTcpStream {
    inner: TcpStream,
    read_deadline: Option<Instant>,
}

impl Read for DeadlineTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(deadline) = self.read_deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "reading WebSocket frame",
                ));
            }
            self.inner.set_read_timeout(Some(remaining))?;
        }
        self.inner.read(buf)
    }
}

impl Write for DeadlineTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub struct WsClient {
    ws: WebSocket<DeadlineTcpStream>,
}

impl WsClient {
    pub fn connect(url: &str, headers: &[(&str, &str)]) -> Result<Self> {
        Self::connect_with_timeout(url, headers, DEFAULT_TIMEOUT)
    }

    pub fn connect_with_timeout(
        url: &str,
        headers: &[(&str, &str)],
        timeout: Duration,
    ) -> Result<Self> {
        let deadline = Instant::now() + timeout;
        let parsed = ParsedUrl::parse(url)?;
        let stream = connect_tcp(&parsed, timeout)?;
        let mut req = url
            .into_client_request()
            .map_err(|e| CdpError::Message(format!("invalid WebSocket URL {url}: {e}")))?;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("Upgrade")
                || k.eq_ignore_ascii_case("Connection")
                || k.eq_ignore_ascii_case("Sec-WebSocket-Key")
                || k.eq_ignore_ascii_case("Sec-WebSocket-Version")
            {
                continue;
            }
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| CdpError::Message(format!("invalid WS header name {k:?}: {e}")))?;
            let val = HeaderValue::from_str(v)
                .map_err(|e| CdpError::Message(format!("invalid WS header value {v:?}: {e}")))?;
            if k.eq_ignore_ascii_case("Host") {
                req.headers_mut().insert(name, val);
            } else {
                req.headers_mut().append(name, val);
            }
        }
        let mut cfg = WebSocketConfig::default();
        cfg.max_message_size = Some(MAX_WS_MESSAGE_BYTES);
        cfg.max_frame_size = Some(MAX_WS_MESSAGE_BYTES);
        let deadline_stream = DeadlineTcpStream {
            inner: stream,
            read_deadline: Some(deadline),
        };
        let (mut ws, _resp) =
            tungstenite::client::client_with_config(req, deadline_stream, Some(cfg))
                .map_err(|e| CdpError::Message(format!("WebSocket handshake failed: {e}")))?;
        ws.get_mut().read_deadline = None;
        Ok(Self { ws })
    }

    fn map_ws_err(err: tungstenite::Error) -> CdpError {
        match err {
            tungstenite::Error::Io(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                CdpError::Timeout(e.to_string())
            }
            tungstenite::Error::Io(e) => CdpError::Io(e),
            tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed => {
                CdpError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "WebSocket peer closed connection",
                ))
            }
            other => CdpError::Message(format!("WebSocket error: {other}")),
        }
    }

    pub fn send_text(&mut self, text: &str) -> Result<()> {
        self.ws
            .send(Message::Text(text.into()))
            .map_err(Self::map_ws_err)
    }

    pub fn send_binary(&mut self, data: &[u8]) -> Result<()> {
        self.ws
            .send(Message::Binary(Bytes::copy_from_slice(data)))
            .map_err(Self::map_ws_err)
    }

    pub fn send_ping(&mut self, payload: &[u8]) -> Result<()> {
        self.ws
            .send(Message::Ping(Bytes::copy_from_slice(payload)))
            .map_err(Self::map_ws_err)
    }

    pub fn send_pong(&mut self, payload: &[u8]) -> Result<()> {
        self.ws
            .send(Message::Pong(Bytes::copy_from_slice(payload)))
            .map_err(Self::map_ws_err)
    }

    pub fn close(&mut self) -> Result<()> {
        self.close_with_code(1000, "")
    }

    pub fn close_with_code(&mut self, code: u16, reason: &str) -> Result<()> {
        let frame = CloseFrame {
            code: code.into(),
            reason: reason.into(),
        };
        match self.ws.close(Some(frame)) {
            Ok(()) | Err(tungstenite::Error::ConnectionClosed) => {}
            Err(e) => return Err(Self::map_ws_err(e)),
        }
        match self.ws.flush() {
            Ok(()) | Err(tungstenite::Error::ConnectionClosed) => Ok(()),
            Err(e) => Err(Self::map_ws_err(e)),
        }
    }

    fn read_message_deadline(&mut self, deadline: Instant) -> Result<Message> {
        self.ws.get_mut().read_deadline = Some(deadline);
        let res = loop {
            if deadline.saturating_duration_since(Instant::now()).is_zero() {
                break Err(CdpError::Timeout("reading WebSocket frame".into()));
            }
            match self.ws.read() {
                Ok(msg) => break Ok(msg),
                Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::Interrupted => {
                    continue;
                }
                Err(e) => break Err(Self::map_ws_err(e)),
            }
        };
        self.ws.get_mut().read_deadline = None;
        res
    }

    /// Receive the next complete WebSocket message (reassembling fragmented Text/Binary frames).
    /// Incoming Ping frames are automatically answered with Pong and skipped, and Pong frames
    /// are skipped so callers receive application `Text`, `Binary`, or `Close` frames.
    pub fn recv_frame(&mut self, timeout: Duration) -> Result<WsFrame> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.read_message_deadline(deadline)? {
                Message::Text(t) => return Ok(WsFrame::Text(t.to_string())),
                Message::Binary(b) => return Ok(WsFrame::Binary(b.to_vec())),
                Message::Ping(_) => {
                    // tungstenite already enqueued the matching Pong on read(); flush immediately.
                    let _ = self.ws.flush();
                }
                Message::Pong(_) | Message::Frame(_) => {}
                Message::Close(frame) => {
                    let (code, reason) = match frame {
                        Some(f) => (Some(u16::from(f.code)), f.reason.to_string()),
                        None => (None, String::new()),
                    };
                    return Ok(WsFrame::Close { code, reason });
                }
            }
        }
    }

    /// Receive the next WebSocket message including control frames (`Ping`/`Pong`/`Close`).
    pub fn recv_raw_frame(&mut self, timeout: Duration) -> Result<WsFrame> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.read_message_deadline(deadline)? {
                Message::Text(t) => return Ok(WsFrame::Text(t.to_string())),
                Message::Binary(b) => return Ok(WsFrame::Binary(b.to_vec())),
                Message::Ping(p) => return Ok(WsFrame::Ping(p.to_vec())),
                Message::Pong(p) => return Ok(WsFrame::Pong(p.to_vec())),
                Message::Close(frame) => {
                    let (code, reason) = match frame {
                        Some(f) => (Some(u16::from(f.code)), f.reason.to_string()),
                        None => (None, String::new()),
                    };
                    return Ok(WsFrame::Close { code, reason });
                }
                Message::Frame(_) => {}
            }
        }
    }
}

/// Generate a fresh client-side RFC 9964 Service Account PQC keypair (`ML-DSA-87` + `ML-KEM-1024`).
pub fn generate_ml_dsa_87_sa_keypair() -> Result<pqc_auth::SaGeneratedKeypair> {
    pqc_auth::generate_sa_keypair().map_err(CdpError::Message)
}

/// Build an RFC 9964 `AKP` / `ML-DSA-87` public JWK from a 32-byte ML-DSA-87 seed.
///
/// When `kid_override` is `None`, computes the canonical 96-hex SHA-384 `kid` via
/// `pqc_auth::sa_key_id_hex`.
pub fn ml_dsa_87_public_jwk(seed: &[u8; 32], kid_override: Option<&str>) -> Value {
    let pub_bytes = pqc_auth::ml_dsa_87_public_from_seed(seed);
    let kid = kid_override
        .map(str::to_owned)
        .unwrap_or_else(|| pqc_auth::sa_key_id_hex(&pub_bytes));
    json!({
        "kty": pqc_auth::SA_JWK_KTY,
        "alg": pqc_auth::SA_JWK_ALG,
        "kid": kid,
        "pub": URL_SAFE_NO_PAD.encode(pub_bytes),
    })
}

/// Sign an RFC 9964 ML-DSA-87 compact JWS (`<b64url(header)>.<b64url(claims)>.<b64url(sig)>`)
/// using **EMPTY FIPS 204 context `b""`**.
pub fn sign_ml_dsa_87_jwt(
    seed: &[u8; 32],
    header_json: &Value,
    claims_json: &Value,
) -> Result<String> {
    let header_bytes = serde_json::to_vec(header_json)
        .map_err(|e| CdpError::Message(format!("serialize JWT header JSON: {e}")))?;
    let claims_bytes = serde_json::to_vec(claims_json)
        .map_err(|e| CdpError::Message(format!("serialize JWT claims JSON: {e}")))?;
    let protected_b64 = URL_SAFE_NO_PAD.encode(&header_bytes);
    let payload_b64 = URL_SAFE_NO_PAD.encode(&claims_bytes);
    let priv_b64 = URL_SAFE_NO_PAD.encode(seed);
    let sig_b64 = pqc_auth::sign_jws_ml_dsa_87(&priv_b64, &protected_b64, &payload_b64)
        .map_err(CdpError::Message)?;
    Ok(format!("{protected_b64}.{payload_b64}.{sig_b64}"))
}

/// Sign an RFC 9964 compact ML-DSA-87 JWT directly from a client-generated [`pqc_auth::SaPrivateJwk`].
pub fn sign_ml_dsa_87_jwt_from_jwk(
    private_jwk: &pqc_auth::SaPrivateJwk,
    claims_json: &Value,
) -> Result<String> {
    let payload_str = serde_json::to_string(claims_json)
        .map_err(|e| CdpError::Message(format!("serialize JWT claims JSON: {e}")))?;
    pqc_auth::sign_sa_jwt(private_jwk, &payload_str).map_err(CdpError::Message)
}

// ---------------------------------------------------------------------------
// Deterministic E2E-Only RSA-2048 (RS256) OIDC Test Fixture (Zero Extra Crates)
// Used strictly to verify Worker OIDC `allow_classical_rsa: false` rejection vs
// explicit `allow_classical_rsa: true` opt-in. Never used in production paths.
// ---------------------------------------------------------------------------

const TEST_RSA_2048_N_B64: &str = "q-QiTP03sWaocjFeglsL6dv3a7HRcVqMHdUQGEwaCyufYrLTo4tYXB1k0NMBbbZ6C3xPyhHhQ6Yl3F0llUMfdG5Y_hfZidjcSRDDjIgwmHFvcos6vOJq0Yw3E7H2pjzYUqYoAkruqWcpy5CqdVjwCSfKghm_zi40BxWPBKSUnNyhCFiQsLrmVIM7OCi2yT8IM9pO0Vufimzbf8WTyPuBj1-Mkiq8ZHgTudi5YYB_4_qWN1m8EAgKQjWH0ILjzGEJW2skq1Uf7LE3_X1YtizuyE0CBSGfwfxeN4AhgZCRfhFEtdLw71Y5Cu3QzL4FKBSknC7JR60hdQXKyeY0gs9Ajw";
const TEST_RSA_2048_E_B64: &str = "AQAB";
const TEST_RSA_2048_D_B64: &str = "NSNdhzdwlCMMR-EDOoEy-aTKpDxgZw566m4Hf7tnAbUGnNhznMdjFXbwx62zb1tN92cCs5E7dlJSugEBsVcCzleeo050La0gzGWmTjd77mSC84IfMm08YHNcQ3ZsrY95wHMlQzAu_6eowAmE6KoJ6oqmi_mx1edqphYAFItcdfEsekcxZL7V_OtLF7VrLM7KiBqbKCdqTMF9JiJwJWbMfgqku-g8-PMYdnEuHYCVtXpF3GM5mc5ATPSXIHtyqD5XV3iw3h1bj7Pst8uZsBmBNUZa6xDtV1YNHxY6dHHPsRzZ91CFz0N2QBmBxsCoCaMj4WWQW0eRmfrNl_YMGactgQ";

type U2048 = [u64; 32];

fn u2048_from_be_bytes(bytes: &[u8]) -> Result<U2048> {
    if bytes.len() > 256 {
        return Err(CdpError::Message(format!(
            "RSA integer exceeds 2048 bits ({} bytes)",
            bytes.len()
        )));
    }
    let mut padded = [0u8; 256];
    padded[256 - bytes.len()..].copy_from_slice(bytes);
    let mut limbs = [0u64; 32];
    for (i, chunk) in padded.as_chunks::<8>().0.iter().rev().enumerate() {
        limbs[i] = u64::from_be_bytes(*chunk);
    }
    Ok(limbs)
}

fn u2048_to_be_bytes(a: &U2048) -> [u8; 256] {
    let mut out = [0u8; 256];
    for (i, &limb) in a.iter().rev().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&limb.to_be_bytes());
    }
    out
}

fn u2048_gte(a: &U2048, b: &U2048) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

fn u2048_sub_assign(a: &mut U2048, b: &U2048) {
    let mut borrow = 0u128;
    for i in 0..32 {
        let rhs = (b[i] as u128) + borrow;
        if (a[i] as u128) >= rhs {
            a[i] = ((a[i] as u128) - rhs) as u64;
            borrow = 0;
        } else {
            a[i] = (((a[i] as u128) + (1u128 << 64)) - rhs) as u64;
            borrow = 1;
        }
    }
}

fn u2048_double_mod(a: &mut U2048, m: &U2048) {
    let mut carry = 0u64;
    for limb in a.iter_mut() {
        let next_carry = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next_carry;
    }
    if carry != 0 || u2048_gte(a, m) {
        u2048_sub_assign(a, m);
    }
}

fn u2048_mont_n0_prime(m0: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

fn u2048_mont_mul(a: &U2048, b: &U2048, m: &U2048, n0_prime: u64) -> U2048 {
    let mut t = [0u64; 34];
    for &ai_u64 in a.iter() {
        let ai = ai_u64 as u128;
        let mut carry = 0u128;
        for j in 0..32 {
            let prod = (t[j] as u128) + ai * (b[j] as u128) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let sum = (t[32] as u128) + carry;
        t[32] = sum as u64;
        t[33] = (sum >> 64) as u64;

        let q = t[0].wrapping_mul(n0_prime) as u128;
        let mut carry = ((t[0] as u128) + q * (m[0] as u128)) >> 64;
        for j in 1..32 {
            let prod = (t[j] as u128) + q * (m[j] as u128) + carry;
            t[j - 1] = prod as u64;
            carry = prod >> 64;
        }
        let sum = (t[32] as u128) + carry;
        t[31] = sum as u64;
        t[32] = t[33] + ((sum >> 64) as u64);
        t[33] = 0;
    }
    let mut res = [0u64; 32];
    res.copy_from_slice(&t[..32]);
    if t[32] != 0 || u2048_gte(&res, m) {
        u2048_sub_assign(&mut res, m);
    }
    res
}

fn u2048_modpow(base: &U2048, exp: &U2048, m: &U2048) -> U2048 {
    let n0_prime = u2048_mont_n0_prime(m[0]);
    let mut r2 = [0u64; 32];
    r2[0] = 1;
    for _ in 0..4096 {
        u2048_double_mod(&mut r2, m);
    }
    let mut one = [0u64; 32];
    one[0] = 1;
    let mut acc = u2048_mont_mul(&one, &r2, m, n0_prime);
    let mut cur = u2048_mont_mul(base, &r2, m, n0_prime);
    for &limb in exp.iter() {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                acc = u2048_mont_mul(&acc, &cur, m, n0_prime);
            }
            cur = u2048_mont_mul(&cur, &cur, m, n0_prime);
        }
    }
    u2048_mont_mul(&acc, &one, m, n0_prime)
}

/// Build the static RSA-2048 public JWK test fixture for OIDC `allow_classical_rsa` E2E tests.
pub fn rsa_test_public_jwk(kid: &str) -> Value {
    json!({
        "kty": "RSA",
        "alg": "RS256",
        "use": "sig",
        "kid": kid,
        "n": TEST_RSA_2048_N_B64,
        "e": TEST_RSA_2048_E_B64,
    })
}

/// Sign an `RS256` (RSASSA-PKCS1-v1_5 + SHA-256) compact JWT using the deterministic
/// E2E-only RSA-2048 test key fixture.
pub fn sign_rs256_test_jwt(kid: &str, claims_json: &Value) -> Result<String> {
    let header_bytes = serde_json::to_vec(&json!({
        "alg": "RS256",
        "typ": "JWT",
        "kid": kid,
    }))
    .map_err(|e| CdpError::Message(format!("serialize RS256 header: {e}")))?;
    let claims_bytes = serde_json::to_vec(claims_json)
        .map_err(|e| CdpError::Message(format!("serialize RS256 claims: {e}")))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&header_bytes),
        URL_SAFE_NO_PAD.encode(&claims_bytes)
    );
    let digest = Sha256::digest(signing_input.as_bytes());
    // RFC 8017 §9.2 DigestInfo prefix for SHA-256 (19 bytes)
    const SHA256_PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
        0x01, 0x05, 0x00, 0x04, 0x20,
    ];
    let mut em = [0xffu8; 256];
    em[0] = 0x00;
    em[1] = 0x01;
    let t_start = 256 - (SHA256_PREFIX.len() + digest.len());
    em[t_start - 1] = 0x00;
    em[t_start..t_start + SHA256_PREFIX.len()].copy_from_slice(&SHA256_PREFIX);
    em[t_start + SHA256_PREFIX.len()..].copy_from_slice(&digest);

    let n = u2048_from_be_bytes(
        &URL_SAFE_NO_PAD
            .decode(TEST_RSA_2048_N_B64)
            .map_err(|e| CdpError::Message(format!("decode test RSA n: {e}")))?,
    )?;
    let d = u2048_from_be_bytes(
        &URL_SAFE_NO_PAD
            .decode(TEST_RSA_2048_D_B64)
            .map_err(|e| CdpError::Message(format!("decode test RSA d: {e}")))?,
    )?;
    let m = u2048_from_be_bytes(&em)?;
    let s = u2048_modpow(&m, &d, &n);
    let sig_bytes = u2048_to_be_bytes(&s);
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(sig_bytes)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn sha1_matches_rfc6455_test_vector() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn ml_dsa_87_rfc9964_jwt_and_public_jwk_verify_roundtrip() {
        let kp = generate_ml_dsa_87_sa_keypair().unwrap();
        assert_eq!(kp.public_jwk.kty, "AKP");
        assert_eq!(kp.public_jwk.alg, "ML-DSA-87");
        assert_eq!(kp.kid.len(), 96);

        let claims = json!({
            "iss": "ci@org.sa.os",
            "sub": "ci@org.sa.os",
            "aud": "os-cloud",
            "exp": 2_000_000_000u64,
        });
        let jwt = sign_ml_dsa_87_jwt_from_jwk(&kp.private_jwk, &claims).unwrap();
        let parts: Vec<_> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        assert!(pqc_auth::verify_jws_ml_dsa_87(
            &kp.public_jwk.pub_b64,
            &signing_input,
            parts[2]
        ));

        let seed = [0x42u8; 32];
        let jwk = ml_dsa_87_public_jwk(&seed, Some("idp-k1"));
        assert_eq!(jwk["kty"], "AKP");
        assert_eq!(jwk["alg"], "ML-DSA-87");
        assert_eq!(jwk["kid"], "idp-k1");
        let header = json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": "idp-k1" });
        let jwt2 = sign_ml_dsa_87_jwt(&seed, &header, &claims).unwrap();
        let parts2: Vec<_> = jwt2.split('.').collect();
        assert!(pqc_auth::verify_jws_ml_dsa_87(
            jwk["pub"].as_str().unwrap(),
            &format!("{}.{}", parts2[0], parts2[1]),
            parts2[2]
        ));
    }

    #[test]
    fn rs256_test_fixture_roundtrips_under_public_exponent() {
        let jwk = rsa_test_public_jwk("rsa-test-1");
        assert_eq!(jwk["kty"], "RSA");
        assert_eq!(jwk["alg"], "RS256");
        let claims = json!({ "iss": "https://rsa.example", "sub": "u1", "exp": 2_000_000_000u64 });
        let jwt = sign_rs256_test_jwt("rsa-test-1", &claims).unwrap();
        let parts: Vec<_> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(sig_bytes.len(), 256);

        let n = u2048_from_be_bytes(&URL_SAFE_NO_PAD.decode(TEST_RSA_2048_N_B64).unwrap()).unwrap();
        let e = u2048_from_be_bytes(&URL_SAFE_NO_PAD.decode(TEST_RSA_2048_E_B64).unwrap()).unwrap();
        let s = u2048_from_be_bytes(&sig_bytes).unwrap();
        let recovered = u2048_to_be_bytes(&u2048_modpow(&s, &e, &n));
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let digest = Sha256::digest(signing_input.as_bytes());
        assert_eq!(recovered[0], 0x00);
        assert_eq!(recovered[1], 0x01);
        assert_eq!(&recovered[256 - 32..], digest.as_slice());
    }

    #[test]
    fn http_client_handles_cookies_chunked_head_multivalue_headers_and_streaming_abort() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let aborted_bytes = Arc::new(Mutex::new(0usize));
        let aborted_seen = Arc::clone(&aborted_bytes);

        let server = thread::spawn(move || {
            for idx in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut req_headers = Vec::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line == "\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.trim_end().split_once(':') {
                        if k.eq_ignore_ascii_case("Content-Length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                        req_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                    }
                }
                let header_val = |name: &str| {
                    req_headers
                        .iter()
                        .find(|(k, _)| k == name)
                        .map(|(_, v)| v.clone())
                };
                match idx {
                    0 => {
                        // POST /login -> sets two cookies + multi-value X-Tag
                        let mut body = vec![0u8; content_len];
                        reader.read_exact(&mut body).unwrap();
                        assert!(req_line.starts_with("POST /login "));
                        assert_eq!(header_val("x-custom").as_deref(), Some("hello"));
                        let resp_body = format!(r#"{{"received":{}}}"#, String::from_utf8(body).unwrap());
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\n\
                             Content-Type: application/json\r\n\
                             Set-Cookie: os_session=tok123; HttpOnly; Path=/\r\n\
                             Set-Cookie: theme=dark; Path=/\r\n\
                             X-Tag: alpha\r\n\
                             X-Tag: beta\r\n\
                             Content-Length: {}\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        )
                        .unwrap();
                    }
                    1 => {
                        // GET /chunked -> checks Cookie jar and replies with chunked encoding
                        assert!(req_line.starts_with("GET /chunked?a=1 "));
                        let cookie = header_val("cookie").unwrap();
                        assert!(cookie.contains("os_session=tok123"), "{cookie}");
                        assert!(cookie.contains("theme=dark"), "{cookie}");
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\n\
                             Transfer-Encoding: chunked\r\n\
                             Set-Cookie: theme=; Max-Age=0; Path=/\r\n\r\n\
                             5;ext=1\r\nhello\r\n\
                             6\r\n world\r\n\
                             0\r\n\r\n"
                        )
                        .unwrap();
                    }
                    2 => {
                        // HEAD /file -> verifies expired cookie removed & returns Content-Length with empty body
                        assert!(req_line.starts_with("HEAD /file "));
                        assert_eq!(header_val("cookie").as_deref(), Some("os_session=tok123"));
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\nX-Upload-State: uploading\r\n\r\n"
                        )
                        .unwrap();
                    }
                    3 => {
                        // Slow streaming PUT
                        assert!(req_line.starts_with("PUT /slow "));
                        let mut body = vec![0u8; content_len];
                        reader.read_exact(&mut body).unwrap();
                        assert_eq!(body, b"part1-part2");
                        write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
                    }
                    4 => {
                        // Aborted streaming PUT
                        assert!(req_line.starts_with("PUT /abort "));
                        assert_eq!(content_len, 100_000);
                        let mut partial = Vec::new();
                        let _ = reader.read_to_end(&mut partial);
                        *aborted_seen.lock().unwrap() = partial.len();
                    }
                    5 => {
                        // PATCH + DELETE
                        assert!(req_line.starts_with("PATCH /item "));
                        let mut body = vec![0u8; content_len];
                        reader.read_exact(&mut body).unwrap();
                        write!(
                            stream,
                            "HTTP/1.1 204 No Content\r\nX-Len: {}\r\n\r\n",
                            body.len()
                        )
                        .unwrap();
                    }
                    _ => unreachable!(),
                }
            }
        });

        let mut client = HttpClient::new(&format!("http://{addr}"))
            .unwrap()
            .with_default_header("Origin", format!("http://{addr}"));
        let r0 = client
            .post_json("/login", &[("X-Custom", "hello")], &json!({"user": "root"}))
            .unwrap();
        assert!(r0.ok());
        assert_eq!(r0.headers_all("X-Tag"), vec!["alpha", "beta"]);
        assert_eq!(r0.json().unwrap()["received"]["user"], "root");
        assert_eq!(client.cookies().get("os_session"), Some("tok123"));
        assert_eq!(client.cookies().get("theme"), Some("dark"));

        let r1 = client.get("/chunked?a=1", &[]).unwrap();
        assert_eq!(r1.text(), "hello world");
        assert_eq!(client.cookies().get("theme"), None);

        let r2 = client.head("/file", &[]).unwrap();
        assert_eq!(r2.header("Content-Length"), Some("99999"));
        assert_eq!(r2.header("X-Upload-State"), Some("uploading"));
        assert!(r2.body_bytes().is_empty());

        let r3 = client
            .put_stream_slow("/slow", &[], &[b"part1-", b"part2"], Duration::from_millis(5))
            .unwrap();
        assert_eq!(r3.status, 200);
        assert_eq!(r3.text(), "ok");

        client
            .put_stream_abort("/abort", &[], 100_000, b"partial-data", Duration::from_millis(5))
            .unwrap();

        let r5 = client.patch_json("/item", &[], &json!({"ok": true})).unwrap();
        assert_eq!(r5.status, 204);
        assert!(r5.body_bytes().is_empty());

        server.join().unwrap();
        assert_eq!(*aborted_bytes.lock().unwrap(), b"partial-data".len());
    }

    #[test]
    fn ws_client_upgrade_headers_masked_frames_fragmentation_and_auto_pong() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();

        fn read_client_frame(reader: &mut impl Read) -> (u8, Vec<u8>) {
            let mut hdr = [0u8; 2];
            reader.read_exact(&mut hdr).unwrap();
            assert_ne!(hdr[1] & 0x80, 0, "client frames must be masked");
            let opcode = hdr[0] & 0x0F;
            let len = match hdr[1] & 0x7F {
                126 => {
                    let mut b = [0u8; 2];
                    reader.read_exact(&mut b).unwrap();
                    usize::from(u16::from_be_bytes(b))
                }
                n => usize::from(n),
            };
            let mut mask = [0u8; 4];
            reader.read_exact(&mut mask).unwrap();
            let mut data = vec![0u8; len];
            reader.read_exact(&mut data).unwrap();
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            (opcode, data)
        }

        fn write_server_frame(writer: &mut impl Write, fin: bool, opcode: u8, data: &[u8]) {
            let first = if fin { 0x80 } else { 0x00 } | (opcode & 0x0F);
            writer.write_all(&[first]).unwrap();
            if data.len() < 126 {
                writer.write_all(&[data.len() as u8]).unwrap();
            } else {
                writer.write_all(&[126]).unwrap();
                writer
                    .write_all(&(data.len() as u16).to_be_bytes())
                    .unwrap();
            }
            writer.write_all(data).unwrap();
            writer.flush().unwrap();
        }

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut key = String::new();
            let mut seen_headers = Vec::new();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /api/overlay/ws?net=default HTTP/1.1"));
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.trim_end().split_once(':') {
                    if k.eq_ignore_ascii_case("Sec-WebSocket-Key") {
                        key = v.trim().to_owned();
                    }
                    seen_headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
                }
            }
            assert!(seen_headers.iter().any(|(k, v)| k == "cookie" && v == "os_session=abc"));
            assert!(seen_headers.iter().any(|(k, v)| k == "x-os-instance" && v == "inst-1"));
            assert!(seen_headers.iter().any(|(k, v)| k == "x-process-token" && v == "tok-9"));
            let accept = ws_accept_key(&key);
            write!(
                stream,
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .unwrap();
            // Send an immediate ping + fragmented text frame right after 101.
            write_server_frame(&mut stream, true, 0x9, b"hb");
            write_server_frame(&mut stream, false, 0x1, b"{\"kind\":");
            write_server_frame(&mut stream, true, 0x0, b"\"welcome\"}");

            // Expect auto-pong + text + binary (200 bytes -> 16-bit extended len) + close.
            let mut seen_pong = false;
            let mut seen_text = false;
            let mut seen_bin = false;
            loop {
                let (op, data) = read_client_frame(&mut reader);
                match op {
                    0xA => {
                        assert_eq!(data, b"hb");
                        seen_pong = true;
                    }
                    0x1 => {
                        assert_eq!(data, b"hello-ws");
                        seen_text = true;
                        let bin_reply = vec![0x01u8; 300];
                        write_server_frame(&mut stream, true, 0x2, &bin_reply);
                    }
                    0x2 => {
                        assert_eq!(data.len(), 200);
                        seen_bin = true;
                    }
                    0x8 => {
                        write_server_frame(&mut stream, true, 0x8, &[0x03, 0xE8, b'o', b'k']);
                        break;
                    }
                    other => panic!("unexpected client opcode {other}"),
                }
            }
            assert!(seen_pong && seen_text && seen_bin);
        });

        let mut ws = WsClient::connect(
            &format!("ws://{addr}/api/overlay/ws?net=default"),
            &[
                ("Origin", &format!("http://{addr}")),
                ("Cookie", "os_session=abc"),
                ("X-OS-Instance", "inst-1"),
                ("X-Process-Token", "tok-9"),
            ],
        )
        .unwrap();
        let welcome = ws.recv_frame(Duration::from_secs(3)).unwrap();
        assert_eq!(welcome, WsFrame::Text(r#"{"kind":"welcome"}"#.into()));

        ws.send_text("hello-ws").unwrap();
        let bin = ws.recv_frame(Duration::from_secs(3)).unwrap();
        assert_eq!(bin, WsFrame::Binary(vec![0x01u8; 300]));

        ws.send_binary(&[0xABu8; 200]).unwrap();
        ws.close().unwrap();
        let closed = ws.recv_frame(Duration::from_secs(3)).unwrap();
        assert_eq!(
            closed,
            WsFrame::Close {
                code: Some(1000),
                reason: "ok".into(),
            }
        );
        server.join().unwrap();
    }
}
