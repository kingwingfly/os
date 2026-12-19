//! Bounded HTTP/1.1 (`hyper`) `ClusterStore` client talking to Worker `/api/cluster/rpc`.

use abi::Errno;
use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper_util::rt::TokioIo;
use os_cluster_state::http_url::{validate_http_endpoint, validate_http_header_value};
use os_cluster_state::{
    CLUSTER_STATE_PROTOCOL, ClusterCall, ClusterError, ClusterReply, ClusterRpcRequest,
};
use os_cluster_state::{BoxFuture, ClusterGrant, ClusterStore, WatchBatch, WatchCursor};
use std::time::Duration;
use tokio::net::TcpStream;

const MAX_RESPONSE_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HEADER_LINES: usize = 128;

#[derive(Clone, Debug)]
pub struct HttpClusterStore {
    base_url: String,
    cluster: String,
    token: Option<String>,
    instance_id: Option<String>,
    tenant: String,
    timeout: Duration,
    allow_insecure_http: bool,
}

impl HttpClusterStore {
    pub fn new(
        base_url: impl Into<String>,
        cluster: impl Into<String>,
        tenant: impl Into<String>,
        token: Option<String>,
        instance_id: Option<String>,
    ) -> Self {
        Self {
            base_url: base_url.into(),
            cluster: cluster.into(),
            token,
            instance_id,
            tenant: tenant.into(),
            timeout: Duration::from_secs(15),
            allow_insecure_http: false,
        }
    }

    pub fn with_allow_insecure_http(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }

    async fn post_rpc(&self, call: ClusterCall) -> Result<ClusterReply, ClusterError> {
        let trimmed_base = self.base_url.trim_end_matches('/');
        let endpoint = if trimmed_base.ends_with("/api/cluster/rpc") {
            trimmed_base.to_string()
        } else {
            format!("{trimmed_base}/api/cluster/rpc")
        };
        let parsed = validate_http_endpoint(&endpoint, self.allow_insecure_http)?;
        let (host, port, path, host_header) =
            (parsed.host, parsed.port, parsed.path, parsed.host_header);
        let req_body = serde_json::to_vec(&ClusterRpcRequest {
            version: CLUSTER_STATE_PROTOCOL,
            cluster: self.cluster.clone(),
            call,
        })
        .map_err(|e| ClusterError::because(Errno::EINVAL, e.to_string()))?;

        let fut = async {
            let addr = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let stream = TcpStream::connect(&addr)
                .await
                .map_err(|e| ClusterError::because(Errno::EIO, format!("connect {addr}: {e}")))?;
            let _ = stream.set_nodelay(true);

            let mut builder = Request::builder()
                .method(Method::POST)
                .uri(&path)
                .header(HOST, &host_header)
                .header(CONNECTION, "close")
                .header(CONTENT_TYPE, "application/json")
                .header(CONTENT_LENGTH, req_body.len().to_string());
            if let Some(ref tok) = self.token {
                validate_http_header_value(tok)?;
                builder = builder.header(
                    "x-process-token",
                    HeaderValue::from_str(tok)
                        .map_err(|e| ClusterError::because(Errno::EINVAL, e.to_string()))?,
                );
            }
            if let Some(ref inst) = self.instance_id {
                validate_http_header_value(inst)?;
                builder = builder.header(
                    "x-os-instance",
                    HeaderValue::from_str(inst)
                        .map_err(|e| ClusterError::because(Errno::EINVAL, e.to_string()))?,
                );
            }
            validate_http_header_value(&self.tenant)?;
            let req = builder
                .header(
                    "x-os-tenant",
                    HeaderValue::from_str(&self.tenant)
                        .map_err(|e| ClusterError::because(Errno::EINVAL, e.to_string()))?,
                )
                .body(Full::new(Bytes::from(req_body)))
                .map_err(|e| ClusterError::because(Errno::EINVAL, format!("build request: {e}")))?;

            let (mut sender, mut conn) = hyper::client::conn::http1::Builder::new()
                .max_headers(MAX_HEADER_LINES)
                .title_case_headers(true)
                .handshake(TokioIo::new(stream))
                .await
                .map_err(|e| ClusterError::because(Errno::EIO, format!("http1 handshake: {e}")))?;

            let mut conn_done: Option<Result<(), hyper::Error>> = None;
            let resp = {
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
            }
            .map_err(|e| {
                let errno = if e.is_parse_too_large() {
                    Errno::E2BIG
                } else {
                    Errno::EIO
                };
                ClusterError::because(errno, format!("http exchange: {e}"))
            })?;

            let status = resp.status().as_u16();
            if let Some(cl) = resp
                .headers()
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<usize>().ok())
                && cl > MAX_RESPONSE_BODY_BYTES
            {
                return Err(ClusterError::because(
                    Errno::EFBIG,
                    "HTTP response too large",
                ));
            }
            let body = {
                let collect_fut = Limited::new(resp.into_body(), MAX_RESPONSE_BODY_BYTES).collect();
                tokio::pin!(collect_fut);
                let res = loop {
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
                res.map_err(|e| {
                    if e.downcast_ref::<LengthLimitError>().is_some() {
                        ClusterError::because(Errno::EFBIG, "HTTP response too large")
                    } else {
                        ClusterError::because(Errno::EIO, format!("read body: {e}"))
                    }
                })?
                .to_bytes()
            };

            if status == 200 {
                serde_json::from_slice::<ClusterReply>(&body)
                    .map_err(|e| ClusterError::because(Errno::EIO, format!("bad reply JSON: {e}")))
            } else if let Ok(ce) = serde_json::from_slice::<ClusterError>(&body) {
                Err(ce)
            } else {
                let errno = match status {
                    401 | 403 => Errno::EACCES,
                    404 => Errno::ENOENT,
                    409 => Errno::EBUSY,
                    412 => Errno::ESTALE,
                    507 => Errno::ENOSPC,
                    _ => Errno::EIO,
                };
                let snippet = String::from_utf8_lossy(&body[..body.len().min(256)]);
                Err(ClusterError::because(
                    errno,
                    format!("HTTP {status}: {snippet}"),
                ))
            }
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| ClusterError::because(Errno::ETIMEDOUT, "cluster RPC timed out"))?
    }
}

impl ClusterStore for HttpClusterStore {
    fn rpc<'a>(
        &'a self,
        _grant: &'a ClusterGrant,
        call: ClusterCall,
        _now_secs: u64,
    ) -> BoxFuture<'a, Result<ClusterReply, ClusterError>> {
        Box::pin(async move { self.post_rpc(call).await })
    }

    fn poll_watch<'a>(
        &'a self,
        _grant: &'a ClusterGrant,
        _cursor: &'a mut WatchCursor,
        _limit: u32,
        _now_secs: u64,
    ) -> BoxFuture<'a, Result<WatchBatch, ClusterError>> {
        Box::pin(async move {
            Err(ClusterError::because(
                Errno::ENOSYS,
                "poll_watch not used by os-cni HTTP client",
            ))
        })
    }
}
