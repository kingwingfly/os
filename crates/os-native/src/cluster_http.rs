//! Control-plane HTTP & WebSocket clients for `os-native` kubelet:
//! - `NativeServiceAuthClient` (`/api/service-auth` bootstrap exchange, renew, derive, revoke)
//! - `HttpClusterClient` (`impl ClusterStore` over `/api/cluster/rpc` + `/api/cluster/watch` WS)
//! - `NativeOciTransport` (`impl os_cowfs::OciTransport` over `/v2/*`)
//! - `NativeVolumeTransport` (`impl os_cowfs::RemoteVolumeTransport` over `/api/volumes/*`)

pub(crate) use crate::http_client::is_loopback_host;
use crate::http_client::{HttpClient, ParsedHttpUrl, WsClientConn};
use abi::Errno;
use abi::auth_v2::{
    BootstrapTokenIssued, DeriveServiceCred, DetachInstance, ExchangeBootstrapToken,
    MintBootstrapToken, NodeCredIssued, RemoteScope, RenewInstance, RenewResult,
    Request as AuthRequest, Response as AuthResponse, RevokeNode, RevokeTokens, ServiceCredIssued,
};
use abi::contract::InstanceIdentity;
use os_cluster_state::{
    BoxFuture as ClusterBoxFuture, ClusterGrant, ClusterStore, WatchBatch, WatchCursor,
};
use os_cluster_state::{
    CLUSTER_STATE_PROTOCOL, ClusterCall, ClusterError, ClusterReply, ClusterRpcRequest, RangeEnd,
    WatchClientFrame, WatchServerFrame,
};
use os_cowfs::{OciHttpReply, OciTransport, RemoteHttpReply, RemoteVolumeTransport};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Derived per-attempt storage credential preserving both the authority's issued expiry and
/// the tighter client-enforced monotonic deadline.
#[derive(Clone, Debug)]
pub struct DerivedAttemptCred {
    pub cred: ServiceCredIssued,
    pub server_expires: u64,
    pub monotonic_deadline: Instant,
}

/// Reusable bootstrap tokens, host proofs, and `X-Process-Token` credentials MUST NEVER be
/// transmitted over cleartext HTTP/WS to a non-loopback host (`BOOT-R2-P1-15`). Remote control
/// planes MUST use `https://` / `wss://` (native TLS 1.3) or terminate TLS at a local loopback
/// proxy. Connected socket `peer_addr().ip()` is additionally verified in [`HttpClient`] before
/// sending any cleartext bytes.
fn is_non_loopback_err(err: &str) -> bool {
    err.contains("non-loopback") || err.contains("verified loopback peer_addr")
}

/// Persisted node enrollment state stored at `$STATE/kubelet/enrollment.json` (`0600`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeEnrollment {
    pub base_url: String,
    pub(crate) enrolled_origin: String,
    pub cluster: String,
    pub node_id: String,
    pub tenant: String,
    pub enrollment_id: String,
    pub ns: String,
    pub instance_id: String,
    pub host_proof: String,
    pub token: String,
    pub scope: RemoteScope,
    pub lease_seconds: u64,
    pub expires: u64,
}

pub(crate) fn canonical_origin(url: &str) -> Result<String, String> {
    if !(url.starts_with("http://") || url.starts_with("https://"))
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
        || url.contains('#')
    {
        return Err("invalid HTTP(S) enrollment endpoint; re-enroll to change origin".into());
    }
    let parsed = ParsedHttpUrl::parse(url)?;
    if !parsed.tls && !is_loopback_host(&parsed.host) {
        return Err(format!(
            "refusing cleartext HTTP credentials to non-loopback host '{}': use https:// or a local loopback TLS proxy (127.0.0.1 / [::1] / localhost)",
            parsed.host
        ));
    }
    let host = if parsed.host_header.starts_with('[') {
        format!(
            "[{}]",
            parsed
                .host
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| "invalid IPv6 endpoint")?
        )
    } else {
        let host = parsed.host.strip_suffix('.').unwrap_or(&parsed.host);
        if host.is_empty()
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err("invalid enrollment endpoint host".into());
        }
        host.to_ascii_lowercase()
    };
    let scheme = if parsed.tls { "https" } else { "http" };
    Ok(format!("{scheme}://{host}:{}", parsed.port))
}

impl NodeEnrollment {
    fn validate_endpoint(&self, url: &str) -> Result<(), String> {
        let origin = canonical_origin(url)?;
        if origin != self.enrolled_origin
            || canonical_origin(&self.base_url)? != self.enrolled_origin
        {
            return Err("endpoint origin differs from the enrolled origin; re-enroll before changing endpoints".into());
        }
        Ok(())
    }

    pub fn set_endpoint(&mut self, url: &str) -> Result<(), String> {
        self.validate_endpoint(url)?;
        self.base_url = url.trim_end_matches('/').to_owned();
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let raw =
            std::fs::read(path).map_err(|e| format!("read enrollment {}: {e}", path.display()))?;
        let enroll: Self = serde_json::from_slice(&raw)
            .map_err(|e| format!("parse enrollment {}: {e}", path.display()))?;
        if enroll.enrolled_origin.trim().is_empty() {
            return Err("enrollment missing required enrolled_origin; re-enroll node".into());
        }
        if canonical_origin(&enroll.enrolled_origin)? != enroll.enrolled_origin {
            return Err("enrollment enrolled_origin is not canonical; re-enroll node".into());
        }
        enroll.validate_endpoint(&enroll.base_url)?;
        Ok(enroll)
    }

    pub fn save_0600(&self, path: &Path) -> Result<(), String> {
        self.validate_endpoint(&self.base_url)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        crate::dev_backend::atomic_replace(path, &bytes)
            .map_err(|e| format!("persist enrollment: {e:?}"))
    }
}

/// Client for `/api/service-auth` (`ServiceAuth v2` including Phase 9.1b worker-node enrollment).
#[derive(Clone, Debug)]
pub struct NativeServiceAuthClient {
    http: HttpClient,
    pub base_url: String,
}

impl NativeServiceAuthClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            http: HttpClient::default().with_loopback_only_cleartext(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
        }
    }

    pub fn with_tls_config(mut self, cfg: Arc<rustls::ClientConfig>) -> Self {
        self.http = self.http.with_tls_config(cfg);
        self
    }

    async fn post_auth(
        &self,
        req: &AuthRequest,
        extra_headers: &[(String, String)],
    ) -> Result<AuthResponse, String> {
        // Reject non-loopback cleartext HTTP before sending bootstrap/process credentials.
        let _ = canonical_origin(&self.base_url)?;
        let url = format!("{}/api/service-auth", self.base_url);
        let body = serde_json::to_vec(req).map_err(|e| e.to_string())?;
        let mut hdrs = vec![("Content-Type".into(), "application/json".into())];
        hdrs.extend(extra_headers.iter().cloned());
        let resp = self.http.request("POST", &url, &hdrs, &body).await?;
        if !(200..300).contains(&resp.status) {
            let txt = String::from_utf8_lossy(&resp.body);
            return Err(format!("service-auth HTTP {}: {txt}", resp.status));
        }
        serde_json::from_slice::<AuthResponse>(&resp.body)
            .map_err(|e| format!("parse service-auth reply: {e}"))
    }

    /// Exchange a single-use `osbt_*` bootstrap token for a durable `node.<enrollment_id>` credential.
    pub async fn exchange_bootstrap(
        &self,
        bootstrap_token: &str,
        instance_id: &str,
        host_proof: &str,
    ) -> Result<NodeCredIssued, String> {
        let req = AuthRequest::ExchangeBootstrapToken(ExchangeBootstrapToken {
            bootstrap_token: bootstrap_token.to_string(),
            instance: InstanceIdentity {
                instance: instance_id.to_string(),
                host: "os-native".to_string(),
            },
            host_proof: host_proof.to_string(),
        });
        match self.post_auth(&req, &[]).await? {
            AuthResponse::NodeEnrolled(issued) => Ok(issued),
            other => Err(format!("unexpected exchange-bootstrap reply: {other:?}")),
        }
    }

    /// Renew an enrolled node's `Machine` instance lease (`X-OS-Node-Enrollment` routing).
    pub async fn renew_node_instance(
        &self,
        enroll: &NodeEnrollment,
    ) -> Result<RenewResult, String> {
        enroll.validate_endpoint(&self.base_url)?;
        let req = AuthRequest::RenewInstance(RenewInstance {
            instance_id: enroll.instance_id.clone(),
            host_proof: enroll.host_proof.clone(),
            active_tokens: vec![enroll.token.clone()],
        });
        let hdrs = vec![("X-OS-Node-Enrollment".into(), enroll.enrollment_id.clone())];
        match self.post_auth(&req, &hdrs).await? {
            AuthResponse::Renewed(r) => Ok(r),
            other => Err(format!("unexpected renew-instance reply: {other:?}")),
        }
    }

    /// Derive a strictly attenuated per-attempt storage credential (OCI pull/push + RO remote volume
    /// ONLY; ALL cluster permissions and cloud_fs stripped!) with a server-enforced attempt deadline
    /// (`BOOT-R2-P1-16`).
    #[allow(clippy::too_many_arguments)]
    pub async fn derive_attempt_storage_cred(
        &self,
        enroll: &NodeEnrollment,
        workload_id: &str,
        attempt_generation: u64,
        spec: &os_task_sdk::TaskSpec,
        output: bool,
        ttl_secs: u64,
        requested_expires: Option<u64>,
    ) -> Result<DerivedAttemptCred, String> {
        enroll.validate_endpoint(&self.base_url)?;
        let scope = attempt_scope(&enroll.scope, workload_id, spec, output)?;
        if ttl_secs == 0 {
            return Err("attempt TTL must be positive".into());
        }
        let started = credential_time();
        let started_mono = Instant::now();
        let max_requested = started.saturating_add(ttl_secs.min(3600));
        let effective_requested_expires = requested_expires
            .map_or(max_requested, |req_exp| req_exp.min(max_requested));
        if effective_requested_expires <= started {
            return Err("attempt deadline already expired".into());
        }
        let req = AuthRequest::DeriveServiceCred(DeriveServiceCred {
            instance_id: enroll.instance_id.clone(),
            host_proof: enroll.host_proof.clone(),
            parent_token: enroll.token.clone(),
            scope: scope.clone(),
            cloud_access: false,
            umask: None,
            cgroup: Some(format!(
                "/services/kubelet/{workload_id}/attempt-{attempt_generation}"
            )),
            revoke_parent: false,
            rbps: None,
            wbps: None,
            requested_expires: Some(effective_requested_expires),
        });
        let hdrs = vec![("X-OS-Node-Enrollment".into(), enroll.enrollment_id.clone())];
        match self.post_auth(&req, &hdrs).await? {
            AuthResponse::Cred(mut issued) => {
                if issued.token.is_empty() || issued.token == enroll.token {
                    return Err("invalid derived credential".into());
                }
                let server_expires = issued.expires;
                let now = credential_time();
                let expires = attempt_expiry(started, now, ttl_secs, server_expires)
                    .filter(|&e| e <= effective_requested_expires);
                if issued.instance_id != enroll.instance_id
                    || issued.cloud_access
                    || server_expires > effective_requested_expires
                    || expires.is_none()
                    || issued.scope != enroll.scope.attenuate_without_net(&scope)
                {
                    let _ = self.revoke_tokens(enroll, vec![issued.token]).await;
                    return Err("invalid scope or expiry on derived storage credential".into());
                }
                let effective_expires = expires.ok_or("attempt expired during derivation")?;
                let remaining_secs = effective_expires.saturating_sub(now);
                let mono_cap = started_mono + Duration::from_secs(ttl_secs.min(3600));
                let monotonic_deadline =
                    (Instant::now() + Duration::from_secs(remaining_secs)).min(mono_cap);
                issued.expires = effective_expires;
                Ok(DerivedAttemptCred {
                    cred: issued,
                    server_expires,
                    monotonic_deadline,
                })
            }
            other => Err(format!("unexpected derive-service-cred reply: {other:?}")),
        }
    }

    /// Revoke derived storage token(s) immediately after an attempt completes or aborts.
    pub async fn revoke_tokens(
        &self,
        enroll: &NodeEnrollment,
        tokens: Vec<String>,
    ) -> Result<usize, String> {
        if tokens.is_empty() {
            return Ok(0);
        }
        enroll.validate_endpoint(&self.base_url)?;
        let req = AuthRequest::RevokeTokens(RevokeTokens {
            instance_id: enroll.instance_id.clone(),
            host_proof: enroll.host_proof.clone(),
            tokens,
        });
        let hdrs = vec![("X-OS-Node-Enrollment".into(), enroll.enrollment_id.clone())];
        match self.post_auth(&req, &hdrs).await? {
            AuthResponse::Revoked { count } => Ok(count),
            other => Err(format!("unexpected revoke-tokens reply: {other:?}")),
        }
    }

    /// Detach an enrolled node's `Machine` instance on clean shutdown.
    pub async fn detach_node_instance(&self, enroll: &NodeEnrollment) -> Result<(), String> {
        enroll.validate_endpoint(&self.base_url)?;
        let req = AuthRequest::DetachInstance(DetachInstance {
            instance_id: enroll.instance_id.clone(),
            host_proof: enroll.host_proof.clone(),
        });
        let hdrs = vec![("X-OS-Node-Enrollment".into(), enroll.enrollment_id.clone())];
        let _ = self.post_auth(&req, &hdrs).await?;
        Ok(())
    }

    /// Mint a bootstrap token (requires an authenticated user session cookie + attached instance).
    #[allow(clippy::too_many_arguments)]
    pub async fn mint_bootstrap_token(
        &self,
        cookie: &str,
        instance_id: &str,
        host_proof: &str,
        node_id: &str,
        cluster: &str,
        ttl_secs: u64,
        scope: Option<RemoteScope>,
    ) -> Result<BootstrapTokenIssued, String> {
        let parsed = ParsedHttpUrl::parse(&self.base_url)?;
        let req = AuthRequest::MintBootstrapToken(MintBootstrapToken {
            instance_id: instance_id.to_string(),
            host_proof: host_proof.to_string(),
            node_id: node_id.to_string(),
            cluster: cluster.to_string(),
            ttl_secs,
            scope: scope.unwrap_or_else(|| RemoteScope::node_ceiling(node_id)),
            sudo: false,
        });
        let hdrs = vec![
            ("Cookie".into(), cookie.to_string()),
            ("Origin".into(), parsed.origin),
        ];
        match self.post_auth(&req, &hdrs).await? {
            AuthResponse::BootstrapToken(issued) => Ok(issued),
            other => Err(format!("unexpected mint-bootstrap reply: {other:?}")),
        }
    }

    /// Revoke an enrolled node's credentials & immediately sever its live watches/tokens.
    pub async fn revoke_node(
        &self,
        cookie: &str,
        instance_id: &str,
        host_proof: &str,
        node_id: &str,
        enrollment_id: Option<String>,
    ) -> Result<usize, String> {
        let parsed = ParsedHttpUrl::parse(&self.base_url)?;
        let req = AuthRequest::RevokeNode(RevokeNode {
            instance_id: instance_id.to_string(),
            host_proof: host_proof.to_string(),
            node_id: node_id.to_string(),
            enrollment_id,
        });
        let hdrs = vec![
            ("Cookie".into(), cookie.to_string()),
            ("Origin".into(), parsed.origin),
        ];
        match self.post_auth(&req, &hdrs).await? {
            AuthResponse::NodeRevoked { revoked } => Ok(revoked),
            other => Err(format!("unexpected revoke-node reply: {other:?}")),
        }
    }
}

/// HTTP + WebSocket `ClusterStore` client speaking `POST /api/cluster/rpc` and
/// `GET /api/cluster/watch` with cookie-less `X-Process-Token` + `X-OS-Instance`.
#[derive(Clone)]
pub struct HttpClusterClient {
    http: HttpClient,
    base_url: String,
    pub cluster: String,
    token: Arc<RwLock<String>>,
    pub instance_id: String,
}

impl HttpClusterClient {
    pub fn new(
        base_url: impl Into<String>,
        cluster: impl Into<String>,
        token: impl Into<String>,
        instance_id: impl Into<String>,
    ) -> Self {
        Self {
            http: HttpClient {
                timeout: Duration::from_secs(20),
                max_body_bytes: 8 * 1024 * 1024,
                tls_config: None,
                require_loopback_cleartext: true,
            },
            base_url: base_url.into().trim_end_matches('/').to_string(),
            cluster: cluster.into(),
            token: Arc::new(RwLock::new(token.into())),
            instance_id: instance_id.into(),
        }
    }

    pub fn with_tls_config(mut self, cfg: Arc<rustls::ClientConfig>) -> Self {
        self.http = self.http.with_tls_config(cfg);
        self
    }

    pub fn from_enrollment(enroll: &NodeEnrollment) -> Result<Self, String> {
        enroll.validate_endpoint(&enroll.base_url)?;
        Ok(Self::new(
            enroll.base_url.clone(),
            enroll.cluster.clone(),
            enroll.token.clone(),
            enroll.instance_id.clone(),
        ))
    }

    pub fn set_token(&self, token: String) {
        *self.token.write().unwrap() = token;
    }

    pub fn current_token(&self) -> String {
        self.token.read().unwrap().clone()
    }

    fn auth_headers(&self) -> Vec<(String, String)> {
        vec![
            ("X-Process-Token".into(), self.current_token()),
            ("X-OS-Instance".into(), self.instance_id.clone()),
        ]
    }

    /// Open a live RFC-6455 WebSocket watch connection to `/api/cluster/watch`, complete the
    /// `Boundary::ClusterState` v1 `Hello` handshake, and subscribe to all given key prefixes.
    pub async fn connect_watch(
        &self,
        prefixes: &[(u64, String, u64)],
    ) -> Result<WsClientConn, String> {
        let _ = canonical_origin(&self.base_url)?;
        let ws_base = if let Some(r) = self.base_url.strip_prefix("https://") {
            format!("wss://{r}")
        } else if let Some(r) = self.base_url.strip_prefix("http://") {
            format!("ws://{r}")
        } else {
            return Err("invalid cluster base URL scheme".into());
        };
        let url = format!("{ws_base}/api/cluster/watch?cluster={}", self.cluster);
        let hdrs = self.auth_headers();
        let mut ws = self.http.connect_ws(&url, &hdrs).await?;

        let hello = serde_json::to_string(&WatchClientFrame::Hello {
            versions: vec![CLUSTER_STATE_PROTOCOL],
        })
        .map_err(|e| e.to_string())?;
        ws.send_text(&hello).await?;

        let Some(first) = ws.recv_text().await? else {
            return Err("cluster watch closed before Welcome".into());
        };
        let frame: WatchServerFrame =
            serde_json::from_str(&first).map_err(|e| format!("parse watch Welcome: {e}"))?;
        match frame {
            WatchServerFrame::Welcome { .. } => {}
            WatchServerFrame::Error { error, .. } => {
                return Err(format!("cluster watch hello error: {error}"));
            }
            other => return Err(format!("unexpected cluster watch hello frame: {other:?}")),
        }

        for (watch_id, key, from_revision) in prefixes {
            let sub = serde_json::to_string(&WatchClientFrame::Subscribe {
                watch_id: *watch_id,
                key: key.clone(),
                range_end: RangeEnd::Prefix,
                from_revision: *from_revision,
                prev_kv: false,
            })
            .map_err(|e| e.to_string())?;
            ws.send_text(&sub).await?;
        }
        Ok(ws)
    }
}

impl ClusterStore for HttpClusterClient {
    fn rpc<'a>(
        &'a self,
        _grant: &'a ClusterGrant,
        call: ClusterCall,
        _now_secs: u64,
    ) -> ClusterBoxFuture<'a, Result<ClusterReply, ClusterError>> {
        Box::pin(async move {
            let _ = canonical_origin(&self.base_url)
                .map_err(|e| ClusterError::because(Errno::EACCES, e))?;
            let url = format!("{}/api/cluster/rpc", self.base_url);
            let req = ClusterRpcRequest {
                version: CLUSTER_STATE_PROTOCOL,
                cluster: self.cluster.clone(),
                call,
            };
            let body = serde_json::to_vec(&req)
                .map_err(|e| ClusterError::because(Errno::EINVAL, e.to_string()))?;
            let mut hdrs = self.auth_headers();
            hdrs.push(("Content-Type".into(), "application/json".into()));

            let resp = self
                .http
                .request("POST", &url, &hdrs, &body)
                .await
                .map_err(|e| {
                    let errno = if is_non_loopback_err(&e) {
                        Errno::EACCES
                    } else {
                        Errno::EIO
                    };
                    ClusterError::because(errno, e)
                })?;

            if (200..300).contains(&resp.status) {
                serde_json::from_slice::<ClusterReply>(&resp.body)
                    .map_err(|e| ClusterError::because(Errno::EIO, format!("parse reply: {e}")))
            } else {
                if let Ok(err) = serde_json::from_slice::<ClusterError>(&resp.body) {
                    return Err(err);
                }
                let errno = match resp.status {
                    401 | 403 => Errno::EACCES,
                    404 => Errno::ENOENT,
                    409 => Errno::EEXIST,
                    412 => Errno::ESTALE,
                    413 => Errno::EFBIG,
                    507 => Errno::EDQUOT,
                    _ => Errno::EIO,
                };
                let msg = String::from_utf8_lossy(&resp.body).into_owned();
                Err(ClusterError::because(errno, msg))
            }
        })
    }

    fn poll_watch<'a>(
        &'a self,
        _grant: &'a ClusterGrant,
        cursor: &'a mut WatchCursor,
        _limit: u32,
        _now_secs: u64,
    ) -> ClusterBoxFuture<'a, Result<WatchBatch, ClusterError>> {
        // Real-time watches over HTTP use `connect_watch` WebSocket; trait `poll_watch` returns an
        // empty batch at the cursor revision so callers fall back cleanly.
        let rev = cursor.next_revision;
        Box::pin(async move {
            Ok(WatchBatch {
                revision: rev,
                events: Vec::new(),
                compacted_floor: 0,
                more: false,
            })
        })
    }
}

/// Native `os_cowfs::OciTransport` backed by `HttpClient` + ServiceAuth v2 token headers.
#[derive(Clone, Debug)]
pub struct NativeOciTransport {
    http: HttpClient,
    pub base_url: String,
    token: String,
    instance_id: String,
    attempt_guard: Option<(Arc<AtomicBool>, Instant)>,
}

impl NativeOciTransport {
    pub fn new(
        base_url: impl Into<String>,
        token: impl Into<String>,
        instance_id: impl Into<String>,
    ) -> Self {
        Self {
            http: HttpClient::default().with_loopback_only_cleartext(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            instance_id: instance_id.into(),
            attempt_guard: None,
        }
    }

    pub fn with_attempt_guard(
        mut self,
        cancel_flag: Arc<AtomicBool>,
        monotonic_deadline: Instant,
    ) -> Self {
        self.attempt_guard = Some((cancel_flag, monotonic_deadline));
        self
    }

    pub fn with_tls_config(mut self, cfg: Arc<rustls::ClientConfig>) -> Self {
        self.http = self.http.with_tls_config(cfg);
        self
    }

    fn effective_http(&self) -> Result<HttpClient, Errno> {
        let Some((ref cancel, deadline)) = self.attempt_guard else {
            return Ok(self.http.clone());
        };
        if cancel.load(Ordering::Acquire) {
            return Err(Errno::ECANCELED);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(Errno::EACCES);
        };
        if remaining.is_zero() {
            return Err(Errno::EACCES);
        }
        let mut http = self.http.clone();
        http.timeout = http.timeout.min(remaining);
        Ok(http)
    }
}

impl OciTransport for NativeOciTransport {
    fn request<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> vfs::BoxFuture<'a, OciHttpReply> {
        let full_url = HttpClient::resolve_url(&self.base_url, url);
        let method_s = method.to_string();
        let hdrs = headers.to_vec();
        let body_v = body.to_vec();
        Box::pin(async move {
            let http = self.effective_http()?;
            if canonical_origin(&full_url).map_err(|_| Errno::EACCES)?
                != canonical_origin(&self.base_url).map_err(|_| Errno::EACCES)?
            {
                return Err(Errno::EACCES);
            }
            let resp = http
                .request(&method_s, &full_url, &hdrs, &body_v)
                .await
                .map_err(|e| {
                    if is_non_loopback_err(&e) {
                        Errno::EACCES
                    } else {
                        Errno::EIO
                    }
                })?;
            Ok(OciHttpReply {
                status: resp.status,
                headers: resp.headers,
                body: resp.body,
            })
        })
    }

    fn token_auth_headers(&self) -> Vec<(String, String)> {
        vec![
            ("X-Process-Token".into(), self.token.clone()),
            ("X-OS-Instance".into(), self.instance_id.clone()),
        ]
    }
}

/// Native `os_cowfs::RemoteVolumeTransport` speaking cookie-less `X-Process-Token` +
/// `X-OS-Instance` to `/api/volumes/*`.
#[derive(Clone, Debug)]
pub struct NativeVolumeTransport {
    http: HttpClient,
    pub base_url: String,
    token: String,
    instance_id: String,
    started: Instant,
    attempt_guard: Option<(Arc<AtomicBool>, Instant)>,
}

impl NativeVolumeTransport {
    pub fn new(
        base_url: impl Into<String>,
        token: impl Into<String>,
        instance_id: impl Into<String>,
    ) -> Self {
        Self {
            http: HttpClient::default().with_loopback_only_cleartext(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            instance_id: instance_id.into(),
            started: Instant::now(),
            attempt_guard: None,
        }
    }

    pub fn with_attempt_guard(
        mut self,
        cancel_flag: Arc<AtomicBool>,
        monotonic_deadline: Instant,
    ) -> Self {
        self.attempt_guard = Some((cancel_flag, monotonic_deadline));
        self
    }

    pub fn with_tls_config(mut self, cfg: Arc<rustls::ClientConfig>) -> Self {
        self.http = self.http.with_tls_config(cfg);
        self
    }

    fn effective_http(&self) -> Result<HttpClient, Errno> {
        let Some((ref cancel, deadline)) = self.attempt_guard else {
            return Ok(self.http.clone());
        };
        if cancel.load(Ordering::Acquire) {
            return Err(Errno::ECANCELED);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(Errno::EACCES);
        };
        if remaining.is_zero() {
            return Err(Errno::EACCES);
        }
        let mut http = self.http.clone();
        http.timeout = http.timeout.min(remaining);
        Ok(http)
    }
}

impl RemoteVolumeTransport for NativeVolumeTransport {
    fn monotonic_seconds(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    fn fetch<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> vfs::BoxFuture<'a, RemoteHttpReply> {
        let full_url = HttpClient::resolve_url(&self.base_url, path);
        let method_s = method.to_string();
        let mut hdrs = headers.to_vec();
        hdrs.push(("X-Process-Token".into(), self.token.clone()));
        hdrs.push(("X-OS-Instance".into(), self.instance_id.clone()));
        let body_v = body.to_vec();
        Box::pin(async move {
            let http = self.effective_http()?;
            if canonical_origin(&full_url).map_err(|_| Errno::EACCES)?
                != canonical_origin(&self.base_url).map_err(|_| Errno::EACCES)?
            {
                return Err(Errno::EACCES);
            }
            let resp = http
                .request(&method_s, &full_url, &hdrs, &body_v)
                .await
                .map_err(|e| {
                    if is_non_loopback_err(&e) {
                        Errno::EACCES
                    } else {
                        Errno::EIO
                    }
                })?;
            let content_length = resp
                .header("Content-Length")
                .and_then(|s| s.parse::<u64>().ok());
            Ok(RemoteHttpReply {
                status: resp.status,
                body: resp.body,
                content_length,
            })
        })
    }
}

pub(crate) fn credential_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(u64::MAX, |time| time.as_secs())
}

fn attempt_expiry(started: u64, now: u64, ttl: u64, issued_expires: u64) -> Option<u64> {
    let expires = issued_expires.min(started.saturating_add(ttl.min(3600)));
    (ttl > 0 && now >= started && now < expires).then_some(expires)
}

fn attempt_scope(
    parent: &RemoteScope,
    workload_id: &str,
    spec: &os_task_sdk::TaskSpec,
    output: bool,
) -> Result<RemoteScope, String> {
    use crate::sandbox::{SandboxRef, parse_sandbox_ref};
    use std::collections::BTreeSet;
    if workload_id != spec.workload_id || !abi::auth_v2::valid_cluster_record_id(workload_id) {
        return Err("invalid attempt workload identity".into());
    }
    let mut volumes = BTreeSet::new();
    let mut repos = BTreeSet::new();
    if output {
        if !os_oci::valid_repo_name(&spec.output_repo) {
            return Err("invalid output repository".into());
        }
        repos.insert(spec.output_repo.clone());
    } else {
        for reference in std::iter::once(&spec.image_ref)
            .chain(spec.input_snapshot_ref.iter())
            .chain(spec.extra_inputs.values())
        {
            match parse_sandbox_ref(reference).map_err(|_| "invalid workload storage reference")? {
                SandboxRef::Oci { repo, .. } => {
                    repos.insert(repo);
                }
                SandboxRef::RemoteSnapshot { volume, .. } => {
                    volumes.insert(volume);
                }
                SandboxRef::LocalSnapshot { volume, .. } => {
                    if crate::sandbox::is_oci_cache_volume(&volume) {
                        return Err(
                            "local:snapshot references targeting OCI cache volumes are forbidden"
                                .into(),
                        );
                    }
                }
            }
        }
    }
    if !volumes.iter().all(|v| parent.allows_volume(v, false))
        || !repos.iter().all(|r| {
            os_oci::valid_repo_name(r)
                && parent.allows_registry(r, false)
                && (!output || parent.allows_registry(r, true))
        })
    {
        return Err("workload storage exceeds enrollment scope".into());
    }
    Ok(RemoteScope {
        volumes: !volumes.is_empty(),
        volume_ids: volumes.into_iter().collect(),
        volumes_ro: true,
        registry_pull: !repos.is_empty(),
        registry_push: output,
        registry_repos: repos.into_iter().collect(),
        org_id: parent.org_id.clone(),
        namespace_id: parent.namespace_id.clone(),
        sysroot_id: parent.sysroot_id.clone(),
        sysroot_ro: parent.sysroot_ro,
        policy_epoch: parent.policy_epoch,
        ..RemoteScope::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attempt_expiry_is_bounded_by_workload_and_issuer() {
        assert_eq!(attempt_expiry(10, 11, 20, 9999), Some(30));
        assert_eq!(attempt_expiry(10, 11, 20, 15), Some(15));
        assert_eq!(attempt_expiry(10, 11, 9000, 9999), Some(3610));
        assert_eq!(attempt_expiry(10, 30, 20, 9999), None);
        assert_eq!(attempt_expiry(10, 11, 0, 9999), None);
    }

    #[test]
    fn attempt_scope_separates_input_reads_and_output_repo_writes() {
        let mut parent = RemoteScope::full();
        parent.volume_ids = vec!["input".into(), "unrelated".into()];
        parent.registry_repos = vec!["team/*".into()];
        let mut spec: os_task_sdk::TaskSpec = serde_json::from_value(serde_json::json!({
            "workload_id":"task", "image_ref":"oci:team/image:v1", "entrypoint":"/app",
            "input_snapshot_ref":"remote:snapshot:input@v1", "output_repo":"team/out"
        }))
        .unwrap();
        let read = attempt_scope(&parent, "task", &spec, false).unwrap();
        assert_eq!(read.volume_ids, ["input"]);
        assert!(read.volumes_ro && read.registry_pull && !read.registry_push);
        assert_eq!(read.registry_repos, ["team/image"]);
        let output = attempt_scope(&parent, "task", &spec, true).unwrap();
        assert!(output.registry_push && !output.volumes);
        assert_eq!(output.registry_repos, ["team/out"]);
        assert!(attempt_scope(&parent, "different", &spec, false).is_err());
        spec.input_snapshot_ref = None;
        let empty = attempt_scope(&parent, "task", &spec, false).unwrap();
        assert!(!empty.volumes);
        assert!(empty.volume_ids.is_empty());
        spec.extra_inputs
            .insert("other".into(), "remote:snapshot:outside@v1".into());
        assert!(attempt_scope(&parent, "task", &spec, false).is_err());
    }

    #[test]
    fn attempt_scope_rejects_local_snapshot_targeting_oci_cache_volumes() {
        let mut parent = RemoteScope::full();
        parent.volume_ids = vec!["input".into()];
        parent.registry_repos = vec!["team/*".into()];
        let base_spec: os_task_sdk::TaskSpec = serde_json::from_value(serde_json::json!({
            "workload_id":"task", "image_ref":"oci:team/image:v1", "entrypoint":"/app",
            "output_repo":"team/out"
        }))
        .unwrap();

        for bad_ref in [
            "local:snapshot:img:deadbeef@base",
            "local:snapshot:IMG:deadbeef@base",
            "local:snapshot:oci:team/image@base",
            "local:snapshot:sb-root-job-1-abcd@base",
            "local:snapshot:sb-out-job-1-abcd@base",
        ] {
            let mut s1 = base_spec.clone();
            s1.image_ref = bad_ref.into();
            let err = attempt_scope(&parent, "task", &s1, false).unwrap_err();
            assert!(err.contains("OCI cache"), "expected OCI cache rejection for {bad_ref}: {err}");

            let mut s2 = base_spec.clone();
            s2.input_snapshot_ref = Some(bad_ref.into());
            let err = attempt_scope(&parent, "task", &s2, false).unwrap_err();
            assert!(err.contains("OCI cache"), "expected OCI cache rejection for input {bad_ref}: {err}");

            let mut s3 = base_spec.clone();
            s3.extra_inputs.insert("cache".into(), bad_ref.into());
            let err = attempt_scope(&parent, "task", &s3, false).unwrap_err();
            assert!(err.contains("OCI cache"), "expected OCI cache rejection for extra_input {bad_ref}: {err}");
        }
    }

    #[test]
    fn enrollment_requires_explicit_canonical_origin_and_rejects_legacy_backfill() {
        let dir = std::env::temp_dir().join(crate::dev_backend::new_uuid_v4());
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("enrollment.json");

        // Missing `enrolled_origin` (legacy format) MUST be rejected without backfilling!
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "base_url":"http://LocalHost:80", "cluster":"c", "node_id":"n", "tenant":"t",
                "enrollment_id":"e", "ns":"ns", "instance_id":"i", "host_proof":"p",
                "token":"secret", "scope":{}, "lease_seconds":30, "expires":100
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(NodeEnrollment::load(&path).is_err());

        // Empty `enrolled_origin` MUST also be rejected!
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "base_url":"http://LocalHost:80", "enrolled_origin":"", "cluster":"c",
                "node_id":"n", "tenant":"t", "enrollment_id":"e", "ns":"ns", "instance_id":"i",
                "host_proof":"p", "token":"secret", "scope":{}, "lease_seconds":30, "expires":100
            }))
            .unwrap(),
        )
        .unwrap();
        assert!(NodeEnrollment::load(&path).is_err());

        // Non-loopback cleartext HTTP enrollments MUST be rejected (`BOOT-R2-P1-15`)!
        for remote in [
            ("http://Example.ORG:80", "http://example.org:80"),
            ("http://10.0.0.1:8787", "http://10.0.0.1:8787"),
            ("http://0.0.0.0:8787", "http://0.0.0.0:8787"),
            ("http://[2001:db8::1]:80", "http://[2001:db8::1]:80"),
        ] {
            std::fs::write(
                &path,
                serde_json::to_vec(&serde_json::json!({
                    "base_url": remote.0, "enrolled_origin": remote.1,
                    "cluster":"c", "node_id":"n", "tenant":"t", "enrollment_id":"e",
                    "ns":"ns", "instance_id":"i", "host_proof":"p", "token":"secret",
                    "scope":{}, "lease_seconds":30, "expires":100
                }))
                .unwrap(),
            )
            .unwrap();
            assert!(
                NodeEnrollment::load(&path).is_err(),
                "must reject non-loopback cleartext HTTP {}",
                remote.0
            );
            assert!(canonical_origin(remote.0).is_err());
        }

        // Explicit canonical loopback `enrolled_origin` loads and enforces strict origin binding.
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "base_url":"http://LocalHost:80", "enrolled_origin":"http://localhost:80",
                "cluster":"c", "node_id":"n", "tenant":"t", "enrollment_id":"e", "ns":"ns",
                "instance_id":"i", "host_proof":"p", "token":"secret", "scope":{},
                "lease_seconds":30, "expires":100
            }))
            .unwrap(),
        )
        .unwrap();
        let mut en = NodeEnrollment::load(&path).unwrap();
        en.set_endpoint("http://localhost/path").unwrap();
        for url in [
            "http://127.0.0.1:80",
            "http://localhost:81",
            // Scheme changes (`http://` <-> `https://`) must fail against enrolled_origin.
            "https://localhost",
            "https://localhost:80",
            "http://localhost@127.0.0.1",
            "ws://localhost",
            "wss://localhost",
            "http://example.org:80",
        ] {
            assert!(en.set_endpoint(url).is_err(), "must reject {url}");
        }
        en.save_0600(&path).unwrap();
        let mut tampered = NodeEnrollment::load(&path).unwrap();
        tampered.base_url = "http://127.0.0.1:9999".into();
        assert!(HttpClusterClient::from_enrollment(&tampered).is_err());

        // Non-loopback and loopback `https://` enrollments are accepted and reject `http://` downgrade.
        assert_eq!(
            canonical_origin("https://Example.ORG").unwrap(),
            "https://example.org:443"
        );
        assert_eq!(
            canonical_origin("https://10.0.0.1:8787").unwrap(),
            "https://10.0.0.1:8787"
        );
        assert_eq!(
            canonical_origin("https://[2001:db8::1]").unwrap(),
            "https://[2001:db8::1]:443"
        );
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "base_url":"https://Control.Example.ORG", "enrolled_origin":"https://control.example.org:443",
                "cluster":"c", "node_id":"n", "tenant":"t", "enrollment_id":"e", "ns":"ns",
                "instance_id":"i", "host_proof":"p", "token":"secret", "scope":{},
                "lease_seconds":30, "expires":100
            }))
            .unwrap(),
        )
        .unwrap();
        let mut https_en = NodeEnrollment::load(&path).unwrap();
        https_en
            .set_endpoint("https://control.example.org:443/sub")
            .unwrap();
        assert!(https_en.set_endpoint("http://control.example.org:443").is_err());
        assert!(https_en.set_endpoint("https://control.example.org:8443").is_err());

        // Loopback `https://` enrollment must reject downgrade to loopback `http://` on the same port!
        std::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "base_url":"https://localhost:8443", "enrolled_origin":"https://localhost:8443",
                "cluster":"c", "node_id":"n", "tenant":"t", "enrollment_id":"e", "ns":"ns",
                "instance_id":"i", "host_proof":"p", "token":"secret", "scope":{},
                "lease_seconds":30, "expires":100
            }))
            .unwrap(),
        )
        .unwrap();
        let mut lo_https = NodeEnrollment::load(&path).unwrap();
        assert!(lo_https.set_endpoint("http://localhost:8443").is_err());
        lo_https.set_endpoint("https://LocalHost:8443/api").unwrap();

        assert_eq!(
            canonical_origin("http://127.0.0.1:8787").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(
            canonical_origin("http://[::1]").unwrap()
                == canonical_origin("http://[0:0:0:0:0:0:0:1]:80").unwrap()
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn non_loopback_cleartext_auth_and_expired_attempt_transports_fail_closed() {
        let remote_auth = NativeServiceAuthClient::new("http://example.com:8787");
        let err = remote_auth
            .exchange_bootstrap("osbt_secret", "inst-1", "proof-1")
            .await
            .unwrap_err();
        assert!(err.contains("non-loopback"), "unexpected error: {err}");

        let cancel = Arc::new(AtomicBool::new(false));
        let expired = Instant::now() - Duration::from_secs(1);
        let oci = NativeOciTransport::new("http://127.0.0.1:8787", "tok", "inst")
            .with_attempt_guard(Arc::clone(&cancel), expired);
        assert_eq!(
            oci.request("GET", "/v2/", &[], &[]).await.unwrap_err(),
            Errno::EACCES
        );

        let vol = NativeVolumeTransport::new("http://127.0.0.1:8787", "tok", "inst")
            .with_attempt_guard(Arc::clone(&cancel), Instant::now() + Duration::from_secs(60));
        cancel.store(true, Ordering::Release);
        assert!(matches!(
            vol.fetch("GET", "/api/volumes/v1", &[], &[]).await,
            Err(Errno::ECANCELED)
        ));
    }

    #[tokio::test]
    async fn derive_attempt_storage_cred_requests_and_verifies_server_enforced_expiry() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://127.0.0.1:{}", addr.port());
        let recorded = Arc::new(std::sync::Mutex::new(Vec::<AuthRequest>::new()));
        let recorded_srv = Arc::clone(&recorded);
        let exceed_flag = Arc::new(AtomicBool::new(false));
        let exceed_srv = Arc::clone(&exceed_flag);

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 16_384];
                let mut total = 0usize;
                loop {
                    let n = sock.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if let Some(hdr_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_str = std::str::from_utf8(&buf[..hdr_end]).unwrap_or("");
                        let cl = hdr_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            let body = &buf[hdr_end + 4..hdr_end + 4 + cl];
                            let req: AuthRequest = serde_json::from_slice(body).unwrap();
                            recorded_srv.lock().unwrap().push(req.clone());
                            let resp_json = match req {
                                AuthRequest::DeriveServiceCred(d) => {
                                    let req_exp = d.requested_expires.expect("requested_expires");
                                    let issued_exp = if exceed_srv.load(Ordering::SeqCst) {
                                        req_exp + 100
                                    } else {
                                        req_exp
                                    };
                                    serde_json::to_vec(&AuthResponse::Cred(ServiceCredIssued {
                                        version: abi::auth_v2::VERSION,
                                        token: "derived-attempt-tok".into(),
                                        uid: 1000,
                                        gid: 1000,
                                        groups: vec![1000],
                                        umask: 0o022,
                                        cloud_access: false,
                                        scope: RemoteScope::node_ceiling("node-1")
                                            .attenuate_without_net(&d.scope),
                                        expires: issued_exp,
                                        instance_id: d.instance_id,
                                        lineage: "node:e:n".into(),
                                    }))
                                    .unwrap()
                                }
                                AuthRequest::RevokeTokens(r) => {
                                    serde_json::to_vec(&AuthResponse::Revoked {
                                        count: r.tokens.len(),
                                    })
                                    .unwrap()
                                }
                                other => panic!("unexpected auth request: {other:?}"),
                            };
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                resp_json.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&resp_json).await;
                            break;
                        }
                    }
                }
            }
        });

        let enroll = NodeEnrollment {
            base_url: base_url.clone(),
            enrolled_origin: base_url.clone(),
            cluster: "default".into(),
            node_id: "node-1".into(),
            tenant: "u1000".into(),
            enrollment_id: "enr-1".into(),
            ns: "node.enr-1".into(),
            instance_id: "inst-1".into(),
            host_proof: "proof-1".into(),
            token: "parent-node-tok".into(),
            scope: RemoteScope::node_ceiling("node-1"),
            lease_seconds: 90,
            expires: credential_time() + 3600,
        };
        let spec: os_task_sdk::TaskSpec = serde_json::from_value(serde_json::json!({
            "workload_id": "wl-ttl",
            "image_ref": "oci:team/app:v1",
            "entrypoint": "/app",
            "output_repo": "team/out"
        }))
        .unwrap();
        let client = NativeServiceAuthClient::new(&base_url);
        let target_exp = credential_time() + 180;

        // 1. Server honors requested_expires -> derivation succeeds with exact server_expires.
        let ok = client
            .derive_attempt_storage_cred(&enroll, "wl-ttl", 1, &spec, false, 180, Some(target_exp))
            .await
            .unwrap();
        assert_eq!(ok.server_expires, target_exp);
        assert_eq!(ok.cred.expires, target_exp);

        // 2. Server ignores requested_expires and returns longer expiry -> fails closed & revokes!
        exceed_flag.store(true, Ordering::SeqCst);
        let err = client
            .derive_attempt_storage_cred(&enroll, "wl-ttl", 2, &spec, false, 180, Some(target_exp))
            .await
            .unwrap_err();
        assert!(err.contains("expiry"), "unexpected error: {err}");

        srv.await.unwrap();
        let reqs = recorded.lock().unwrap();
        assert_eq!(reqs.len(), 3);
        match &reqs[0] {
            AuthRequest::DeriveServiceCred(d) => {
                assert_eq!(d.requested_expires, Some(target_exp));
            }
            other => panic!("expected DeriveServiceCred, got {other:?}"),
        }
        assert!(matches!(reqs[2], AuthRequest::RevokeTokens(_)));
    }

    #[tokio::test]
    async fn loopback_https_os_strict_service_auth_and_watch_wss_succeed() {
        use crate::seat_server::{WS_HDR_LINE_MAX, read_bounded_line, ws_accept_key, ws_read_event, ws_write_frame};
        use crate::tls::test_certs::loopback_ml_dsa_87_bundle;
        use crate::tls::{os_strict_server_config, os_strict_tls_config};
        use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let bundle = loopback_ml_dsa_87_bundle();
        let srv_cfg =
            os_strict_server_config(bundle.leaf_chain.clone(), bundle.clone_key()).unwrap();
        let cli_cfg = os_strict_tls_config(bundle.root_store()).unwrap();
        let acceptor = TlsAcceptor::from(srv_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_url = format!("https://127.0.0.1:{port}");

        let srv = tokio::spawn(async move {
            // 1. Handle POST /api/service-auth (RevokeTokens)
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut reader = BufReader::new(&mut tls);
            let _req_line = read_bounded_line(&mut reader, WS_HDR_LINE_MAX)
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
            reader.read_exact(&mut body).await.unwrap();
            let req: AuthRequest = serde_json::from_slice(&body).unwrap();
            assert!(matches!(req, AuthRequest::RevokeTokens(_)));
            let reply = serde_json::to_vec(&AuthResponse::Revoked { count: 1 }).unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.write_all(&reply).await.unwrap();
            tls.flush().await.unwrap();
            let _ = tls.shutdown().await;

            // 2. Handle GET /api/cluster/watch over wss://
            let (sock2, _) = listener.accept().await.unwrap();
            let tls2 = acceptor.accept(sock2).await.unwrap();
            let (r, mut w) = tokio::io::split(tls2);
            let mut ws_reader = BufReader::new(r);
            let mut ws_key = String::new();
            loop {
                let line = read_bounded_line(&mut ws_reader, WS_HDR_LINE_MAX)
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
            let _hello = ws_read_event(&mut ws_reader, true, &mut frag).await.unwrap();
            let welcome = serde_json::to_string(&WatchServerFrame::Welcome {
                boundary: abi::contract::Boundary::ClusterState,
                version: CLUSTER_STATE_PROTOCOL,
                cluster: "default".into(),
                tenant: "u1000".into(),
                revision: 1,
                compacted_floor: 0,
            })
            .unwrap();
            ws_write_frame(&mut w, 0x1, welcome.as_bytes(), false)
                .await
                .unwrap();
            let _ = ws_read_event(&mut ws_reader, true, &mut frag).await;
            let _ = w.shutdown().await;
        });

        let enroll = NodeEnrollment {
            base_url: base_url.clone(),
            enrolled_origin: base_url.clone(),
            cluster: "default".into(),
            node_id: "node-1".into(),
            tenant: "u1000".into(),
            enrollment_id: "enr-1".into(),
            ns: "node.enr-1".into(),
            instance_id: "inst-1".into(),
            host_proof: "proof-1".into(),
            token: "parent-node-tok".into(),
            scope: RemoteScope::node_ceiling("node-1"),
            lease_seconds: 90,
            expires: credential_time() + 3600,
        };
        let auth = NativeServiceAuthClient::new(&base_url).with_tls_config(Arc::clone(&cli_cfg));
        let revoked = auth
            .revoke_tokens(&enroll, vec!["tok-1".into()])
            .await
            .expect("https os_strict revoke_tokens");
        assert_eq!(revoked, 1);

        let cluster = HttpClusterClient::from_enrollment(&enroll)
            .unwrap()
            .with_tls_config(Arc::clone(&cli_cfg));
        let mut ws = cluster
            .connect_watch(&[])
            .await
            .expect("wss os_strict connect_watch");
        ws.close().await;

        // Smoke-check builders on OCI and volume transports compile & set tls_config.
        let oci = NativeOciTransport::new(&base_url, "tok", "inst")
            .with_tls_config(Arc::clone(&cli_cfg));
        let vol = NativeVolumeTransport::new(&base_url, "tok", "inst").with_tls_config(cli_cfg);
        assert!(auth.http.require_loopback_cleartext);
        assert!(cluster.http.require_loopback_cleartext);
        assert!(oci.http.require_loopback_cleartext);
        assert!(vol.http.require_loopback_cleartext);
        assert!(!is_loopback_host("localhost.."));
        assert!(!is_loopback_host("[::1"));
        assert!(!is_loopback_host("::ffff:10.0.0.1"));
        assert!(is_loopback_host("localhost."));
        assert!(is_loopback_host("[::ffff:127.0.0.1]"));

        srv.await.unwrap();
    }
}
