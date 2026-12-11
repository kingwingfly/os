#![forbid(unsafe_code)]
//! Native Remote Varlink bridge over Wave F `os_strict` pure-PQC TLS 1.3
//! (`MLKEM1024` + `TLS13_AES_256_GCM_SHA384` + `ML_DSA_87` ONLY — zero TLS 1.2)
//! with RFC 9964 `ML-DSA-87` Service Account JWT verification and Cloud IAM org RBAC
//! (`os_varlink::authz::authorize_remote`) (Phase 6 #137).

use crate::kernel_rpc::{KernelClient, KernelCmd};
use crate::tls::{
    MAX_CA_PEM_BYTES, os_strict_server_config, os_strict_tls_config, os_strict_tls_config_from_pem,
    parse_server_name,
};
use abi::Errno;
use os_cloud_iam::iam::{
    CustomRoleRecord, IamBindingRecord, IamDenyPolicyRecord, TagBindingRecord,
    valid_resource_id_for_org,
};
use os_varlink::authz::{
    RemoteAuthContext, SaKeyEntry, VerifiedRemotePrincipal, authorize_remote,
};
use os_varlink::dispatch::{ServiceMeta, VarlinkService};
use os_varlink::framing::{
    FrameError, MAX_BEARER_JWT_BYTES, MAX_VARLINK_FRAME_BYTES, REMOTE_AUTH_PARAM_KEY,
    RemoteAuthEnvelope, VarlinkCall, VarlinkError, VarlinkResponse, attach_remote_auth,
    decode_call_frame, decode_response_frame, encode_frame, extract_and_strip_remote_auth,
    split_qualified_method,
};
use os_varlink::idl::{
    ALL_SYSTEMD_INTERFACES, ORG_VARLINK_SERVICE_INTERFACE, valid_interface_name,
    validated_socket_path_for_interface,
};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use zeroize::Zeroizing;

/// Maximum permitted size of a private-key PEM file read from disk (`1 MiB`).
pub const MAX_KEY_PEM_BYTES: usize = 1024 * 1024;
/// Maximum permitted size of a Varlink IAM JSON config file read from disk (`4 MiB`).
pub const MAX_IAM_CONFIG_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum concurrent TLS 1.3 connections accepted by [`NativeVarlinkTlsServer`].
pub const DEFAULT_MAX_VARLINK_CONNECTIONS: usize = 256;
/// Default per-frame read/write timeout on TLS 1.3 and local Unix socket forwarding.
pub const DEFAULT_VARLINK_IO_TIMEOUT: Duration = Duration::from_secs(30);

fn default_policy_epoch() -> u64 {
    1
}

fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Organization-scoped Cloud IAM policy and Service Account `ML-DSA-87` key registry used by
/// [`NativeVarlinkTlsServer`] to authenticate and authorize remote Varlink calls.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarlinkIamConfig {
    /// Required JWT `aud` claim value (fail-closed if empty).
    pub expected_audience: String,
    /// Optional required JWT `iss` claim; when `None`, enforces self-signed `iss == sub`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_issuer: Option<String>,
    /// Canonical IAM resource ID (`org:<slug>`, `ns:<slug>:<ns>`, or `sr:<slug>:<ns>:<sr>`).
    pub resource_id: String,
    /// Owning organization ID of this host (`org:<slug>`).
    pub host_org_id: String,
    /// Optional host identity enforced against `_auth.target_host` and JWT `varlink_targets.hosts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    /// Optional IAM `resource_kind` override passed into `evaluate_iam`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_kind: Option<String>,
    /// Organization IAM policy epoch.
    #[serde(default = "default_policy_epoch")]
    pub policy_epoch: u64,
    /// Registered Service Account `ML-DSA-87` public keys keyed by JWS `kid`.
    #[serde(default)]
    pub sa_keys: BTreeMap<String, SaKeyEntry>,
    /// Organization IAM allow bindings.
    #[serde(default)]
    pub bindings: Vec<IamBindingRecord>,
    /// Organization IAM explicit deny policies (always override allow).
    #[serde(default)]
    pub deny_policies: Vec<IamDenyPolicyRecord>,
    /// Organization custom IAM roles.
    #[serde(default)]
    pub custom_roles: Vec<CustomRoleRecord>,
    /// Organization governed tag bindings.
    #[serde(default)]
    pub tag_bindings: Vec<TagBindingRecord>,
}

impl VarlinkIamConfig {
    /// Validate structural and org-scoping invariants of this IAM config fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        if self.expected_audience.trim().is_empty() {
            return Err("varlink IAM config requires non-empty expected_audience".into());
        }
        let Some(slug) = self.host_org_id.strip_prefix("org:") else {
            return Err(format!(
                "varlink IAM config host_org_id '{}' must start with 'org:'",
                self.host_org_id
            ));
        };
        if !valid_resource_id_for_org(slug, &self.host_org_id) {
            return Err(format!(
                "varlink IAM config invalid host_org_id '{}'",
                self.host_org_id
            ));
        }
        if !valid_resource_id_for_org(slug, &self.resource_id) {
            return Err(format!(
                "varlink IAM config resource_id '{}' does not belong to '{}'",
                self.resource_id, self.host_org_id
            ));
        }
        for (kid, entry) in &self.sa_keys {
            if kid != &entry.kid {
                return Err(format!(
                    "varlink IAM config sa_keys map key '{kid}' mismatches entry.kid '{}'",
                    entry.kid
                ));
            }
        }
        Ok(())
    }

    /// Load and validate a [`VarlinkIamConfig`] JSON file from disk (regular file, `O_NOFOLLOW`,
    /// bounded `<= 4 MiB`).
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let bytes = read_regular_file_bounded(path, MAX_IAM_CONFIG_BYTES, "varlink IAM config")?;
        let cfg: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("parse varlink IAM config {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }
}

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {label} {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {label} {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} {} must be a regular file", path.display()));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity((meta.len() as usize).min(max_bytes)));
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    if buf.is_empty() {
        return Err(format!("{label} {} is empty", path.display()));
    }
    Ok(buf)
}

/// Parse one or more PEM-encoded X.509 certificates into a DER chain (fail-closed if empty or
/// malformed).
pub fn load_cert_chain_from_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    if pem.is_empty() || pem.len() > MAX_CA_PEM_BYTES {
        return Err("invalid certificate chain PEM size".into());
    }
    let mut chain = Vec::new();
    for item in CertificateDer::pem_slice_iter(pem) {
        let cert = item.map_err(|e| format!("malformed certificate PEM: {e}"))?;
        chain.push(cert);
    }
    if chain.is_empty() {
        return Err("certificate PEM contains zero CERTIFICATE blocks".into());
    }
    Ok(chain)
}

/// Parse a PEM-encoded PKCS#8 / private key into a [`PrivateKeyDer<'static>`].
pub fn load_private_key_from_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, String> {
    if pem.is_empty() || pem.len() > MAX_KEY_PEM_BYTES {
        return Err("invalid private key PEM size".into());
    }
    PrivateKeyDer::from_pem_slice(pem).map_err(|e| format!("malformed private key PEM: {e}"))
}

/// Load a Wave F `os_strict` pure-PQC TLS 1.3 [`ServerConfig`] (`MLKEM1024` +
/// `TLS13_AES_256_GCM_SHA384` + `ML_DSA_87` ONLY) from PEM files on disk.
pub fn load_os_strict_server_config_from_files(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>, String> {
    let cert_pem = read_regular_file_bounded(cert_path, MAX_CA_PEM_BYTES, "varlink TLS cert")?;
    let key_pem = read_regular_file_bounded(key_path, MAX_KEY_PEM_BYTES, "varlink TLS key")?;
    let cert_chain = load_cert_chain_from_pem(&cert_pem)?;
    let key_der = load_private_key_from_pem(&key_pem)?;
    os_strict_server_config(cert_chain, key_der)
}

/// Pluggable async handler callback invoked ONLY AFTER `os_varlink::authz::authorize_remote`
/// succeeds and `_auth` has been stripped from `call.parameters`.
pub type AsyncVarlinkHandler = Arc<
    dyn Fn(
            VarlinkCall,
            VerifiedRemotePrincipal,
        ) -> Pin<Box<dyn Future<Output = VarlinkResponse> + Send>>
        + Send
        + Sync,
>;

/// Authorized dispatch / forwarding target for [`NativeVarlinkTlsServer`].
#[derive(Clone)]
pub enum VarlinkBridgeTarget {
    /// Pluggable in-process [`VarlinkService`] dispatcher.
    Service(Arc<VarlinkService>),
    /// Pluggable async handler invoked with the stripped [`VarlinkCall`] and
    /// [`VerifiedRemotePrincipal`].
    Handler(AsyncVarlinkHandler),
    /// Forward authorized calls to the guest OS's local `/run/systemd/<iface>` Unix socket inside
    /// `KernelActor` via [`KernelClient`].
    GuestKernel {
        kernel: KernelClient,
        service_meta: ServiceMeta,
    },
    /// Forward authorized calls to host-filesystem Unix domain sockets `<socket_dir>/<iface>` via
    /// [`tokio::net::UnixStream`].
    HostUnixDir {
        socket_dir: PathBuf,
        service_meta: ServiceMeta,
    },
}

/// Configuration for starting a [`NativeVarlinkTlsServer`].
pub struct NativeVarlinkTlsServerConfig {
    pub listen_addr: SocketAddr,
    pub tls_server_config: Arc<ServerConfig>,
    pub iam_config: Arc<VarlinkIamConfig>,
    pub target: VarlinkBridgeTarget,
    pub max_connections: usize,
    pub io_timeout: Duration,
    /// Optional deterministic clock override returning UNIX seconds (defaults to wall clock).
    pub now_sec_override: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
}

impl NativeVarlinkTlsServerConfig {
    /// Construct a server config backed by `os_strict_server_config(cert_chain, key)` with safe
    /// defaults (`max_connections = 256`, `io_timeout = 30s`).
    pub fn os_strict(
        listen_addr: SocketAddr,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        iam_config: VarlinkIamConfig,
        target: VarlinkBridgeTarget,
    ) -> Result<Self, String> {
        iam_config.validate()?;
        let tls_server_config = os_strict_server_config(cert_chain, key)?;
        Ok(Self {
            listen_addr,
            tls_server_config,
            iam_config: Arc::new(iam_config),
            target,
            max_connections: DEFAULT_MAX_VARLINK_CONNECTIONS,
            io_timeout: DEFAULT_VARLINK_IO_TIMEOUT,
            now_sec_override: None,
        })
    }
}

/// Live Remote Varlink over Wave F `os_strict` TLS 1.3 server handle.
pub struct NativeVarlinkTlsServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl NativeVarlinkTlsServer {
    /// Bind TCP `cfg.listen_addr` and start serving bounded NUL-delimited Varlink calls over
    /// `tokio_rustls::TlsAcceptor` (`os_strict` pure-PQC TLS 1.3).
    pub async fn start(cfg: NativeVarlinkTlsServerConfig) -> Result<Self, String> {
        cfg.iam_config.validate()?;
        let listener = TcpListener::bind(cfg.listen_addr)
            .await
            .map_err(|e| format!("bind varlink TLS listener {}: {e}", cfg.listen_addr))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| format!("varlink TLS local_addr: {e}"))?;

        let acceptor = TlsAcceptor::from(Arc::clone(&cfg.tls_server_config));
        let iam_config = Arc::clone(&cfg.iam_config);
        let target = cfg.target;
        let max_conns = cfg.max_connections.max(1);
        let io_timeout = cfg.io_timeout;
        let now_sec_override = cfg.now_sec_override;
        let sem = Arc::new(Semaphore::new(max_conns));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let acceptor = acceptor.clone();
                        let iam_config = Arc::clone(&iam_config);
                        let target = target.clone();
                        let now_fn = now_sec_override.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _ = handle_tls_connection(
                                stream,
                                acceptor,
                                iam_config,
                                target,
                                io_timeout,
                                now_fn,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Return the actual bound socket address (useful when binding `:0` in tests).
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signal the accept loop to stop immediately without waiting.
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Stop the accept loop and await its clean termination.
    pub async fn shutdown(mut self) {
        self.stop();
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for NativeVarlinkTlsServer {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_tls_connection(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    iam_config: Arc<VarlinkIamConfig>,
    target: VarlinkBridgeTarget,
    io_timeout: Duration,
    now_sec_override: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
) -> Result<(), String> {
    let tls_stream = tokio::time::timeout(io_timeout, acceptor.accept(tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    // Defense-in-depth check that TLS 1.3 was negotiated (already guaranteed by os_strict).
    if tls_stream.get_ref().1.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("non-TLS-1.3 connection rejected".into());
    }

    let (read_half, mut write_half) = tokio::io::split(tls_stream);
    let mut reader = BufReader::with_capacity(16 * 1024, read_half);

    loop {
        let frame_opt = match tokio::time::timeout(
            io_timeout,
            read_nul_frame_buffered(&mut reader, MAX_VARLINK_FRAME_BYTES),
        )
        .await
        {
            Ok(Ok(opt)) => opt,
            Ok(Err(e)) => {
                let resp = VarlinkResponse::Error(VarlinkError::invalid_parameter(format!(
                    "frame: {e}"
                )));
                if let Ok(encoded) = resp.encode_frame() {
                    let _ = write_half.write_all(&encoded).await;
                    let _ = write_half.flush().await;
                }
                break;
            }
            Err(_) => break,
        };

        let Some(frame) = frame_opt else {
            // Clean EOF between frames.
            break;
        };

        let mut call = match decode_call_frame(&frame) {
            Ok(c) => c,
            Err(e) => {
                let resp = VarlinkResponse::Error(VarlinkError::invalid_parameter(format!(
                    "call: {e}"
                )));
                write_varlink_response(&mut write_half, &resp, io_timeout).await?;
                continue;
            }
        };

        let is_oneway = call.oneway;
        let now_sec = now_sec_override
            .as_ref()
            .map(|f| (f)())
            .unwrap_or_else(unix_now_sec);
        let resp =
            process_remote_varlink_call(&mut call, &iam_config, &target, now_sec, io_timeout).await;
        if !is_oneway {
            write_varlink_response(&mut write_half, &resp, io_timeout).await?;
        }
    }

    let _ = write_half.shutdown().await;
    Ok(())
}

async fn write_varlink_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &VarlinkResponse,
    io_timeout: Duration,
) -> Result<(), String> {
    let encoded = resp
        .encode_frame()
        .map_err(|e| format!("encode Varlink response frame: {e}"))?;
    tokio::time::timeout(io_timeout, async {
        writer.write_all(&encoded).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| "write Varlink response timed out".to_string())?
    .map_err(|e| format!("write Varlink response: {e}"))
}

async fn process_remote_varlink_call(
    call: &mut VarlinkCall,
    iam_config: &VarlinkIamConfig,
    target: &VarlinkBridgeTarget,
    now_sec: u64,
    io_timeout: Duration,
) -> VarlinkResponse {
    if let Err(err) = call.validate() {
        return VarlinkResponse::Error(err);
    }
    let auth_envelope = match extract_and_strip_remote_auth(call) {
        Ok(Some(env)) => env,
        Ok(None) => {
            return VarlinkResponse::Error(VarlinkError::permission_denied(
                "missing _auth RemoteAuthEnvelope on remote Varlink call",
            ));
        }
        Err(err) => return VarlinkResponse::Error(err),
    };

    // Evaluate `authorize_remote` strictly synchronously before any `.await` so the non-`Sync`
    // `&dyn SaKeyLookup` inside `RemoteAuthContext` never crosses a Future suspend point.
    let auth_outcome: Result<Option<VerifiedRemotePrincipal>, VarlinkResponse> = {
        let ctx = RemoteAuthContext {
            envelope: &auth_envelope,
            expected_audience: &iam_config.expected_audience,
            expected_issuer: iam_config.expected_issuer.as_deref(),
            resource_id: &iam_config.resource_id,
            host_org_id: &iam_config.host_org_id,
            host_id: iam_config.host_id.as_deref(),
            resource_kind: iam_config.resource_kind.as_deref(),
            now_sec,
            policy_epoch: iam_config.policy_epoch,
            key_lookup: &iam_config.sa_keys,
            bindings: &iam_config.bindings,
            deny_policies: &iam_config.deny_policies,
            custom_roles: &iam_config.custom_roles,
            tag_bindings: &iam_config.tag_bindings,
        };
        match target {
            VarlinkBridgeTarget::Service(svc) => Err(svc.dispatch_remote(&ctx, call).into()),
            _ => match authorize_remote(&ctx, &call.method, &call.parameters) {
                Ok(principal) => Ok(Some(principal)),
                Err(err) => Err(VarlinkResponse::Error(err)),
            },
        }
    };

    let principal = match auth_outcome {
        Err(resp) => return resp,
        Ok(Some(p)) => p,
        Ok(None) => {
            return VarlinkResponse::Error(VarlinkError::permission_denied(
                "remote authorization missing principal",
            ));
        }
    };

    match target {
        VarlinkBridgeTarget::Service(_) => {
            unreachable!("Service target already dispatched synchronously above")
        }
        VarlinkBridgeTarget::Handler(handler) => handler(call.clone(), principal).await,
        VarlinkBridgeTarget::GuestKernel {
            kernel,
            service_meta,
        } => forward_to_guest_kernel_socket(kernel, service_meta, call, io_timeout).await,
        VarlinkBridgeTarget::HostUnixDir {
            socket_dir,
            service_meta,
        } => forward_to_host_unix_socket(socket_dir, service_meta, call, io_timeout).await,
    }
}

fn builtin_introspection_service(meta: &ServiceMeta) -> VarlinkService {
    let mut svc = VarlinkService::new(meta.clone());
    svc.register_all_systemd_interfaces();
    svc
}

fn is_allowed_introspection_interface(iface: &str) -> bool {
    iface == ORG_VARLINK_SERVICE_INTERFACE || ALL_SYSTEMD_INTERFACES.contains(&iface)
}

/// Resolve the target Varlink socket interface name for a forwarded call.
///
/// - For `org.varlink.service.GetInfo`: routes to `io.systemd.Manager` (whose metadata is merged
///   with the aggregated list of `org.varlink.service` + all 8 `io.systemd.*` interfaces).
/// - For `org.varlink.service.GetInterfaceDescription({ interface })`: validates `interface`
///   against `org.varlink.service` + [`ALL_SYSTEMD_INTERFACES`], returning
///   `org.varlink.service.InterfaceNotFound` on unknown interfaces and routing to
///   `io.systemd.Manager` for `org.varlink.service` or `<interface>` for each `io.systemd.*`.
/// - For any other `org.varlink.service.*` method: returns `org.varlink.service.MethodNotFound`.
/// - For all other interfaces: validates the reverse-domain interface name and routes to `<iface>`.
fn resolve_forward_socket_interface<'a>(
    iface: &'a str,
    method: &str,
    params: &'a Value,
) -> Result<&'a str, VarlinkError> {
    if iface == ORG_VARLINK_SERVICE_INTERFACE {
        match method {
            "GetInfo" => Ok("io.systemd.Manager"),
            "GetInterfaceDescription" => {
                let Some(requested) = params
                    .get("interface")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(VarlinkError::invalid_parameter("interface"));
                };
                if !is_allowed_introspection_interface(requested) {
                    return Err(VarlinkError::interface_not_found(requested));
                }
                if requested == ORG_VARLINK_SERVICE_INTERFACE {
                    Ok("io.systemd.Manager")
                } else {
                    Ok(requested)
                }
            }
            _ => Err(VarlinkError::method_not_found(format!(
                "{ORG_VARLINK_SERVICE_INTERFACE}.{method}"
            ))),
        }
    } else if valid_interface_name(iface) {
        Ok(iface)
    } else {
        Err(VarlinkError::interface_not_found(iface))
    }
}

/// Merge `vendor`/`product`/`version`/`url` from a `GetInfo` reply (falling back to
/// `service_meta`) and ensure the returned `interfaces` array lists `org.varlink.service` plus
/// all 8 canonical `io.systemd.*` interfaces.
fn aggregate_get_info_response(
    resp: VarlinkResponse,
    service_meta: &ServiceMeta,
) -> VarlinkResponse {
    let VarlinkResponse::Reply(reply) = resp else {
        return resp;
    };
    let field_or = |key: &str, fallback: &str| -> String {
        reply
            .parameters
            .get(key)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback)
            .to_owned()
    };
    let mut interfaces = BTreeSet::new();
    interfaces.insert(ORG_VARLINK_SERVICE_INTERFACE.to_owned());
    for &iface in ALL_SYSTEMD_INTERFACES {
        interfaces.insert(iface.to_owned());
    }
    if let Some(arr) = reply.parameters.get("interfaces").and_then(Value::as_array) {
        for item in arr {
            if let Some(name) = item.as_str()
                && !name.is_empty()
                && valid_interface_name(name)
            {
                interfaces.insert(name.to_owned());
            }
        }
    }
    VarlinkResponse::Reply(os_varlink::VarlinkReply::ok(serde_json::json!({
        "vendor": field_or("vendor", &service_meta.vendor),
        "product": field_or("product", &service_meta.product),
        "version": field_or("version", &service_meta.version),
        "url": field_or("url", &service_meta.url),
        "interfaces": interfaces.into_iter().collect::<Vec<_>>(),
    })))
}

async fn forward_to_guest_kernel_socket(
    kernel: &KernelClient,
    service_meta: &ServiceMeta,
    call: &VarlinkCall,
    io_timeout: Duration,
) -> VarlinkResponse {
    let Some((iface, method)) = split_qualified_method(&call.method) else {
        return VarlinkResponse::Error(VarlinkError::invalid_parameter("method"));
    };

    let target_iface = match resolve_forward_socket_interface(iface, method, &call.parameters) {
        Ok(i) => i,
        Err(err) => return VarlinkResponse::Error(err),
    };
    let sock_path = match validated_socket_path_for_interface(target_iface) {
        Ok(p) => p,
        Err(_) => return VarlinkResponse::Error(VarlinkError::interface_not_found(target_iface)),
    };

    match roundtrip_guest_unix_socket(kernel, &sock_path, call, io_timeout).await {
        Ok(resp) => {
            if !call.oneway && iface == ORG_VARLINK_SERVICE_INTERFACE && method == "GetInfo" {
                aggregate_get_info_response(resp, service_meta)
            } else {
                resp
            }
        }
        Err(Errno::ENOENT | Errno::ECONNREFUSED) if iface == ORG_VARLINK_SERVICE_INTERFACE => {
            // Serve canonical built-in introspection metadata if the target Varlink socket is
            // not yet listening.
            let svc = builtin_introspection_service(service_meta);
            let root = abi::socket::PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            };
            svc.dispatch_local(root, call, |_| None).into()
        }
        Err(errno) => VarlinkResponse::Error(VarlinkError::systemd_error(
            format!("{errno:?}"),
            format!("forward to guest Varlink socket '{sock_path}' failed: {errno:?}"),
        )),
    }
}

async fn roundtrip_guest_unix_socket(
    kernel: &KernelClient,
    sock_path: &str,
    call: &VarlinkCall,
    io_timeout: Duration,
) -> Result<VarlinkResponse, Errno> {
    let wire = encode_frame(call).map_err(|_| Errno::EINVAL)?;
    let sock_id = kernel
        .call_async(|reply| KernelCmd::SockCreate {
            pid: 1,
            sock_type: abi::socket::SOCK_STREAM,
            nonblock: true,
            reply,
        })
        .await?;

    let deadline = Instant::now() + io_timeout;
    let res = async {
        kernel
            .call_async(|reply| KernelCmd::SockConnect {
                pid: 1,
                sock_id,
                path: sock_path.to_owned(),
                reply,
            })
            .await?;

        let mut sent = 0usize;
        while sent < wire.len() {
            if Instant::now() >= deadline {
                return Err(Errno::ETIMEDOUT);
            }
            match kernel
                .call_async(|reply| KernelCmd::SockSendMsg {
                    pid: 1,
                    sock_id,
                    data: wire[sent..].to_vec(),
                    fds: Vec::new(),
                    addr: None,
                    flags: 0,
                    reply,
                })
                .await
            {
                Ok(n) if n > 0 => sent += n,
                Ok(_) => return Err(Errno::EPIPE),
                Err(Errno::EAGAIN) => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(e) => return Err(e),
            }
        }

        if call.oneway {
            return Ok(VarlinkResponse::Reply(os_varlink::VarlinkReply::ok(
                serde_json::json!({}),
            )));
        }

        let mut frame = Vec::new();
        loop {
            if Instant::now() >= deadline {
                return Err(Errno::ETIMEDOUT);
            }
            let remaining = MAX_VARLINK_FRAME_BYTES.saturating_sub(frame.len());
            if remaining == 0 {
                return Err(Errno::EMSGSIZE);
            }
            match kernel
                .call_async(|reply| KernelCmd::SockRecvMsg {
                    pid: 1,
                    sock_id,
                    max_bytes: remaining.min(16 * 1024),
                    max_fds: 0,
                    flags: 0,
                    reply,
                })
                .await
            {
                Ok(recv) => {
                    if recv.data.is_empty() {
                        return Err(Errno::ECONNRESET);
                    }
                    if let Some(pos) = recv.data.iter().position(|&b| b == 0) {
                        frame.extend_from_slice(&recv.data[..=pos]);
                        return decode_response_frame(&frame).map_err(|_| Errno::EIO);
                    }
                    frame.extend_from_slice(&recv.data);
                }
                Err(Errno::EAGAIN) => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
    .await;

    let _ = kernel
        .call_async(|reply| KernelCmd::SockClose {
            pid: 1,
            sock_id,
            reply,
        })
        .await;
    res
}

async fn forward_to_host_unix_socket(
    socket_dir: &Path,
    service_meta: &ServiceMeta,
    call: &VarlinkCall,
    io_timeout: Duration,
) -> VarlinkResponse {
    let Some((iface, method)) = split_qualified_method(&call.method) else {
        return VarlinkResponse::Error(VarlinkError::invalid_parameter("method"));
    };
    let target_iface = match resolve_forward_socket_interface(iface, method, &call.parameters) {
        Ok(i) => i,
        Err(err) => return VarlinkResponse::Error(err),
    };
    if validated_socket_path_for_interface(target_iface).is_err() {
        return VarlinkResponse::Error(VarlinkError::interface_not_found(target_iface));
    }

    let sock_path = socket_dir.join(target_iface);

    let stream = match tokio::time::timeout(io_timeout, UnixStream::connect(&sock_path)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e))
            if iface == ORG_VARLINK_SERVICE_INTERFACE
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) =>
        {
            let svc = builtin_introspection_service(service_meta);
            let root = abi::socket::PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            };
            return svc.dispatch_local(root, call, |_| None).into();
        }
        Ok(Err(e)) => {
            return VarlinkResponse::Error(VarlinkError::systemd_error(
                "ECONNREFUSED",
                format!("connect host Varlink socket {}: {e}", sock_path.display()),
            ));
        }
        Err(_) => {
            return VarlinkResponse::Error(VarlinkError::systemd_error(
                "ETIMEDOUT",
                format!("connect host Varlink socket {} timed out", sock_path.display()),
            ));
        }
    };

    let resp = exchange_on_host_unix_stream(stream, &sock_path, call, io_timeout).await;
    if !call.oneway && iface == ORG_VARLINK_SERVICE_INTERFACE && method == "GetInfo" {
        aggregate_get_info_response(resp, service_meta)
    } else {
        resp
    }
}

async fn exchange_on_host_unix_stream(
    stream: UnixStream,
    sock_path: &Path,
    call: &VarlinkCall,
    io_timeout: Duration,
) -> VarlinkResponse {
    let wire = match encode_frame(call) {
        Ok(w) => w,
        Err(e) => return VarlinkResponse::Error(VarlinkError::invalid_parameter(e.to_string())),
    };

    let (read_half, mut write_half) = tokio::io::split(stream);
    match tokio::time::timeout(io_timeout, async {
        write_half.write_all(&wire).await?;
        write_half.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(io_err)) => {
            let code = match io_err.kind() {
                std::io::ErrorKind::BrokenPipe => "EPIPE",
                std::io::ErrorKind::ConnectionReset => "ECONNRESET",
                _ => "EIO",
            };
            return VarlinkResponse::Error(VarlinkError::systemd_error(
                code,
                format!(
                    "write to host Varlink socket {}: {io_err}",
                    sock_path.display()
                ),
            ));
        }
        Err(elapsed) => {
            return VarlinkResponse::Error(VarlinkError::systemd_error(
                "ETIMEDOUT",
                format!(
                    "write to host Varlink socket {} timed out: {elapsed}",
                    sock_path.display()
                ),
            ));
        }
    }
    if call.oneway {
        return VarlinkResponse::Reply(os_varlink::VarlinkReply::ok(serde_json::json!({})));
    }

    let mut reader = BufReader::with_capacity(16 * 1024, read_half);
    match tokio::time::timeout(
        io_timeout,
        read_nul_frame_buffered(&mut reader, MAX_VARLINK_FRAME_BYTES),
    )
    .await
    {
        Ok(Ok(Some(frame))) => match decode_response_frame(&frame) {
            Ok(resp) => resp,
            Err(e) => VarlinkResponse::Error(VarlinkError::systemd_error(
                "EPROTO",
                format!("invalid Varlink response from {}: {e}", sock_path.display()),
            )),
        },
        Ok(Ok(None)) => VarlinkResponse::Error(VarlinkError::systemd_error(
            "ECONNRESET",
            format!("EOF from host Varlink socket {}", sock_path.display()),
        )),
        Ok(Err(e)) => VarlinkResponse::Error(VarlinkError::systemd_error(
            "EIO",
            format!("read from host Varlink socket {}: {e}", sock_path.display()),
        )),
        Err(_) => VarlinkResponse::Error(VarlinkError::systemd_error(
            "ETIMEDOUT",
            format!("read from host Varlink socket {} timed out", sock_path.display()),
        )),
    }
}

/// Read one bounded NUL-delimited (`\0`) Varlink frame from an async buffered reader.
///
/// Returns `Ok(None)` on clean EOF before any bytes of a new frame arrive.
pub async fn read_nul_frame_buffered<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::UnexpectedEof)
            };
        }
        if let Some(pos) = buf.iter().position(|&b| b == 0) {
            let take = pos + 1;
            if out.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Err(FrameError::FrameTooLarge { max: max_bytes });
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            if out.len() <= 1 {
                return Err(FrameError::EmptyFrame);
            }
            return Ok(Some(out));
        }
        let chunk_len = buf.len();
        if out.len().saturating_add(chunk_len) >= max_bytes {
            reader.consume(chunk_len);
            return Err(FrameError::FrameTooLarge { max: max_bytes });
        }
        out.extend_from_slice(buf);
        reader.consume(chunk_len);
    }
}

/// Client for Remote Varlink over Wave F `os_strict` pure-PQC TLS 1.3 (`MLKEM1024` +
/// `TLS13_AES_256_GCM_SHA384` + `ML_DSA_87`).
#[derive(Clone)]
pub struct NativeVarlinkTlsClient {
    addr: SocketAddr,
    server_name: ServerName<'static>,
    tls_config: Arc<ClientConfig>,
    io_timeout: Duration,
}

impl NativeVarlinkTlsClient {
    /// Construct a client with an explicit [`ClientConfig`] (typically built via
    /// [`crate::tls::os_strict_tls_config`] or [`crate::tls::os_strict_tls_config_from_pem`]).
    pub fn new(
        addr: SocketAddr,
        server_name: &str,
        tls_config: Arc<ClientConfig>,
    ) -> Result<Self, String> {
        let server_name = parse_server_name(server_name)?;
        Ok(Self {
            addr,
            server_name,
            tls_config,
            io_timeout: DEFAULT_VARLINK_IO_TIMEOUT,
        })
    }

    /// Construct a client using Wave F [`os_strict_tls_config`] and an explicit trusted
    /// [`RootCertStore`].
    pub fn from_root_store(
        addr: SocketAddr,
        server_name: &str,
        roots: RootCertStore,
    ) -> Result<Self, String> {
        let tls_config = os_strict_tls_config(roots)?;
        Self::new(addr, server_name, tls_config)
    }

    /// Construct a client using Wave F [`os_strict_tls_config_from_pem`] and PEM root CA bytes.
    pub fn from_ca_pem(
        addr: SocketAddr,
        server_name: &str,
        ca_pem: &[u8],
    ) -> Result<Self, String> {
        let tls_config = os_strict_tls_config_from_pem(ca_pem)?;
        Self::new(addr, server_name, tls_config)
    }

    /// Override the per-call connect/read/write timeout.
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self
    }

    /// Open a persistent `os_strict` TLS 1.3 Varlink session supporting multiple sequential calls.
    pub async fn connect_session(&self) -> Result<NativeVarlinkTlsSession, String> {
        let tcp = tokio::time::timeout(self.io_timeout, TcpStream::connect(self.addr))
            .await
            .map_err(|_| format!("connect to {} timed out", self.addr))?
            .map_err(|e| format!("connect to {}: {e}", self.addr))?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tls = tokio::time::timeout(
            self.io_timeout,
            connector.connect(self.server_name.clone(), tcp),
        )
        .await
        .map_err(|_| "TLS 1.3 handshake timed out".to_string())?
        .map_err(|e| format!("TLS 1.3 handshake failed: {e}"))?;

        let negotiated_version = tls.get_ref().1.protocol_version();
        let negotiated_cipher = tls
            .get_ref()
            .1
            .negotiated_cipher_suite()
            .map(|c| c.suite());
        let negotiated_kx = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());

        let (read_half, write_half) = tokio::io::split(tls);
        Ok(NativeVarlinkTlsSession {
            reader: BufReader::with_capacity(16 * 1024, read_half),
            writer: write_half,
            io_timeout: self.io_timeout,
            negotiated_version,
            negotiated_cipher,
            negotiated_kx,
        })
    }

    /// Send a single NUL-delimited Varlink call carrying `auth` over a fresh `os_strict` TLS 1.3
    /// connection and parse the returned [`VarlinkResponse`].
    pub async fn call(
        &self,
        method: impl Into<String>,
        parameters: Value,
        auth: RemoteAuthEnvelope,
    ) -> Result<VarlinkResponse, String> {
        let call = VarlinkCall::new(method, parameters);
        self.call_with_auth(call, auth).await
    }

    /// Attach `auth` into `call.parameters["_auth"]`, send over `os_strict` TLS 1.3, and parse the
    /// returned [`VarlinkResponse`].
    pub async fn call_with_auth(
        &self,
        mut call: VarlinkCall,
        auth: RemoteAuthEnvelope,
    ) -> Result<VarlinkResponse, String> {
        attach_remote_auth(&mut call, auth).map_err(|e| format!("attach _auth: {e}"))?;
        self.call_raw(&call).await
    }

    /// Send an already-constructed [`VarlinkCall`] as-is over `os_strict` TLS 1.3 (useful for
    /// negative testing missing/malformed `_auth`).
    pub async fn call_raw(&self, call: &VarlinkCall) -> Result<VarlinkResponse, String> {
        let mut session = self.connect_session().await?;
        let resp = session.call_raw(call).await?;
        let _ = session.close().await;
        Ok(resp)
    }
}

/// Active `os_strict` TLS 1.3 client session supporting sequential NUL-delimited Varlink calls.
pub struct NativeVarlinkTlsSession {
    reader: BufReader<tokio::io::ReadHalf<tokio_rustls::client::TlsStream<TcpStream>>>,
    writer: tokio::io::WriteHalf<tokio_rustls::client::TlsStream<TcpStream>>,
    io_timeout: Duration,
    negotiated_version: Option<ProtocolVersion>,
    negotiated_cipher: Option<rustls::CipherSuite>,
    negotiated_kx: Option<rustls::NamedGroup>,
}

impl NativeVarlinkTlsSession {
    pub const fn negotiated_protocol_version(&self) -> Option<ProtocolVersion> {
        self.negotiated_version
    }

    pub const fn negotiated_cipher_suite(&self) -> Option<rustls::CipherSuite> {
        self.negotiated_cipher
    }

    pub const fn negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup> {
        self.negotiated_kx
    }

    /// Send a Varlink call with `auth` over this live TLS 1.3 session and parse the response.
    pub async fn call(
        &mut self,
        method: impl Into<String>,
        parameters: Value,
        auth: RemoteAuthEnvelope,
    ) -> Result<VarlinkResponse, String> {
        let mut call = VarlinkCall::new(method, parameters);
        attach_remote_auth(&mut call, auth).map_err(|e| format!("attach _auth: {e}"))?;
        self.call_raw(&call).await
    }

    /// Send an already-constructed [`VarlinkCall`] over this live TLS 1.3 session and parse the
    /// response.
    pub async fn call_raw(&mut self, call: &VarlinkCall) -> Result<VarlinkResponse, String> {
        let wire = encode_frame(call).map_err(|e| format!("encode Varlink call frame: {e}"))?;
        tokio::time::timeout(self.io_timeout, async {
            self.writer.write_all(&wire).await?;
            self.writer.flush().await
        })
        .await
        .map_err(|_| "write Varlink call timed out".to_string())?
        .map_err(|e| format!("write Varlink call: {e}"))?;

        let frame = tokio::time::timeout(
            self.io_timeout,
            read_nul_frame_buffered(&mut self.reader, MAX_VARLINK_FRAME_BYTES),
        )
        .await
        .map_err(|_| "read Varlink response timed out".to_string())?
        .map_err(|e| format!("read Varlink response frame: {e}"))?
        .ok_or_else(|| "unexpected EOF reading Varlink response".to_string())?;

        decode_response_frame(&frame).map_err(|e| format!("decode Varlink response: {e}"))
    }

    /// Cleanly close the TLS 1.3 session.
    pub async fn close(mut self) -> Result<(), String> {
        self.writer
            .shutdown()
            .await
            .map_err(|e| format!("shutdown TLS stream: {e}"))
    }
}

/// Parsed CLI options for `os-native varlink-call` over Wave F `os_strict` pure-PQC TLS 1.3
/// (`MLKEM1024 + TLS13_AES_256_GCM_SHA384 + ML_DSA_87`).
#[derive(Clone, PartialEq)]
pub struct VarlinkCallCliOptions {
    pub addr: String,
    pub ca_cert_path: PathBuf,
    pub server_name: Option<String>,
    pub bearer_jwt: String,
    pub org_id: String,
    pub target_host: Option<String>,
    pub method: String,
    pub parameters: Value,
    pub io_timeout: Duration,
    pub compact_json: bool,
}

impl std::fmt::Debug for VarlinkCallCliOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VarlinkCallCliOptions")
            .field("addr", &self.addr)
            .field("ca_cert_path", &self.ca_cert_path)
            .field("server_name", &self.server_name)
            .field("bearer_jwt", &"<redacted>")
            .field("org_id", &self.org_id)
            .field("target_host", &self.target_host)
            .field("method", &self.method)
            .field("parameters", &self.parameters)
            .field("io_timeout", &self.io_timeout)
            .field("compact_json", &self.compact_json)
            .finish()
    }
}

/// Result of executing `os-native varlink-call` over Wave F `os_strict` pure-PQC TLS 1.3.
#[derive(Clone, Debug)]
pub struct VarlinkCallCliResult {
    pub response: VarlinkResponse,
    pub negotiated_version: Option<ProtocolVersion>,
    pub negotiated_cipher: Option<rustls::CipherSuite>,
    pub negotiated_kx: Option<rustls::NamedGroup>,
}

fn split_varlink_addr(raw: &str) -> Result<(String, u16, Option<SocketAddr>), String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("tls://").unwrap_or(trimmed);
    if stripped.is_empty()
        || stripped
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!("invalid --addr '{raw}'"));
    }
    if let Ok(sock) = stripped.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(format!("invalid --addr '{raw}': port must be non-zero"));
        }
        return Ok((sock.ip().to_string(), sock.port(), Some(sock)));
    }
    let (host_part, port_part) = stripped
        .rsplit_once(':')
        .ok_or_else(|| format!("invalid --addr '{raw}' (expected <host:port>)"))?;
    let port = port_part
        .parse::<u16>()
        .map_err(|_| format!("invalid port in --addr '{raw}'"))?;
    if port == 0 {
        return Err(format!("invalid --addr '{raw}': port must be non-zero"));
    }
    let host = if host_part.starts_with('[') || host_part.ends_with(']') {
        host_part
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| format!("malformed IPv6 host in --addr '{raw}'"))?
    } else {
        host_part
    };
    if host.is_empty() {
        return Err(format!("missing host in --addr '{raw}'"));
    }
    Ok((host.to_owned(), port, None))
}

fn take_cli_flag_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline_val: Option<&str>,
) -> Result<String, String> {
    if let Some(v) = inline_val {
        return Ok(v.to_owned());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

/// Parse CLI arguments for `os-native varlink-call`:
///
/// `--addr <host:port> --ca-cert <pem> [--server-name <name>] --bearer-jwt <jwt>
/// --org-id <org:slug> [--target-host <host>] <INTERFACE.METHOD> [PARAMETERS_JSON]`
pub fn parse_varlink_call_cli_args(args: &[String]) -> Result<VarlinkCallCliOptions, String> {
    let mut addr: Option<String> = None;
    let mut ca_cert_path: Option<PathBuf> = None;
    let mut server_name: Option<String> = None;
    let mut bearer_jwt: Option<String> = None;
    let mut bearer_jwt_file: Option<PathBuf> = None;
    let mut org_id: Option<String> = None;
    let mut target_host: Option<String> = None;
    let mut io_timeout = DEFAULT_VARLINK_IO_TIMEOUT;
    let mut compact_json = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0usize;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = &args[i];
        if after_double_dash {
            positionals.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !arg.starts_with('-') {
            positionals.push(arg.clone());
            i += 1;
            continue;
        }

        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (arg.as_str(), None),
        };
        match flag {
            "--addr" => {
                addr = Some(take_cli_flag_value(args, &mut i, "--addr", inline_val)?);
            }
            "--ca-cert" => {
                ca_cert_path = Some(PathBuf::from(take_cli_flag_value(
                    args,
                    &mut i,
                    "--ca-cert",
                    inline_val,
                )?));
            }
            "--server-name" => {
                server_name = Some(take_cli_flag_value(
                    args,
                    &mut i,
                    "--server-name",
                    inline_val,
                )?);
            }
            "--bearer-jwt" => {
                bearer_jwt = Some(take_cli_flag_value(
                    args,
                    &mut i,
                    "--bearer-jwt",
                    inline_val,
                )?);
            }
            "--bearer-jwt-file" => {
                bearer_jwt_file = Some(PathBuf::from(take_cli_flag_value(
                    args,
                    &mut i,
                    "--bearer-jwt-file",
                    inline_val,
                )?));
            }
            "--org-id" => {
                org_id = Some(take_cli_flag_value(args, &mut i, "--org-id", inline_val)?);
            }
            "--target-host" => {
                target_host = Some(take_cli_flag_value(
                    args,
                    &mut i,
                    "--target-host",
                    inline_val,
                )?);
            }
            "--timeout" => {
                let raw = take_cli_flag_value(args, &mut i, "--timeout", inline_val)?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout '{raw}'"))?;
                if secs == 0 {
                    return Err("invalid --timeout '0' (must be >= 1 second)".into());
                }
                io_timeout = Duration::from_secs(secs);
            }
            "--compact" | "--short" => {
                if inline_val.is_some() {
                    return Err(format!("flag {flag} does not accept a value"));
                }
                compact_json = true;
            }
            other => return Err(format!("unknown flag for varlink-call: {other}")),
        }
        i += 1;
    }

    let addr = addr.ok_or("missing required --addr <host:port>")?;
    let (default_host, _port, _parsed_sock) = split_varlink_addr(&addr)?;
    let effective_sni = server_name.as_deref().unwrap_or(&default_host);
    parse_server_name(effective_sni)?;

    let ca_cert_path = ca_cert_path.ok_or("missing required --ca-cert <pem>")?;
    if ca_cert_path.as_os_str().is_empty() {
        return Err("invalid empty --ca-cert path".into());
    }

    let bearer_jwt = match (bearer_jwt, bearer_jwt_file) {
        (Some(_), Some(_)) => {
            return Err("cannot specify both --bearer-jwt and --bearer-jwt-file".into());
        }
        (Some(raw), None) => raw.trim().to_owned(),
        (None, Some(path)) => {
            let bytes = read_regular_file_bounded(&path, MAX_BEARER_JWT_BYTES, "bearer JWT")?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| format!("bearer JWT file {} is not valid UTF-8", path.display()))?;
            text.trim().to_owned()
        }
        (None, None) => return Err("missing required --bearer-jwt <jwt>".into()),
    };
    if bearer_jwt.is_empty()
        || bearer_jwt.len() > MAX_BEARER_JWT_BYTES
        || bearer_jwt.bytes().any(|b| b.is_ascii_control())
    {
        return Err("invalid --bearer-jwt (must be non-empty, <= 16 KiB, no control chars)".into());
    }

    let org_id = org_id
        .ok_or("missing required --org-id <org:slug>")?
        .trim()
        .to_owned();
    let Some(slug) = org_id.strip_prefix("org:") else {
        return Err(format!(
            "invalid --org-id '{org_id}' (expected 'org:<slug>')"
        ));
    };
    if !valid_resource_id_for_org(slug, &org_id) {
        return Err(format!("invalid --org-id '{org_id}'"));
    }

    let target_host = match target_host {
        Some(raw) => {
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_control()) {
                return Err(format!("invalid --target-host '{raw}'"));
            }
            Some(trimmed)
        }
        None => None,
    };

    if positionals.is_empty() {
        return Err("missing required <INTERFACE.METHOD> positional argument".into());
    }
    if positionals.len() > 2 {
        return Err(format!(
            "unexpected extra positional argument for varlink-call: '{}'",
            positionals[2]
        ));
    }
    let method = positionals[0].clone();
    if split_qualified_method(&method).is_none() {
        return Err(format!(
            "invalid <INTERFACE.METHOD> '{method}' (expected <interface>.<Method>)"
        ));
    }

    let parameters = match positionals.get(1) {
        Some(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .map_err(|e| format!("invalid PARAMETERS_JSON: {e}"))?;
            let Some(obj) = parsed.as_object() else {
                return Err("PARAMETERS_JSON must be a JSON object".into());
            };
            if obj.contains_key(REMOTE_AUTH_PARAM_KEY) {
                return Err(
                    "PARAMETERS_JSON must not contain reserved '_auth' key; pass --bearer-jwt / --org-id / --target-host"
                        .into(),
                );
            }
            parsed
        }
        None => serde_json::json!({}),
    };

    Ok(VarlinkCallCliOptions {
        addr,
        ca_cert_path,
        server_name,
        bearer_jwt,
        org_id,
        target_host,
        method,
        parameters,
        io_timeout,
        compact_json,
    })
}

/// Execute a parsed `os-native varlink-call` invocation directly through [`NativeVarlinkTlsClient`]
/// over Wave F **`os_strict` pure-PQC TLS 1.3** (`MLKEM1024 + TLS13_AES_256_GCM_SHA384 + ML_DSA_87`).
pub async fn execute_varlink_call(
    opts: &VarlinkCallCliOptions,
) -> Result<VarlinkCallCliResult, String> {
    let (host, port, direct_sock) = split_varlink_addr(&opts.addr)?;
    let sock_addr = match direct_sock {
        Some(sa) => sa,
        None => {
            let mut addrs = tokio::time::timeout(
                opts.io_timeout,
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .map_err(|_| format!("resolve '{}' timed out", opts.addr))?
            .map_err(|e| format!("resolve '{}': {e}", opts.addr))?;
            addrs
                .next()
                .ok_or_else(|| format!("resolve '{}': zero addresses returned", opts.addr))?
        }
    };

    let server_name = opts.server_name.as_deref().unwrap_or(&host);
    let ca_pem =
        read_regular_file_bounded(&opts.ca_cert_path, MAX_CA_PEM_BYTES, "varlink CA cert")?;
    let client = NativeVarlinkTlsClient::from_ca_pem(sock_addr, server_name, &ca_pem)?
        .with_timeout(opts.io_timeout);

    let mut session = client.connect_session().await?;
    let negotiated_version = session.negotiated_protocol_version();
    let negotiated_cipher = session.negotiated_cipher_suite();
    let negotiated_kx = session.negotiated_key_exchange_group();

    let auth = RemoteAuthEnvelope {
        bearer_jwt: opts.bearer_jwt.clone(),
        org_id: Some(opts.org_id.clone()),
        target_host: opts.target_host.clone(),
    };
    let response = session
        .call(opts.method.clone(), opts.parameters.clone(), auth)
        .await?;
    let _ = session.close().await;

    Ok(VarlinkCallCliResult {
        response,
        negotiated_version,
        negotiated_cipher,
        negotiated_kx,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::test_certs::{
        encode_cert_pem, generate_ecdsa_p384_bundle, loopback_ml_dsa_87_bundle,
    };
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
    use ml_dsa::Keypair;
    use os_cloud_iam::iam::{
        IamDenyRule, PERM_VARLINK_BOOT_FACTORY_RESET, ROLE_OWNER, ROLE_SYSROOT_READER,
    };
    use os_cloud_iam::identity::{JWT_ALG_ML_DSA_87, ML_DSA_87_PUBLIC_KEY_LEN};
    use os_varlink::authz::ML_DSA_87_SIGNATURE_LEN;
    use os_varlink::framing::{ERR_PERMISSION_DENIED, REMOTE_AUTH_PARAM_KEY, VarlinkReply};
    use rustls::crypto::{CryptoProvider, aws_lc_rs};
    use rustls::{CipherSuite, NamedGroup};
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixListener;

    struct TestSaKeypair {
        seed: [u8; 32],
        entry: SaKeyEntry,
    }

    impl TestSaKeypair {
        fn from_seed(seed_byte: u8, org_slug: &str, sa_slug: &str, kid: &str) -> Self {
            let seed = [seed_byte; 32];
            let dsa_seed = ml_dsa::Seed::from(seed);
            let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
            let pk_bytes = sk.verifying_key().encode();
            assert_eq!(pk_bytes.len(), ML_DSA_87_PUBLIC_KEY_LEN);
            let pub_b64 = URL_SAFE_NO_PAD.encode(pk_bytes.as_slice());

            let entry = SaKeyEntry {
                kid: kid.to_owned(),
                sa_id: format!("sa:{org_slug}:{sa_slug}"),
                sa_email: format!("{sa_slug}@{org_slug}.sa.os"),
                principal: format!("serviceAccount:{org_slug}:{sa_slug}"),
                org_id: format!("org:{org_slug}"),
                ml_dsa_87_pub_b64: pub_b64,
                extra_principals: Vec::new(),
                revoked: false,
                expires_at: None,
                sa_disabled: false,
            };
            Self { seed, entry }
        }

        fn sign_jwt(&self, claims: &Value) -> String {
            let header = json!({
                "alg": JWT_ALG_ML_DSA_87,
                "typ": "JWT",
                "kid": self.entry.kid,
            });
            let hdr_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let pay_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
            let signing_input = format!("{hdr_b64}.{pay_b64}");

            let dsa_seed = ml_dsa::Seed::from(self.seed);
            let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&dsa_seed);
            let sig = sk
                .expanded_key()
                .sign_deterministic(signing_input.as_bytes(), b"")
                .expect("deterministic ML-DSA-87 JWS signature");
            let sig_bytes = sig.encode();
            assert_eq!(sig_bytes.len(), ML_DSA_87_SIGNATURE_LEN);
            let sig_b64 = URL_SAFE_NO_PAD.encode(sig_bytes.as_slice());
            format!("{signing_input}.{sig_b64}")
        }
    }

    fn sa_claims(sa: &TestSaKeypair, now: u64, aud: &str) -> Value {
        json!({
            "iss": sa.entry.sa_email,
            "sub": sa.entry.sa_email,
            "aud": aud,
            "org_id": sa.entry.org_id,
            "iat": now.saturating_sub(10),
            "nbf": now.saturating_sub(10),
            "exp": now + 300,
            "jti": format!("jti-{}", sa.entry.kid),
        })
    }

    fn allow_binding(org_slug: &str, principal: &str, role: &str) -> IamBindingRecord {
        IamBindingRecord {
            id: format!("bind-{role}-{principal}"),
            org_id: format!("org:{org_slug}"),
            resource_id: format!("org:{org_slug}"),
            role: role.to_owned(),
            principal: principal.to_owned(),
            condition: None,
            synthetic: false,
            created_by: 1,
            created_at: 1_700_000_000,
        }
    }

    fn build_mock_varlink_service() -> Arc<VarlinkService> {
        let mut svc = VarlinkService::new(ServiceMeta::new(
            "os-native",
            "os-varlink-tls-bridge",
            "0.6.0",
            "https://os.local/varlink",
        ));
        svc.register_all_systemd_interfaces();
        svc.register_method_handler("io.systemd.Boot.GetStatus", |_method, params, _caller| {
            // Handlers must NEVER see `_auth` metadata!
            assert!(params.get(REMOTE_AUTH_PARAM_KEY).is_none());
            Ok(VarlinkReply::ok(json!({
                "active_entry": "os-v6",
                "soft_reboot_count": 0,
                "factory_reset_pending": false,
                "entries": []
            })))
        });
        svc.register_method_handler("io.systemd.Boot.FactoryReset", |_method, params, _caller| {
            assert!(params.get(REMOTE_AUTH_PARAM_KEY).is_none());
            Ok(VarlinkReply::ok(json!({
                "reset_armed": true,
                "wiped_volumes": ["var"]
            })))
        });
        svc.register_method_handler("io.systemd.Manager.StartUnit", |_method, params, _caller| {
            assert!(params.get(REMOTE_AUTH_PARAM_KEY).is_none());
            let unit = params["unit"].as_str().unwrap_or("");
            Ok(VarlinkReply::ok(json!({
                "unit": unit,
                "active_state": "active"
            })))
        });
        Arc::new(svc)
    }

    fn encode_pkcs8_pem(der: &[u8]) -> Vec<u8> {
        let b64 = B64.encode(der);
        let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END PRIVATE KEY-----\n");
        out.into_bytes()
    }

    #[tokio::test]
    async fn native_remote_varlink_over_os_strict_tls13_rbac_deny_cross_org_tamper_and_tls12_reject() {
        let now = 1_760_000_000u64;
        let aud = "varlink.os-native.test";

        let bundle = loopback_ml_dsa_87_bundle();
        let owner_sa = TestSaKeypair::from_seed(0x11, "acme", "owner", "kid-acme-owner");
        let viewer_sa = TestSaKeypair::from_seed(0x12, "acme", "viewer", "kid-acme-viewer");
        let other_org_sa = TestSaKeypair::from_seed(0x13, "othercorp", "admin", "kid-other-admin");

        let mut sa_keys = BTreeMap::new();
        sa_keys.insert(owner_sa.entry.kid.clone(), owner_sa.entry.clone());
        sa_keys.insert(viewer_sa.entry.kid.clone(), viewer_sa.entry.clone());
        sa_keys.insert(other_org_sa.entry.kid.clone(), other_org_sa.entry.clone());

        let bindings = vec![
            allow_binding("acme", &owner_sa.entry.principal, ROLE_OWNER),
            allow_binding("acme", &viewer_sa.entry.principal, ROLE_SYSROOT_READER),
        ];

        // Explicit IAM Deny blocking `varlink.boot.factory_reset` even for `ROLE_OWNER`!
        let deny_policies = vec![IamDenyPolicyRecord {
            id: "deny-remote-factory-reset".into(),
            org_id: "org:acme".into(),
            resource_id: "org:acme".into(),
            display_name: "Block remote FactoryReset".into(),
            rules: vec![IamDenyRule {
                denied_principals: vec![owner_sa.entry.principal.clone()],
                exception_principals: vec![],
                denied_permissions: vec![PERM_VARLINK_BOOT_FACTORY_RESET.to_owned()],
                condition: None,
            }],
            created_by: 1,
            created_at: 1_700_000_000,
        }];

        let iam_cfg = VarlinkIamConfig {
            expected_audience: aud.into(),
            expected_issuer: None,
            resource_id: "org:acme".into(),
            host_org_id: "org:acme".into(),
            host_id: Some("node-alpha".into()),
            resource_kind: None,
            policy_epoch: 1,
            sa_keys,
            bindings,
            deny_policies,
            custom_roles: Vec::new(),
            tag_bindings: Vec::new(),
        };

        let listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut srv_cfg = NativeVarlinkTlsServerConfig::os_strict(
            listen,
            bundle.leaf_chain.clone(),
            bundle.clone_key(),
            iam_cfg,
            VarlinkBridgeTarget::Service(build_mock_varlink_service()),
        )
        .expect("build os_strict varlink server config");
        srv_cfg.now_sec_override = Some(Arc::new(move || now));

        let server = NativeVarlinkTlsServer::start(srv_cfg)
            .await
            .expect("start NativeVarlinkTlsServer");
        let addr = server.local_addr();

        // Connect `NativeVarlinkTlsClient` over Wave F `os_strict` pure-PQC TLS 1.3!
        let client = NativeVarlinkTlsClient::from_ca_pem(addr, "localhost", &bundle.ca_cert_pem)
            .expect("build os_strict NativeVarlinkTlsClient");

        // Verify negotiated TLS 1.3 parameters: TLSv1_3 + TLS13_AES_256_GCM_SHA384 + MLKEM1024!
        let mut session = client.connect_session().await.expect("connect os_strict session");
        assert_eq!(
            session.negotiated_protocol_version(),
            Some(ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            session.negotiated_cipher_suite(),
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        assert_eq!(
            session.negotiated_key_exchange_group(),
            Some(NamedGroup::MLKEM1024)
        );

        let owner_jwt = owner_sa.sign_jwt(&sa_claims(&owner_sa, now, aud));
        let viewer_jwt = viewer_sa.sign_jwt(&sa_claims(&viewer_sa, now, aud));
        let other_org_jwt = other_org_sa.sign_jwt(&sa_claims(&other_org_sa, now, aud));

        let owner_auth = RemoteAuthEnvelope {
            bearer_jwt: owner_jwt.clone(),
            org_id: Some("org:acme".into()),
            target_host: Some("node-alpha".into()),
        };
        let viewer_auth = RemoteAuthEnvelope {
            bearer_jwt: viewer_jwt.clone(),
            org_id: Some("org:acme".into()),
            target_host: Some("node-alpha".into()),
        };

        // 1. Authorized `io.systemd.Boot.GetStatus` & `org.varlink.service.GetInfo` PASS for viewer!
        let boot_resp = session
            .call("io.systemd.Boot.GetStatus", json!({}), viewer_auth.clone())
            .await
            .expect("Boot.GetStatus roundtrip")
            .into_result()
            .expect("viewer must be allowed Boot.GetStatus");
        assert_eq!(boot_resp.parameters["active_entry"], "os-v6");

        let info_resp = session
            .call("org.varlink.service.GetInfo", json!({}), viewer_auth.clone())
            .await
            .expect("GetInfo roundtrip")
            .into_result()
            .expect("viewer must be allowed org.varlink.service.GetInfo");
        assert_eq!(info_resp.parameters["product"], "os-varlink-tls-bridge");
        let ifaces = info_resp.parameters["interfaces"].as_array().unwrap();
        assert!(ifaces.iter().any(|v| v == "io.systemd.Boot"));
        assert!(ifaces.iter().any(|v| v == "io.systemd.Manager"));

        // 2. Viewer SA JWT DENIED (`org.varlink.service.PermissionDenied`) on FactoryReset & StartUnit!
        let viewer_reset_err = session
            .call(
                "io.systemd.Boot.FactoryReset",
                json!({ "confirm": "FACTORY-RESET" }),
                viewer_auth.clone(),
            )
            .await
            .expect("FactoryReset frame")
            .into_result()
            .unwrap_err();
        assert_eq!(viewer_reset_err.error, ERR_PERMISSION_DENIED);

        let viewer_start_err = session
            .call(
                "io.systemd.Manager.StartUnit",
                json!({ "unit": "nginx.service" }),
                viewer_auth.clone(),
            )
            .await
            .expect("StartUnit frame")
            .into_result()
            .unwrap_err();
        assert_eq!(viewer_start_err.error, ERR_PERMISSION_DENIED);

        // 3. Owner SA ALLOWED on `io.systemd.Manager.StartUnit`, DENIED by explicit IAM Deny on
        //    `io.systemd.Boot.FactoryReset` (Explicit Deny overrides Allow)!
        let owner_start = session
            .call(
                "io.systemd.Manager.StartUnit",
                json!({ "unit": "nginx.service" }),
                owner_auth.clone(),
            )
            .await
            .expect("owner StartUnit frame")
            .into_result()
            .expect("owner must be allowed StartUnit");
        assert_eq!(owner_start.parameters["unit"], "nginx.service");
        assert_eq!(owner_start.parameters["active_state"], "active");

        let owner_denied_reset = session
            .call(
                "io.systemd.Boot.FactoryReset",
                json!({ "confirm": "FACTORY-RESET" }),
                owner_auth.clone(),
            )
            .await
            .expect("owner denied FactoryReset frame")
            .into_result()
            .unwrap_err();
        assert_eq!(owner_denied_reset.error, ERR_PERMISSION_DENIED);

        // 4. Cross-org SA JWT DENIED!
        let cross_org_auth = RemoteAuthEnvelope {
            bearer_jwt: other_org_jwt,
            org_id: Some("org:acme".into()),
            target_host: Some("node-alpha".into()),
        };
        let cross_org_err = session
            .call("io.systemd.Boot.GetStatus", json!({}), cross_org_auth)
            .await
            .expect("cross-org frame")
            .into_result()
            .unwrap_err();
        assert_eq!(cross_org_err.error, ERR_PERMISSION_DENIED);

        // 5. Tampered ML-DSA-87 signature DENIED!
        let mut tampered_jwt = owner_jwt.clone();
        let last = tampered_jwt.pop().unwrap();
        tampered_jwt.push(if last == 'A' { 'B' } else { 'A' });
        let tampered_auth = RemoteAuthEnvelope {
            bearer_jwt: tampered_jwt,
            org_id: Some("org:acme".into()),
            target_host: Some("node-alpha".into()),
        };
        let tampered_err = session
            .call("io.systemd.Boot.GetStatus", json!({}), tampered_auth)
            .await
            .expect("tampered sig frame")
            .into_result()
            .unwrap_err();
        assert_eq!(tampered_err.error, ERR_PERMISSION_DENIED);

        // 6. Missing `_auth` envelope DENIED fail-closed!
        let no_auth_err = session
            .call_raw(&VarlinkCall::empty("io.systemd.Boot.GetStatus"))
            .await
            .expect("no-auth frame")
            .into_result()
            .unwrap_err();
        assert_eq!(no_auth_err.error, ERR_PERMISSION_DENIED);

        let _ = session.close().await;

        // 7. Non-PQC (classical SECP384R1 / X25519) client MUST FAIL TLS handshake!
        {
            let base = aws_lc_rs::default_provider();
            let classical_provider = CryptoProvider {
                cipher_suites: vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384],
                kx_groups: vec![aws_lc_rs::kx_group::SECP384R1, aws_lc_rs::kx_group::X25519],
                signature_verification_algorithms: base.signature_verification_algorithms,
                secure_random: base.secure_random,
                key_provider: base.key_provider,
            };
            let classical_cfg = ClientConfig::builder_with_provider(Arc::new(classical_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(bundle.root_store())
                .with_no_client_auth();
            let classical_client =
                NativeVarlinkTlsClient::new(addr, "localhost", Arc::new(classical_cfg)).unwrap();
            assert!(
                classical_client.connect_session().await.is_err(),
                "non-PQC classical KX client MUST fail handshake against os_strict server"
            );
        }

        // 8. Wire-level TLS 1.2 ClientHello (RFC 5246, no TLS 1.3 supported_versions) MUST FAIL
        //    handshake with a fatal TLS Alert (protocol_version = 70 / 0x46) and closed stream!
        {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            let mut body = Vec::new();
            body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
            body.extend_from_slice(&[0x42u8; 32]); // client_random
            body.push(0x00); // session_id_len = 0
            body.extend_from_slice(&[0x00, 0x04, 0xc0, 0x2f, 0xc0, 0x30]); // TLS 1.2 ECDHE-GCM suites
            body.extend_from_slice(&[0x01, 0x00]); // compression: null
            body.extend_from_slice(&[0x00, 0x00]); // zero extensions (no TLS 1.3 supported_versions)

            let mut hs = Vec::with_capacity(4 + body.len());
            hs.push(0x01); // HandshakeType::ClientHello
            hs.push(((body.len() >> 16) & 0xff) as u8);
            hs.push(((body.len() >> 8) & 0xff) as u8);
            hs.push((body.len() & 0xff) as u8);
            hs.extend_from_slice(&body);

            let mut rec = Vec::with_capacity(5 + hs.len());
            rec.extend_from_slice(&[0x16, 0x03, 0x01]); // Handshake record, legacy TLS 1.0 header
            rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
            rec.extend_from_slice(&hs);

            tcp.write_all(&rec).await.unwrap();
            tcp.flush().await.unwrap();

            let mut resp_buf = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut resp_buf))
                .await
                .expect("TLS 1.2 alert read timeout")
                .expect("TLS 1.2 alert read");
            assert!(n >= 7, "expected fatal TLS alert record, got {n} bytes");
            assert_eq!(resp_buf[0], 0x15, "expected TLS Alert content type (0x15)");
            assert_eq!(resp_buf[5], 0x02, "expected fatal alert level (0x02)");
            assert!(
                matches!(resp_buf[6], 0x28 | 0x46),
                "expected fatal handshake_failure (40) or protocol_version (70) alert rejecting TLS 1.2, got {}",
                resp_buf[6]
            );
            // Server MUST close the stream after the fatal alert.
            let n2 = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut resp_buf))
                .await
                .expect("TLS 1.2 close read timeout")
                .expect("TLS 1.2 close read");
            assert_eq!(n2, 0, "server must close connection after rejecting TLS 1.2");
        }

        server.shutdown().await;
    }

    #[tokio::test]
    async fn native_remote_varlink_forwards_authorized_call_to_unix_socket_and_validates_pem_files() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-varlink-unix-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = 1_760_000_000u64;
        let aud = "varlink.unix.test";
        let bundle = loopback_ml_dsa_87_bundle();

        // Persist ML-DSA-87 cert/key PEM + IAM config JSON to disk and verify loaders!
        let cert_path = dir.join("server.crt");
        let key_path = dir.join("server.key");
        let iam_path = dir.join("iam.json");
        std::fs::write(&cert_path, encode_cert_pem(bundle.leaf_chain[0].as_ref())).unwrap();
        let PrivateKeyDer::Pkcs8(ref pkcs8) = bundle.leaf_key_der else {
            panic!("expected PKCS#8 leaf key");
        };
        std::fs::write(&key_path, encode_pkcs8_pem(pkcs8.secret_pkcs8_der())).unwrap();

        let server_tls = load_os_strict_server_config_from_files(&cert_path, &key_path)
            .expect("load ML-DSA-87 PEM files into os_strict ServerConfig");

        // Non-ML-DSA-87 (ECDSA-P384) server key MUST fail closed in `os_strict_server_config`!
        let ecdsa = generate_ecdsa_p384_bundle(
            &["localhost"],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        assert!(os_strict_server_config(ecdsa.leaf_chain.clone(), ecdsa.clone_key()).is_err());

        let sa = TestSaKeypair::from_seed(0x25, "acme", "ops", "kid-ops-unix");
        let mut sa_keys = BTreeMap::new();
        sa_keys.insert(sa.entry.kid.clone(), sa.entry.clone());
        let iam_cfg = VarlinkIamConfig {
            expected_audience: aud.into(),
            expected_issuer: None,
            resource_id: "org:acme".into(),
            host_org_id: "org:acme".into(),
            host_id: Some("node-unix".into()),
            resource_kind: None,
            policy_epoch: 1,
            sa_keys,
            bindings: vec![allow_binding("acme", &sa.entry.principal, ROLE_SYSROOT_READER)],
            deny_policies: Vec::new(),
            custom_roles: Vec::new(),
            tag_bindings: Vec::new(),
        };
        std::fs::write(&iam_path, serde_json::to_vec_pretty(&iam_cfg).unwrap()).unwrap();
        let loaded_iam = VarlinkIamConfig::load_from_path(&iam_path).expect("load IAM JSON");

        // Bind a real local Unix socket `<dir>/io.systemd.Boot` mocking `varlinkd`.
        let sock_path = dir.join("io.systemd.Boot");
        let unix_listener = UnixListener::bind(&sock_path).expect("bind mock unix socket");
        let unix_task = tokio::spawn(async move {
            let (stream, _) = unix_listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(stream);
            let mut br = BufReader::new(r);
            let frame = read_nul_frame_buffered(&mut br, MAX_VARLINK_FRAME_BYTES)
                .await
                .unwrap()
                .unwrap();
            let call = decode_call_frame(&frame).unwrap();
            // `_auth` MUST have been stripped before forwarding!
            assert_eq!(call.method, "io.systemd.Boot.GetStatus");
            assert!(
                call.parameters.get(REMOTE_AUTH_PARAM_KEY).is_none(),
                "_auth MUST be stripped before reaching local Unix socket"
            );
            let reply = VarlinkResponse::Reply(VarlinkReply::ok(json!({
                "active_entry": "forwarded-via-unix",
                "soft_reboot_count": 2
            })));
            w.write_all(&reply.encode_frame().unwrap()).await.unwrap();
            w.flush().await.unwrap();
        });

        let srv = NativeVarlinkTlsServer::start(NativeVarlinkTlsServerConfig {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls_server_config: server_tls,
            iam_config: Arc::new(loaded_iam),
            target: VarlinkBridgeTarget::HostUnixDir {
                socket_dir: dir.clone(),
                service_meta: ServiceMeta::default(),
            },
            max_connections: DEFAULT_MAX_VARLINK_CONNECTIONS,
            io_timeout: DEFAULT_VARLINK_IO_TIMEOUT,
            now_sec_override: Some(Arc::new(move || now)),
        })
        .await
        .expect("start HostUnixDir varlink TLS server");

        let client = NativeVarlinkTlsClient::from_root_store(
            srv.local_addr(),
            "localhost",
            bundle.root_store(),
        )
        .unwrap();
        let auth = RemoteAuthEnvelope {
            bearer_jwt: sa.sign_jwt(&sa_claims(&sa, now, aud)),
            org_id: Some("org:acme".into()),
            target_host: Some("node-unix".into()),
        };
        let reply = client
            .call("io.systemd.Boot.GetStatus", json!({}), auth)
            .await
            .expect("forwarded call")
            .into_result()
            .expect("authorized forwarded reply");
        assert_eq!(reply.parameters["active_entry"], "forwarded-via-unix");
        assert_eq!(reply.parameters["soft_reboot_count"], 2);

        unix_task.await.unwrap();
        srv.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn native_remote_varlink_host_unix_introspection_aggregates_all_systemd_interfaces_and_routes_descriptions()
    {
        use os_varlink::framing::{ERR_INTERFACE_NOT_FOUND, ERR_INVALID_PARAMETER};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "os-native-varlink-h3-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = 1_760_000_000u64;
        let aud = "varlink.h3.test";
        let bundle = loopback_ml_dsa_87_bundle();

        let sa = TestSaKeypair::from_seed(0x31, "acme", "viewer", "kid-h3-viewer");
        let mut sa_keys = BTreeMap::new();
        sa_keys.insert(sa.entry.kid.clone(), sa.entry.clone());
        let iam_cfg = VarlinkIamConfig {
            expected_audience: aud.into(),
            expected_issuer: None,
            resource_id: "org:acme".into(),
            host_org_id: "org:acme".into(),
            host_id: Some("node-h3".into()),
            resource_kind: None,
            policy_epoch: 1,
            sa_keys,
            bindings: vec![allow_binding("acme", &sa.entry.principal, ROLE_SYSROOT_READER)],
            deny_policies: Vec::new(),
            custom_roles: Vec::new(),
            tag_bindings: Vec::new(),
        };

        // Mock real `varlinkd` per-socket layout:
        // - `io.systemd.Manager` ONLY registers `org.varlink.service` + `io.systemd.Manager`
        //   (with custom vendor/product/version/url metadata).
        // - `io.systemd.Boot` ONLY registers `org.varlink.service` + `io.systemd.Boot`.
        let manager_hits = Arc::new(AtomicUsize::new(0));
        let boot_hits = Arc::new(AtomicUsize::new(0));

        let mgr_listener = UnixListener::bind(dir.join("io.systemd.Manager")).unwrap();
        let mgr_hits_cl = Arc::clone(&manager_hits);
        let mgr_task = tokio::spawn(async move {
            let mut svc = VarlinkService::new(ServiceMeta::new(
                "os-live-vendor",
                "os-live-varlinkd",
                "6.2.0",
                "https://live.os.local/varlink",
            ));
            svc.register_builtin_interface("io.systemd.Manager").unwrap();
            let root = abi::socket::PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            };
            // Expect 2 requests: GetInfo + GetInterfaceDescription("org.varlink.service")
            for _ in 0..2 {
                let (stream, _) = mgr_listener.accept().await.unwrap();
                mgr_hits_cl.fetch_add(1, Ordering::SeqCst);
                let (r, mut w) = tokio::io::split(stream);
                let mut br = BufReader::new(r);
                let frame = read_nul_frame_buffered(&mut br, MAX_VARLINK_FRAME_BYTES)
                    .await
                    .unwrap()
                    .unwrap();
                let call = decode_call_frame(&frame).unwrap();
                let resp: VarlinkResponse = svc.dispatch_local(root, &call, |_| None).into();
                w.write_all(&resp.encode_frame().unwrap()).await.unwrap();
                w.flush().await.unwrap();
            }
        });

        let boot_listener = UnixListener::bind(dir.join("io.systemd.Boot")).unwrap();
        let boot_hits_cl = Arc::clone(&boot_hits);
        let boot_task = tokio::spawn(async move {
            let mut svc = VarlinkService::new(ServiceMeta::default());
            svc.register_builtin_interface("io.systemd.Boot").unwrap();
            let root = abi::socket::PeerCred {
                pid: 1,
                uid: 0,
                gid: 0,
            };
            let (stream, _) = boot_listener.accept().await.unwrap();
            boot_hits_cl.fetch_add(1, Ordering::SeqCst);
            let (r, mut w) = tokio::io::split(stream);
            let mut br = BufReader::new(r);
            let frame = read_nul_frame_buffered(&mut br, MAX_VARLINK_FRAME_BYTES)
                .await
                .unwrap()
                .unwrap();
            let call = decode_call_frame(&frame).unwrap();
            assert_eq!(call.method, "org.varlink.service.GetInterfaceDescription");
            assert_eq!(call.parameters["interface"], "io.systemd.Boot");
            let resp: VarlinkResponse = svc.dispatch_local(root, &call, |_| None).into();
            w.write_all(&resp.encode_frame().unwrap()).await.unwrap();
            w.flush().await.unwrap();
        });

        let mut srv_cfg = NativeVarlinkTlsServerConfig::os_strict(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            bundle.leaf_chain.clone(),
            bundle.clone_key(),
            iam_cfg,
            VarlinkBridgeTarget::HostUnixDir {
                socket_dir: dir.clone(),
                service_meta: ServiceMeta::default(),
            },
        )
        .unwrap();
        srv_cfg.now_sec_override = Some(Arc::new(move || now));
        let srv = NativeVarlinkTlsServer::start(srv_cfg).await.unwrap();

        let client = NativeVarlinkTlsClient::from_ca_pem(
            srv.local_addr(),
            "localhost",
            &bundle.ca_cert_pem,
        )
        .unwrap();
        let auth = RemoteAuthEnvelope {
            bearer_jwt: sa.sign_jwt(&sa_claims(&sa, now, aud)),
            org_id: Some("org:acme".into()),
            target_host: Some("node-h3".into()),
        };

        // 1. Remote `org.varlink.service.GetInfo` merges live Manager metadata AND lists
        //    `org.varlink.service` + ALL 8 `io.systemd.*` interfaces!
        let info = client
            .call("org.varlink.service.GetInfo", json!({}), auth.clone())
            .await
            .unwrap()
            .into_result()
            .expect("remote GetInfo must succeed");
        assert_eq!(info.parameters["vendor"], "os-live-vendor");
        assert_eq!(info.parameters["product"], "os-live-varlinkd");
        assert_eq!(info.parameters["version"], "6.2.0");
        assert_eq!(info.parameters["url"], "https://live.os.local/varlink");
        let ifaces: Vec<&str> = info.parameters["interfaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(ifaces.contains(&ORG_VARLINK_SERVICE_INTERFACE));
        for &expected in ALL_SYSTEMD_INTERFACES {
            assert!(
                ifaces.contains(&expected),
                "aggregated GetInfo missing {expected}: {ifaces:?}"
            );
        }

        // 2. Remote `GetInterfaceDescription({ "interface": "io.systemd.Boot" })` routes directly
        //    to `<dir>/io.systemd.Boot` and succeeds!
        let boot_desc = client
            .call(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": "io.systemd.Boot" }),
                auth.clone(),
            )
            .await
            .unwrap()
            .into_result()
            .expect("GetInterfaceDescription(io.systemd.Boot) must succeed");
        assert!(
            boot_desc.parameters["description"]
                .as_str()
                .unwrap()
                .contains("interface io.systemd.Boot")
        );

        // 3. Remote `GetInterfaceDescription({ "interface": "org.varlink.service" })` routes to
        //    `<dir>/io.systemd.Manager` and succeeds!
        let svc_desc = client
            .call(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": "org.varlink.service" }),
                auth.clone(),
            )
            .await
            .unwrap()
            .into_result()
            .expect("GetInterfaceDescription(org.varlink.service) must succeed");
        assert!(
            svc_desc.parameters["description"]
                .as_str()
                .unwrap()
                .contains("interface org.varlink.service")
        );

        // 4. Built-in fallback still serves a valid `io.systemd.*` interface whose socket is not
        //    yet listening (`io.systemd.Repart`).
        let repart_desc = client
            .call(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": "io.systemd.Repart" }),
                auth.clone(),
            )
            .await
            .unwrap()
            .into_result()
            .expect("GetInterfaceDescription(io.systemd.Repart) fallback must succeed");
        assert!(
            repart_desc.parameters["description"]
                .as_str()
                .unwrap()
                .contains("interface io.systemd.Repart")
        );

        // 5. Unknown interface fails closed with `org.varlink.service.InterfaceNotFound`!
        let unknown_err = client
            .call(
                "org.varlink.service.GetInterfaceDescription",
                json!({ "interface": "com.evil.Unknown" }),
                auth.clone(),
            )
            .await
            .unwrap()
            .into_result()
            .unwrap_err();
        assert_eq!(unknown_err.error, ERR_INTERFACE_NOT_FOUND);

        // 6. Missing `interface` parameter fails closed with `org.varlink.service.InvalidParameter`!
        let missing_err = client
            .call(
                "org.varlink.service.GetInterfaceDescription",
                json!({}),
                auth,
            )
            .await
            .unwrap()
            .into_result()
            .unwrap_err();
        assert_eq!(missing_err.error, ERR_INVALID_PARAMETER);

        mgr_task.await.unwrap();
        boot_task.await.unwrap();
        assert_eq!(manager_hits.load(Ordering::SeqCst), 2);
        assert_eq!(boot_hits.load(Ordering::SeqCst), 1);

        srv.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn host_unix_oneway_write_on_closed_socket_returns_explicit_error() {
        use os_varlink::framing::ERR_SYSTEMD_ERROR;

        // 1. Deterministic closed peer socket (`UnixStream::pair()` with peer dropped) ->
        //    `oneway: true` call MUST return an explicit write error (`EPIPE`/`ECONNRESET`),
        //    NEVER a silent fake `Ok({})`!
        let (client_end, server_end) = UnixStream::pair().expect("create UnixStream pair");
        drop(server_end);

        let oneway_call = VarlinkCall {
            method: "io.systemd.Boot.GetStatus".to_owned(),
            parameters: json!({}),
            more: false,
            oneway: true,
            upgrade: false,
        };
        let resp = exchange_on_host_unix_stream(
            client_end,
            Path::new("/run/systemd/io.systemd.Boot"),
            &oneway_call,
            Duration::from_secs(5),
        )
        .await;
        let err = resp
            .into_result()
            .expect_err("closed-socket oneway write MUST return an explicit error");
        assert_eq!(err.error, ERR_SYSTEMD_ERROR);
        assert!(
            matches!(
                err.parameters["code"].as_str(),
                Some("EPIPE" | "ECONNRESET" | "EIO")
            ),
            "expected EPIPE/ECONNRESET/EIO error, got: {err:?}"
        );

        // 2. End-to-end `forward_to_host_unix_socket` against a listener that accepts and
        //    immediately closes the peer socket with a payload exceeding Unix socket send buffer.
        let dir = std::env::temp_dir().join(format!(
            "os-native-varlink-oneway-closed-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("io.systemd.Boot")).unwrap();
        let acceptor = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            drop(stream);
        });

        let large_oneway = VarlinkCall {
            method: "io.systemd.Boot.GetStatus".to_owned(),
            parameters: json!({ "pad": "x".repeat(2 * 1024 * 1024) }),
            more: false,
            oneway: true,
            upgrade: false,
        };
        let fwd_err = forward_to_host_unix_socket(
            &dir,
            &ServiceMeta::default(),
            &large_oneway,
            Duration::from_secs(5),
        )
        .await
        .into_result()
        .expect_err("forward_to_host_unix_socket oneway write to closed peer MUST return error");
        assert_eq!(fwd_err.error, ERR_SYSTEMD_ERROR);
        assert!(
            matches!(
                fwd_err.parameters["code"].as_str(),
                Some("EPIPE" | "ECONNRESET" | "EIO")
            ),
            "expected EPIPE/ECONNRESET/EIO from closed host unix socket, got: {fwd_err:?}"
        );

        acceptor.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn varlink_call_cli_parsing_and_live_os_strict_tls13_invocation() {
        let dir = std::env::temp_dir().join(format!(
            "os-native-varlink-call-cli-{}",
            crate::dev_backend::new_uuid_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = 1_760_000_000u64;
        let aud = "varlink.cli.test";
        let bundle = loopback_ml_dsa_87_bundle();
        let ca_path = dir.join("ca.pem");
        std::fs::write(&ca_path, &bundle.ca_cert_pem).unwrap();

        let owner_sa = TestSaKeypair::from_seed(0x41, "acme", "owner", "kid-cli-owner");
        let viewer_sa = TestSaKeypair::from_seed(0x42, "acme", "viewer", "kid-cli-viewer");
        let owner_jwt = owner_sa.sign_jwt(&sa_claims(&owner_sa, now, aud));
        let viewer_jwt = viewer_sa.sign_jwt(&sa_claims(&viewer_sa, now, aud));

        let mut sa_keys = BTreeMap::new();
        sa_keys.insert(owner_sa.entry.kid.clone(), owner_sa.entry.clone());
        sa_keys.insert(viewer_sa.entry.kid.clone(), viewer_sa.entry.clone());

        let iam_cfg = VarlinkIamConfig {
            expected_audience: aud.into(),
            expected_issuer: None,
            resource_id: "org:acme".into(),
            host_org_id: "org:acme".into(),
            host_id: Some("node-cli".into()),
            resource_kind: None,
            policy_epoch: 1,
            sa_keys,
            bindings: vec![
                allow_binding("acme", &owner_sa.entry.principal, ROLE_OWNER),
                allow_binding("acme", &viewer_sa.entry.principal, ROLE_SYSROOT_READER),
            ],
            deny_policies: Vec::new(),
            custom_roles: Vec::new(),
            tag_bindings: Vec::new(),
        };

        let mut srv_cfg = NativeVarlinkTlsServerConfig::os_strict(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            bundle.leaf_chain.clone(),
            bundle.clone_key(),
            iam_cfg,
            VarlinkBridgeTarget::Service(build_mock_varlink_service()),
        )
        .unwrap();
        srv_cfg.now_sec_override = Some(Arc::new(move || now));
        let srv = NativeVarlinkTlsServer::start(srv_cfg).await.unwrap();
        let addr_str = srv.local_addr().to_string();

        // 1. CLI argument parser validation (missing required flags, bad org-id, non-object JSON,
        //    reserved `_auth` in PARAMETERS_JSON, redacting JWT in Debug).
        let base_args = |extra: &[&str]| -> Vec<String> {
            extra.iter().map(|s| (*s).to_owned()).collect()
        };
        assert!(
            parse_varlink_call_cli_args(&base_args(&["io.systemd.Boot.GetStatus"]))
                .unwrap_err()
                .contains("--addr")
        );
        assert!(
            parse_varlink_call_cli_args(&base_args(&[
                "--addr",
                &addr_str,
                "io.systemd.Boot.GetStatus"
            ]))
            .unwrap_err()
            .contains("--ca-cert")
        );
        assert!(
            parse_varlink_call_cli_args(&base_args(&[
                "--addr",
                &addr_str,
                "--ca-cert",
                ca_path.to_str().unwrap(),
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "invalid-no-prefix",
                "io.systemd.Boot.GetStatus"
            ]))
            .unwrap_err()
            .contains("--org-id")
        );
        assert!(
            parse_varlink_call_cli_args(&base_args(&[
                "--addr",
                &addr_str,
                "--ca-cert",
                ca_path.to_str().unwrap(),
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "org:acme",
                "io.systemd.Boot.GetStatus",
                "[1,2,3]"
            ]))
            .unwrap_err()
            .contains("JSON object")
        );
        assert!(
            parse_varlink_call_cli_args(&base_args(&[
                "--addr",
                &addr_str,
                "--ca-cert",
                ca_path.to_str().unwrap(),
                "--bearer-jwt",
                &owner_jwt,
                "--org-id",
                "org:acme",
                "io.systemd.Boot.GetStatus",
                r#"{"_auth":{"bearer_jwt":"x"}}"#
            ]))
            .unwrap_err()
            .contains("_auth")
        );

        // 2. Live `os_strict` TLS 1.3 `varlink-call` invocation WITH explicit `--server-name`,
        //    `--target-host`, and `PARAMETERS_JSON`!
        let start_opts = parse_varlink_call_cli_args(&base_args(&[
            "--addr",
            &addr_str,
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--server-name",
            "localhost",
            "--bearer-jwt",
            &owner_jwt,
            "--org-id",
            "org:acme",
            "--target-host",
            "node-cli",
            "io.systemd.Manager.StartUnit",
            r#"{"unit":"nginx.service"}"#,
        ]))
        .expect("parse full varlink-call CLI args");
        assert!(
            !format!("{start_opts:?}").contains(&owner_jwt),
            "Debug formatting must redact bearer_jwt"
        );

        let start_res = execute_varlink_call(&start_opts)
            .await
            .expect("live os_strict TLS 1.3 varlink-call must succeed");
        assert_eq!(start_res.negotiated_version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(
            start_res.negotiated_cipher,
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        assert_eq!(start_res.negotiated_kx, Some(NamedGroup::MLKEM1024));
        let start_reply = start_res
            .response
            .into_result()
            .expect("owner StartUnit must succeed");
        assert_eq!(start_reply.parameters["unit"], "nginx.service");
        assert_eq!(start_reply.parameters["active_state"], "active");

        // 3. Live `os_strict` TLS 1.3 `varlink-call` WITHOUT `--server-name` (defaults to IP from
        //    `--addr`) and WITHOUT `PARAMETERS_JSON` (defaults to `{}`) + `--flag=value` syntax!
        let status_opts = parse_varlink_call_cli_args(&base_args(&[
            &format!("--addr=tls://{addr_str}"),
            &format!("--ca-cert={}", ca_path.display()),
            &format!("--bearer-jwt={viewer_jwt}"),
            "--org-id=org:acme",
            "--target-host=node-cli",
            "io.systemd.Boot.GetStatus",
        ]))
        .expect("parse varlink-call with default server-name and empty params");
        assert_eq!(status_opts.parameters, json!({}));
        let status_res = execute_varlink_call(&status_opts)
            .await
            .expect("live varlink-call with default IP server-name");
        assert_eq!(status_res.negotiated_kx, Some(NamedGroup::MLKEM1024));
        let status_reply = status_res
            .response
            .into_result()
            .expect("viewer Boot.GetStatus must succeed");
        assert_eq!(status_reply.parameters["active_entry"], "os-v6");

        // 4. Unauthorized viewer calling `io.systemd.Manager.StartUnit` fails with PermissionDenied!
        let denied_opts = parse_varlink_call_cli_args(&base_args(&[
            "--addr",
            &addr_str,
            "--ca-cert",
            ca_path.to_str().unwrap(),
            "--server-name",
            "localhost",
            "--bearer-jwt",
            &viewer_jwt,
            "--org-id",
            "org:acme",
            "--target-host",
            "node-cli",
            "io.systemd.Manager.StartUnit",
            r#"{"unit":"nginx.service"}"#,
        ]))
        .unwrap();
        let denied_err = execute_varlink_call(&denied_opts)
            .await
            .expect("varlink-call transport succeeds with Varlink error reply")
            .response
            .into_result()
            .unwrap_err();
        assert_eq!(denied_err.error, ERR_PERMISSION_DENIED);

        srv.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
