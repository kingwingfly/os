//! Bounded gRPC-over-HTTP/2 cleartext (h2c) server and client (`tonic` + `tonic-prost`)
//! over `0600` Unix domain sockets.

use crate::proto::*;
use crate::spec::*;
use bytes::{Buf, BufMut};
use futures_util::Stream;
use http::uri::PathAndQuery;
use hyper_util::rt::TokioIo;
use os_nbd::server::validate_safe_unix_socket_path;
pub use os_nbd::server::{OwnedUnixListener, SocketOwner, bind_unix_socket_0600};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::UnixStream;
use tokio::sync::watch;
use tonic::body::Body as TonicBody;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::server::{NamedService, UnaryService};
use tonic::transport::{Channel, Endpoint, Server, Uri};
use tonic::{Code, Request, Response, Status};
use tonic_prost::{ProstCodec, ProstDecoder, ProstEncoder};
use tower::Service;

const MAX_CONCURRENT_STREAMS: usize = 64;
const MAX_GRPC_ERROR_MSG_BYTES: usize = 4096;
const SERVER_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

fn truncate_grpc_error_message(msg: &str) -> &str {
    // Percent-encoding expands each byte at most 3x; cap raw UTF-8 bytes so encoded output <= 4096.
    let max_raw = MAX_GRPC_ERROR_MSG_BYTES / 3;
    if msg.len() <= max_raw {
        return msg;
    }
    let mut end = max_raw;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    &msg[..end]
}

fn csi_error_to_status(err: CsiError) -> Status {
    let code = Code::from_i32(err.code.as_u32() as i32);
    Status::new(code, truncate_grpc_error_message(&err.message))
}

fn status_to_csi_error(status: Status) -> CsiError {
    if status.code() == Code::OutOfRange && status.message().contains("length too large") {
        return CsiError::resource_exhausted(status.message());
    }
    let code = CsiStatusCode::from_u32(status.code() as u32);
    CsiError::new(code, status.message())
}

/// Wrapper around `tonic_prost::ProstCodec` that preserves CSI error-code parity:
/// - Malformed protobuf payloads return `INVALID_ARGUMENT` (instead of `tonic-prost`'s `INTERNAL`).
/// - Encoded payloads exceeding `MAX_GRPC_MESSAGE_BYTES` return `RESOURCE_EXHAUSTED`.
struct CsiProstCodec<T, U>(ProstCodec<T, U>);

impl<T, U> Default for CsiProstCodec<T, U> {
    fn default() -> Self {
        Self(ProstCodec::default())
    }
}

impl<T, U> Clone for CsiProstCodec<T, U> {
    fn clone(&self) -> Self {
        Self(ProstCodec::default())
    }
}

struct CsiProstEncoder<T>(ProstEncoder<T>);
struct CsiProstDecoder<U>(ProstDecoder<U>);

impl<T: prost::Message> Encoder for CsiProstEncoder<T> {
    type Item = T;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        if item.encoded_len() > MAX_GRPC_MESSAGE_BYTES {
            return Err(Status::resource_exhausted("gRPC message exceeds 4 MiB"));
        }
        self.0.encode(item, dst)
    }
}

impl<U: prost::Message + Default> Decoder for CsiProstDecoder<U> {
    type Item = U;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        self.0.decode(src).map_err(|status| {
            if status.code() == Code::Internal {
                Status::invalid_argument(status.message())
            } else {
                status
            }
        })
    }
}

impl<T, U> Codec for CsiProstCodec<T, U>
where
    T: prost::Message + Send + 'static,
    U: prost::Message + Default + Send + 'static,
{
    type Encode = T;
    type Decode = U;
    type Encoder = CsiProstEncoder<T>;
    type Decoder = CsiProstDecoder<U>;

    fn encoder(&mut self) -> Self::Encoder {
        CsiProstEncoder(self.0.encoder())
    }

    fn decoder(&mut self) -> Self::Decoder {
        CsiProstDecoder(self.0.decoder())
    }
}

// ---------------------------------------------------------------------------
// CSI Service Router + Tonic Services + Server Handle
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct CsiServiceRouter {
    pub identity: Arc<dyn CsiIdentity>,
    pub controller: Option<Arc<dyn CsiController>>,
    pub node: Option<Arc<dyn CsiNode>>,
}

impl CsiServiceRouter {
    pub fn new(
        identity: Arc<dyn CsiIdentity>,
        controller: Option<Arc<dyn CsiController>>,
        node: Option<Arc<dyn CsiNode>>,
    ) -> Self {
        Self {
            identity,
            controller,
            node,
        }
    }

    pub async fn dispatch(&self, path: &str, body: &[u8]) -> CsiResult<Vec<u8>> {
        match path {
            "/csi.v1.Identity/GetPluginInfo" => {
                let resp = self
                    .identity
                    .get_plugin_info(GetPluginInfoRequest {})
                    .await?;
                Ok(encode_get_plugin_info_resp(&resp))
            }
            "/csi.v1.Identity/GetPluginCapabilities" => {
                let resp = self
                    .identity
                    .get_plugin_capabilities(GetPluginCapabilitiesRequest {})
                    .await?;
                Ok(encode_get_plugin_capabilities_resp(&resp))
            }
            "/csi.v1.Identity/Probe" => {
                let resp = self.identity.probe(ProbeRequest {}).await?;
                Ok(encode_probe_resp(&resp))
            }
            "/csi.v1.Controller/CreateVolume" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_create_volume_req(body)?;
                let resp = ctrl.create_volume(req).await?;
                Ok(encode_create_volume_resp(&resp))
            }
            "/csi.v1.Controller/DeleteVolume" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_delete_volume_req(body)?;
                let _ = ctrl.delete_volume(req).await?;
                Ok(Vec::new())
            }
            "/csi.v1.Controller/ControllerPublishVolume" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_controller_publish_req(body)?;
                let resp = ctrl.controller_publish_volume(req).await?;
                Ok(encode_controller_publish_resp(&resp))
            }
            "/csi.v1.Controller/ControllerUnpublishVolume" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_controller_unpublish_req(body)?;
                let _ = ctrl.controller_unpublish_volume(req).await?;
                Ok(Vec::new())
            }
            "/csi.v1.Controller/ValidateVolumeCapabilities" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_validate_volume_caps_req(body)?;
                let resp = ctrl.validate_volume_capabilities(req).await?;
                Ok(encode_validate_volume_caps_resp(&resp))
            }
            "/csi.v1.Controller/ListVolumes" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_list_volumes_req(body)?;
                let resp = ctrl.list_volumes(req).await?;
                Ok(encode_list_volumes_resp(&resp))
            }
            "/csi.v1.Controller/ControllerGetCapabilities" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let resp = ctrl
                    .controller_get_capabilities(ControllerGetCapabilitiesRequest {})
                    .await?;
                Ok(encode_controller_get_caps_resp(&resp))
            }
            "/csi.v1.Controller/CreateSnapshot" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_create_snapshot_req(body)?;
                let resp = ctrl.create_snapshot(req).await?;
                Ok(encode_create_snapshot_resp(&resp))
            }
            "/csi.v1.Controller/DeleteSnapshot" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_delete_snapshot_req(body)?;
                let _ = ctrl.delete_snapshot(req).await?;
                Ok(Vec::new())
            }
            "/csi.v1.Controller/ListSnapshots" => {
                let ctrl = self
                    .controller
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Controller service not enabled"))?;
                let req = decode_list_snapshots_req(body)?;
                let resp = ctrl.list_snapshots(req).await?;
                Ok(encode_list_snapshots_resp(&resp))
            }
            "/csi.v1.Node/NodeStageVolume" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                let req = decode_node_stage_req(body)?;
                let _ = node.node_stage_volume(req).await?;
                Ok(Vec::new())
            }
            "/csi.v1.Node/NodeUnstageVolume" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                let req = decode_node_unstage_req(body)?;
                let _ = node.node_unstage_volume(req).await?;
                Ok(Vec::new())
            }
            "/csi.v1.Node/NodePublishVolume" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                let req = decode_node_publish_req(body)?;
                let _ = node.node_publish_volume(req).await?;
                Ok(Vec::new())
            }
            "/os.csi.NativeNode/PublishForShim" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                node.publish_for_shim(decode_node_publish_req(body)?)
                    .await?;
                Ok(Vec::new())
            }
            "/csi.v1.Node/NodeUnpublishVolume" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                let req = decode_node_unpublish_req(body)?;
                let _ = node.node_unpublish_volume(req).await?;
                Ok(Vec::new())
            }
            "/csi.v1.Node/NodeGetVolumeStats" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                let req = decode_node_volume_stats_req(body)?;
                let resp = node.node_get_volume_stats(req).await?;
                Ok(encode_node_volume_stats_resp(&resp))
            }
            "/csi.v1.Node/NodeGetCapabilities" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                let resp = node
                    .node_get_capabilities(NodeGetCapabilitiesRequest {})
                    .await?;
                Ok(encode_node_get_caps_resp(&resp))
            }
            "/csi.v1.Node/NodeGetInfo" => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CsiError::unimplemented("Node service not enabled"))?;
                let resp = node.node_get_info(NodeGetInfoRequest {}).await?;
                Ok(encode_node_get_info_resp(&resp))
            }
            other => Err(CsiError::unimplemented(format!(
                "unknown CSI method {other}"
            ))),
        }
    }
}

type TonicBoxFuture =
    Pin<Box<dyn Future<Output = Result<http::Response<TonicBody>, Infallible>> + Send>>;

async fn handle_unary<PbReq, PbResp, F, Fut>(
    req: http::Request<TonicBody>,
    handler: F,
) -> Result<http::Response<TonicBody>, Infallible>
where
    PbReq: prost::Message + Default + 'static,
    PbResp: prost::Message + 'static,
    F: FnOnce(PbReq) -> Fut + Send + 'static,
    Fut: Future<Output = CsiResult<PbResp>> + Send + 'static,
{
    struct OnceUnary<F, PbReq, PbResp>(Option<F>, PhantomData<fn(PbReq) -> PbResp>);

    impl<PbReq, PbResp, F, Fut> UnaryService<PbReq> for OnceUnary<F, PbReq, PbResp>
    where
        PbReq: Send + 'static,
        PbResp: Send + 'static,
        F: FnOnce(PbReq) -> Fut + Send + 'static,
        Fut: Future<Output = CsiResult<PbResp>> + Send + 'static,
    {
        type Response = PbResp;
        type Future = Pin<Box<dyn Future<Output = Result<Response<PbResp>, Status>> + Send>>;

        fn call(&mut self, request: Request<PbReq>) -> Self::Future {
            let f = self.0.take().expect("tonic unary handler called once");
            Box::pin(async move {
                f(request.into_inner())
                    .await
                    .map(Response::new)
                    .map_err(csi_error_to_status)
            })
        }
    }

    let codec = CsiProstCodec::<PbResp, PbReq>::default();
    let mut grpc = tonic::server::Grpc::new(codec)
        .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
    let resp = grpc.unary(OnceUnary(Some(handler), PhantomData), req).await;
    if let Some(status) = Status::from_header_map(resp.headers())
        && status.code() == Code::OutOfRange
        && status.message().contains("length too large")
    {
        return Ok(Status::resource_exhausted("gRPC message exceeds 4 MiB").into_http());
    }
    Ok(resp)
}

fn unimplemented_response(path: &str) -> TonicBoxFuture {
    let msg = format!("unknown CSI method {path}");
    Box::pin(async move { Ok(Status::unimplemented(msg).into_http()) })
}

#[derive(Clone)]
struct IdentityGrpcServer(CsiServiceRouter);

impl NamedService for IdentityGrpcServer {
    const NAME: &'static str = "csi.v1.Identity";
}

impl Service<http::Request<TonicBody>> for IdentityGrpcServer {
    type Response = http::Response<TonicBody>;
    type Error = Infallible;
    type Future = TonicBoxFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
        let identity = Arc::clone(&self.0.identity);
        match req.uri().path() {
            "/csi.v1.Identity/GetPluginInfo" => Box::pin(handle_unary(req, move |_: PbEmpty| async move {
                identity
                    .get_plugin_info(GetPluginInfoRequest {})
                    .await
                    .map(|r| PbGetPluginInfoResponse::from(&r))
            })),
            "/csi.v1.Identity/GetPluginCapabilities" => {
                Box::pin(handle_unary(req, move |_: PbEmpty| async move {
                    identity
                        .get_plugin_capabilities(GetPluginCapabilitiesRequest {})
                        .await
                        .map(|r| PbGetPluginCapabilitiesResponse::from(&r))
                }))
            }
            "/csi.v1.Identity/Probe" => Box::pin(handle_unary(req, move |_: PbEmpty| async move {
                identity
                    .probe(ProbeRequest {})
                    .await
                    .map(|r| PbProbeResponse::from(&r))
            })),
            other => unimplemented_response(other),
        }
    }
}

#[derive(Clone)]
struct ControllerGrpcServer(CsiServiceRouter);

impl NamedService for ControllerGrpcServer {
    const NAME: &'static str = "csi.v1.Controller";
}

impl Service<http::Request<TonicBody>> for ControllerGrpcServer {
    type Response = http::Response<TonicBody>;
    type Error = Infallible;
    type Future = TonicBoxFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
        let Some(ctrl) = self.0.controller.clone() else {
            return Box::pin(async {
                Ok(Status::unimplemented("Controller service not enabled").into_http())
            });
        };
        match req.uri().path() {
            "/csi.v1.Controller/CreateVolume" => Box::pin(handle_unary(
                req,
                move |r: PbCreateVolumeRequest| async move {
                    ctrl.create_volume(r.into())
                        .await
                        .map(|resp| PbCreateVolumeResponse::from(&resp))
                },
            )),
            "/csi.v1.Controller/DeleteVolume" => Box::pin(handle_unary(
                req,
                move |r: PbDeleteVolumeRequest| async move {
                    ctrl.delete_volume(r.into()).await.map(|_| PbEmpty {})
                },
            )),
            "/csi.v1.Controller/ControllerPublishVolume" => Box::pin(handle_unary(
                req,
                move |r: PbControllerPublishVolumeRequest| async move {
                    ctrl.controller_publish_volume(r.into())
                        .await
                        .map(|resp| PbControllerPublishVolumeResponse::from(&resp))
                },
            )),
            "/csi.v1.Controller/ControllerUnpublishVolume" => Box::pin(handle_unary(
                req,
                move |r: PbControllerUnpublishVolumeRequest| async move {
                    ctrl.controller_unpublish_volume(r.into())
                        .await
                        .map(|_| PbEmpty {})
                },
            )),
            "/csi.v1.Controller/ValidateVolumeCapabilities" => Box::pin(handle_unary(
                req,
                move |r: PbValidateVolumeCapabilitiesRequest| async move {
                    ctrl.validate_volume_capabilities(r.into())
                        .await
                        .map(|resp| PbValidateVolumeCapabilitiesResponse::from(&resp))
                },
            )),
            "/csi.v1.Controller/ListVolumes" => Box::pin(handle_unary(
                req,
                move |r: PbListVolumesRequest| async move {
                    ctrl.list_volumes(r.into())
                        .await
                        .map(|resp| PbListVolumesResponse::from(&resp))
                },
            )),
            "/csi.v1.Controller/ControllerGetCapabilities" => {
                Box::pin(handle_unary(req, move |_: PbEmpty| async move {
                    ctrl.controller_get_capabilities(ControllerGetCapabilitiesRequest {})
                        .await
                        .map(|resp| PbControllerGetCapabilitiesResponse::from(&resp))
                }))
            }
            "/csi.v1.Controller/CreateSnapshot" => Box::pin(handle_unary(
                req,
                move |r: PbCreateSnapshotRequest| async move {
                    ctrl.create_snapshot(r.into())
                        .await
                        .map(|resp| PbCreateSnapshotResponse::from(&resp))
                },
            )),
            "/csi.v1.Controller/DeleteSnapshot" => Box::pin(handle_unary(
                req,
                move |r: PbDeleteSnapshotRequest| async move {
                    ctrl.delete_snapshot(r.into()).await.map(|_| PbEmpty {})
                },
            )),
            "/csi.v1.Controller/ListSnapshots" => Box::pin(handle_unary(
                req,
                move |r: PbListSnapshotsRequest| async move {
                    ctrl.list_snapshots(r.into())
                        .await
                        .map(|resp| PbListSnapshotsResponse::from(&resp))
                },
            )),
            other => unimplemented_response(other),
        }
    }
}

#[derive(Clone)]
struct NodeGrpcServer(CsiServiceRouter);

impl NamedService for NodeGrpcServer {
    const NAME: &'static str = "csi.v1.Node";
}

impl Service<http::Request<TonicBody>> for NodeGrpcServer {
    type Response = http::Response<TonicBody>;
    type Error = Infallible;
    type Future = TonicBoxFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
        let Some(node) = self.0.node.clone() else {
            return Box::pin(async {
                Ok(Status::unimplemented("Node service not enabled").into_http())
            });
        };
        match req.uri().path() {
            "/csi.v1.Node/NodeStageVolume" => Box::pin(handle_unary(
                req,
                move |r: PbNodeStageVolumeRequest| async move {
                    node.node_stage_volume(r.into()).await.map(|_| PbEmpty {})
                },
            )),
            "/csi.v1.Node/NodeUnstageVolume" => Box::pin(handle_unary(
                req,
                move |r: PbNodeUnstageVolumeRequest| async move {
                    node.node_unstage_volume(r.into()).await.map(|_| PbEmpty {})
                },
            )),
            "/csi.v1.Node/NodePublishVolume" => Box::pin(handle_unary(
                req,
                move |r: PbNodePublishVolumeRequest| async move {
                    node.node_publish_volume(r.into()).await.map(|_| PbEmpty {})
                },
            )),
            "/csi.v1.Node/NodeUnpublishVolume" => Box::pin(handle_unary(
                req,
                move |r: PbNodeUnpublishVolumeRequest| async move {
                    node.node_unpublish_volume(r.into())
                        .await
                        .map(|_| PbEmpty {})
                },
            )),
            "/csi.v1.Node/NodeGetVolumeStats" => Box::pin(handle_unary(
                req,
                move |r: PbNodeGetVolumeStatsRequest| async move {
                    node.node_get_volume_stats(r.into())
                        .await
                        .map(|resp| PbNodeGetVolumeStatsResponse::from(&resp))
                },
            )),
            "/csi.v1.Node/NodeGetCapabilities" => {
                Box::pin(handle_unary(req, move |_: PbEmpty| async move {
                    node.node_get_capabilities(NodeGetCapabilitiesRequest {})
                        .await
                        .map(|resp| PbNodeGetCapabilitiesResponse::from(&resp))
                }))
            }
            "/csi.v1.Node/NodeGetInfo" => {
                Box::pin(handle_unary(req, move |_: PbEmpty| async move {
                    node.node_get_info(NodeGetInfoRequest {})
                        .await
                        .map(|resp| PbNodeGetInfoResponse::from(&resp))
                }))
            }
            other => unimplemented_response(other),
        }
    }
}

#[derive(Clone)]
struct NativeNodeGrpcServer(CsiServiceRouter);

impl NamedService for NativeNodeGrpcServer {
    const NAME: &'static str = "os.csi.NativeNode";
}

impl Service<http::Request<TonicBody>> for NativeNodeGrpcServer {
    type Response = http::Response<TonicBody>;
    type Error = Infallible;
    type Future = TonicBoxFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<TonicBody>) -> Self::Future {
        let Some(node) = self.0.node.clone() else {
            return Box::pin(async {
                Ok(Status::unimplemented("Node service not enabled").into_http())
            });
        };
        match req.uri().path() {
            "/os.csi.NativeNode/PublishForShim" => Box::pin(handle_unary(
                req,
                move |r: PbNodePublishVolumeRequest| async move {
                    node.publish_for_shim(r.into()).await.map(|_| PbEmpty {})
                },
            )),
            other => unimplemented_response(other),
        }
    }
}

struct OwnedUnixListenerStream(OwnedUnixListener);

impl Stream for OwnedUnixListenerStream {
    type Item = io::Result<UnixStream>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.0.poll_accept(cx) {
            Poll::Ready(Ok((stream, _))) => Poll::Ready(Some(Ok(stream))),
            Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct CsiGrpcServerHandle {
    socket_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl CsiGrpcServerHandle {
    pub fn bind_and_spawn(socket_path: PathBuf, router: CsiServiceRouter) -> io::Result<Self> {
        validate_safe_unix_socket_path(&socket_path)?;
        let listener = bind_unix_socket_0600(&socket_path)?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let shutdown = async move {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            let _ = Server::builder()
                .concurrency_limit_per_connection(MAX_CONCURRENT_STREAMS)
                .max_concurrent_streams(MAX_CONCURRENT_STREAMS as u32)
                .add_service(IdentityGrpcServer(router.clone()))
                .add_service(ControllerGrpcServer(router.clone()))
                .add_service(NodeGrpcServer(router.clone()))
                .add_service(NativeNodeGrpcServer(router))
                .serve_with_incoming_shutdown(OwnedUnixListenerStream(listener), shutdown)
                .await;
        });
        Ok(Self {
            socket_path,
            shutdown_tx,
            task: Some(task),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(mut t) = self.task.take()
            && tokio::time::timeout(SERVER_SHUTDOWN_GRACE, &mut t)
                .await
                .is_err()
        {
            t.abort();
            let _ = t.await;
        }
    }
}

impl Drop for CsiGrpcServerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Tonic gRPC-h2c Unix Client
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
struct RawBytesCodec;

#[derive(Clone, Default)]
struct RawBytesEncoder;

#[derive(Clone, Default)]
struct RawBytesDecoder;

impl Encoder for RawBytesEncoder {
    type Item = Vec<u8>;
    type Error = Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        dst.put_slice(&item);
        Ok(())
    }
}

impl Decoder for RawBytesDecoder {
    type Item = Vec<u8>;
    type Error = Status;

    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
        let len = src.remaining();
        let mut out = vec![0u8; len];
        src.copy_to_slice(&mut out);
        Ok(Some(out))
    }
}

impl Codec for RawBytesCodec {
    type Encode = Vec<u8>;
    type Decode = Vec<u8>;
    type Encoder = RawBytesEncoder;
    type Decoder = RawBytesDecoder;

    fn encoder(&mut self) -> Self::Encoder {
        RawBytesEncoder
    }

    fn decoder(&mut self) -> Self::Decoder {
        RawBytesDecoder
    }
}

#[derive(Clone)]
pub struct CsiGrpcClient {
    channel: Channel,
}

impl CsiGrpcClient {
    pub async fn connect_unix(path: &Path) -> io::Result<Self> {
        let initial = UnixStream::connect(path).await?;
        let first = Arc::new(tokio::sync::Mutex::new(Some(initial)));
        let path_buf = path.to_path_buf();
        let channel = Endpoint::try_from("http://localhost")
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?
            .connect_with_connector(tower::service_fn(move |_: Uri| {
                let first = Arc::clone(&first);
                let path_buf = path_buf.clone();
                async move {
                    if let Some(stream) = first.lock().await.take() {
                        return Ok::<_, io::Error>(TokioIo::new(stream));
                    }
                    UnixStream::connect(&path_buf).await.map(TokioIo::new)
                }
            }))
            .await
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self { channel })
    }

    async fn call_pb<PbReq, PbResp>(&mut self, path: &'static str, req: PbReq) -> CsiResult<PbResp>
    where
        PbReq: prost::Message + 'static,
        PbResp: prost::Message + Default + 'static,
    {
        let mut grpc = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        grpc.ready()
            .await
            .map_err(|e| CsiError::unavailable(format!("gRPC channel not ready: {e}")))?;
        let resp = grpc
            .unary(
                Request::new(req),
                PathAndQuery::from_static(path),
                CsiProstCodec::<PbReq, PbResp>::default(),
            )
            .await
            .map_err(status_to_csi_error)?;
        Ok(resp.into_inner())
    }

    pub async fn unary(&mut self, method_path: &str, req_proto: &[u8]) -> CsiResult<Vec<u8>> {
        if req_proto.len() > MAX_GRPC_MESSAGE_BYTES {
            return Err(CsiError::resource_exhausted("gRPC message exceeds 4 MiB"));
        }
        let pq = PathAndQuery::try_from(method_path).map_err(|e| {
            CsiError::invalid_argument(format!("invalid gRPC method path {method_path:?}: {e}"))
        })?;
        let mut grpc = tonic::client::Grpc::new(self.channel.clone())
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES)
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES);
        grpc.ready()
            .await
            .map_err(|e| CsiError::unavailable(format!("gRPC channel not ready: {e}")))?;
        let resp = grpc
            .unary(Request::new(req_proto.to_vec()), pq, RawBytesCodec)
            .await
            .map_err(status_to_csi_error)?;
        Ok(resp.into_inner())
    }

    pub async fn get_plugin_info(&mut self) -> CsiResult<GetPluginInfoResponse> {
        let resp: PbGetPluginInfoResponse = self
            .call_pb("/csi.v1.Identity/GetPluginInfo", PbEmpty {})
            .await?;
        Ok(resp.into())
    }

    pub async fn get_plugin_capabilities(&mut self) -> CsiResult<GetPluginCapabilitiesResponse> {
        let resp: PbGetPluginCapabilitiesResponse = self
            .call_pb("/csi.v1.Identity/GetPluginCapabilities", PbEmpty {})
            .await?;
        Ok(resp.into())
    }

    pub async fn probe(&mut self) -> CsiResult<ProbeResponse> {
        let resp: PbProbeResponse = self.call_pb("/csi.v1.Identity/Probe", PbEmpty {}).await?;
        Ok(resp.into())
    }

    pub async fn create_volume(
        &mut self,
        req: &CreateVolumeRequest,
    ) -> CsiResult<CreateVolumeResponse> {
        let resp: PbCreateVolumeResponse = self
            .call_pb(
                "/csi.v1.Controller/CreateVolume",
                PbCreateVolumeRequest::from(req),
            )
            .await?;
        Ok(resp.into())
    }

    pub async fn delete_volume(&mut self, req: &DeleteVolumeRequest) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/csi.v1.Controller/DeleteVolume",
                PbDeleteVolumeRequest::from(req),
            )
            .await?;
        Ok(())
    }

    pub async fn controller_publish_volume(
        &mut self,
        req: &ControllerPublishVolumeRequest,
    ) -> CsiResult<ControllerPublishVolumeResponse> {
        let resp: PbControllerPublishVolumeResponse = self
            .call_pb(
                "/csi.v1.Controller/ControllerPublishVolume",
                PbControllerPublishVolumeRequest::from(req),
            )
            .await?;
        Ok(resp.into())
    }

    pub async fn controller_unpublish_volume(
        &mut self,
        req: &ControllerUnpublishVolumeRequest,
    ) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/csi.v1.Controller/ControllerUnpublishVolume",
                PbControllerUnpublishVolumeRequest::from(req),
            )
            .await?;
        Ok(())
    }

    pub async fn validate_volume_capabilities(
        &mut self,
        req: &ValidateVolumeCapabilitiesRequest,
    ) -> CsiResult<ValidateVolumeCapabilitiesResponse> {
        let resp: PbValidateVolumeCapabilitiesResponse = self
            .call_pb(
                "/csi.v1.Controller/ValidateVolumeCapabilities",
                PbValidateVolumeCapabilitiesRequest::from(req),
            )
            .await?;
        Ok(resp.into())
    }

    pub async fn list_volumes(
        &mut self,
        req: &ListVolumesRequest,
    ) -> CsiResult<ListVolumesResponse> {
        let resp: PbListVolumesResponse = self
            .call_pb(
                "/csi.v1.Controller/ListVolumes",
                PbListVolumesRequest::from(req),
            )
            .await?;
        Ok(resp.into())
    }

    pub async fn controller_get_capabilities(
        &mut self,
    ) -> CsiResult<ControllerGetCapabilitiesResponse> {
        let resp: PbControllerGetCapabilitiesResponse = self
            .call_pb("/csi.v1.Controller/ControllerGetCapabilities", PbEmpty {})
            .await?;
        Ok(resp.into())
    }

    pub async fn create_snapshot(
        &mut self,
        req: &CreateSnapshotRequest,
    ) -> CsiResult<CreateSnapshotResponse> {
        let resp: PbCreateSnapshotResponse = self
            .call_pb(
                "/csi.v1.Controller/CreateSnapshot",
                PbCreateSnapshotRequest::from(req),
            )
            .await?;
        Ok(resp.into())
    }

    pub async fn delete_snapshot(&mut self, req: &DeleteSnapshotRequest) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/csi.v1.Controller/DeleteSnapshot",
                PbDeleteSnapshotRequest::from(req),
            )
            .await?;
        Ok(())
    }

    pub async fn list_snapshots(
        &mut self,
        req: &ListSnapshotsRequest,
    ) -> CsiResult<ListSnapshotsResponse> {
        let resp: PbListSnapshotsResponse = self
            .call_pb(
                "/csi.v1.Controller/ListSnapshots",
                PbListSnapshotsRequest::from(req),
            )
            .await?;
        Ok(resp.into())
    }

    pub async fn node_stage_volume(&mut self, req: &NodeStageVolumeRequest) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/csi.v1.Node/NodeStageVolume",
                PbNodeStageVolumeRequest::from(req),
            )
            .await?;
        Ok(())
    }

    pub async fn node_unstage_volume(&mut self, req: &NodeUnstageVolumeRequest) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/csi.v1.Node/NodeUnstageVolume",
                PbNodeUnstageVolumeRequest::from(req),
            )
            .await?;
        Ok(())
    }

    pub async fn node_publish_volume(&mut self, req: &NodePublishVolumeRequest) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/csi.v1.Node/NodePublishVolume",
                PbNodePublishVolumeRequest::from(req),
            )
            .await?;
        Ok(())
    }

    /// Request a fenced private descriptor for a shim-managed guest on this node.
    pub async fn publish_for_shim(&mut self, req: &NodePublishVolumeRequest) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/os.csi.NativeNode/PublishForShim",
                PbNodePublishVolumeRequest::from(req),
            )
            .await?;
        Ok(())
    }

    pub async fn node_unpublish_volume(
        &mut self,
        req: &NodeUnpublishVolumeRequest,
    ) -> CsiResult<()> {
        let _: PbEmpty = self
            .call_pb(
                "/csi.v1.Node/NodeUnpublishVolume",
                PbNodeUnpublishVolumeRequest::from(req),
            )
            .await?;
        Ok(())
    }

    pub async fn node_get_capabilities(&mut self) -> CsiResult<NodeGetCapabilitiesResponse> {
        let resp: PbNodeGetCapabilitiesResponse = self
            .call_pb("/csi.v1.Node/NodeGetCapabilities", PbEmpty {})
            .await?;
        Ok(resp.into())
    }

    pub async fn node_get_info(&mut self) -> CsiResult<NodeGetInfoResponse> {
        let resp: PbNodeGetInfoResponse = self
            .call_pb("/csi.v1.Node/NodeGetInfo", PbEmpty {})
            .await?;
        Ok(resp.into())
    }

    pub async fn node_get_volume_stats(
        &mut self,
        req: &NodeGetVolumeStatsRequest,
    ) -> CsiResult<NodeGetVolumeStatsResponse> {
        let resp: PbNodeGetVolumeStatsResponse = self
            .call_pb(
                "/csi.v1.Node/NodeGetVolumeStats",
                PbNodeGetVolumeStatsRequest::from(req),
            )
            .await?;
        Ok(resp.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestIdentity {
        manifest: BTreeMap<String, String>,
        probe_err: Option<CsiError>,
    }

    impl CsiIdentity for TestIdentity {
        fn get_plugin_info<'a>(
            &'a self,
            _req: GetPluginInfoRequest,
        ) -> BoxFuture<'a, CsiResult<GetPluginInfoResponse>> {
            let manifest = self.manifest.clone();
            Box::pin(async move {
                Ok(GetPluginInfoResponse {
                    name: "test.csi.os.local".into(),
                    vendor_version: "1.9.0".into(),
                    manifest,
                })
            })
        }

        fn get_plugin_capabilities<'a>(
            &'a self,
            _req: GetPluginCapabilitiesRequest,
        ) -> BoxFuture<'a, CsiResult<GetPluginCapabilitiesResponse>> {
            Box::pin(async {
                Ok(GetPluginCapabilitiesResponse {
                    service_capabilities: vec![
                        PluginServiceCapability::ControllerService,
                        PluginServiceCapability::VolumeAccessibilityConstraints,
                    ],
                })
            })
        }

        fn probe<'a>(&'a self, _req: ProbeRequest) -> BoxFuture<'a, CsiResult<ProbeResponse>> {
            let probe_err = self.probe_err.clone();
            Box::pin(async move {
                if let Some(err) = probe_err {
                    return Err(err);
                }
                Ok(ProbeResponse { ready: Some(true) })
            })
        }
    }

    fn temp_sock_path(tag: &str) -> (PathBuf, PathBuf) {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = PathBuf::from("/tmp").join(format!(
            "os-csi-tonic-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("csi.sock");
        (dir, sock)
    }

    #[test]
    fn truncate_grpc_error_message_respects_utf8_boundaries() {
        let wide = "\u{00e9}".repeat(2000);
        let truncated = truncate_grpc_error_message(&wide);
        assert!(truncated.len() <= MAX_GRPC_ERROR_MSG_BYTES / 3);
        assert!(truncated.chars().all(|c| c == '\u{00e9}'));
    }

    #[tokio::test]
    async fn tonic_unix_round_trip_large_payload_and_concurrent_streams() {
        let (dir, sock) = temp_sock_path("large");

        // > 80 KiB response exercises HTTP/2 16 KiB frame splitting and 65,535-byte flow control.
        let big_val = "x".repeat(80_000);
        let mut manifest = BTreeMap::new();
        manifest.insert("blob".into(), big_val.clone());

        let router = CsiServiceRouter::new(
            Arc::new(TestIdentity {
                manifest,
                probe_err: None,
            }),
            None,
            None,
        );
        let mut server = CsiGrpcServerHandle::bind_and_spawn(sock.clone(), router).unwrap();
        let mut client = CsiGrpcClient::connect_unix(&sock).await.unwrap();

        let info = client.get_plugin_info().await.unwrap();
        assert_eq!(info.name, "test.csi.os.local");
        assert_eq!(info.vendor_version, "1.9.0");
        assert_eq!(
            info.manifest.get("blob").map(String::as_str),
            Some(big_val.as_str())
        );

        let caps = client.get_plugin_capabilities().await.unwrap();
        assert_eq!(
            caps.service_capabilities,
            vec![
                PluginServiceCapability::ControllerService,
                PluginServiceCapability::VolumeAccessibilityConstraints,
            ]
        );
        assert_eq!(client.probe().await.unwrap().ready, Some(true));

        // Concurrent multiplexed RPCs over the same tonic HTTP/2 channel succeed.
        let mut c1 = client.clone();
        let mut c2 = client.clone();
        let (r1, r2) = tokio::join!(c1.get_plugin_info(), c2.get_plugin_capabilities());
        assert_eq!(r1.unwrap().name, "test.csi.os.local");
        assert_eq!(r2.unwrap().service_capabilities.len(), 2);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tonic_unix_propagates_utf8_status_and_disabled_services() {
        let (dir, sock) = temp_sock_path("status");
        let router = CsiServiceRouter::new(
            Arc::new(TestIdentity {
                manifest: BTreeMap::new(),
                probe_err: Some(CsiError::new(
                    CsiStatusCode::FailedPrecondition,
                    "not ready: %a\u{00e9} / cafe\u{0301}",
                )),
            }),
            None,
            None,
        );
        let mut server = CsiGrpcServerHandle::bind_and_spawn(sock.clone(), router).unwrap();
        let mut client = CsiGrpcClient::connect_unix(&sock).await.unwrap();

        let err = client.probe().await.unwrap_err();
        assert_eq!(err.code, CsiStatusCode::FailedPrecondition);
        assert_eq!(err.message, "not ready: %a\u{00e9} / cafe\u{0301}");

        let unimpl_ctrl = client
            .list_volumes(&ListVolumesRequest::default())
            .await
            .unwrap_err();
        assert_eq!(unimpl_ctrl.code, CsiStatusCode::Unimplemented);
        assert!(unimpl_ctrl.message.contains("Controller service not enabled"));

        let unimpl_node = client.node_get_info().await.unwrap_err();
        assert_eq!(unimpl_node.code, CsiStatusCode::Unimplemented);
        assert!(unimpl_node.message.contains("Node service not enabled"));

        let unimpl_method = client
            .unary("/csi.v1.Identity/UnknownMethod", &[])
            .await
            .unwrap_err();
        assert_eq!(unimpl_method.code, CsiStatusCode::Unimplemented);

        server.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tonic_unix_enforces_4mib_message_size_cap_client_and_server() {
        let (dir, sock) = temp_sock_path("cap");
        let router = CsiServiceRouter::new(
            Arc::new(TestIdentity {
                manifest: BTreeMap::new(),
                probe_err: None,
            }),
            None,
            None,
        );
        let mut server = CsiGrpcServerHandle::bind_and_spawn(sock.clone(), router).unwrap();
        let mut client = CsiGrpcClient::connect_unix(&sock).await.unwrap();

        // Raw `unary` round-trip succeeds for valid small request.
        let raw_resp = client
            .unary("/csi.v1.Identity/GetPluginInfo", &[])
            .await
            .unwrap();
        let decoded = decode_get_plugin_info_resp(&raw_resp).unwrap();
        assert_eq!(decoded.name, "test.csi.os.local");

        // Oversized (> 4 MiB) payload fails closed on client guard.
        let huge = vec![0u8; MAX_GRPC_MESSAGE_BYTES + 1];
        let cap_err = client
            .unary("/csi.v1.Identity/GetPluginInfo", &huge)
            .await
            .unwrap_err();
        assert_eq!(cap_err.code, CsiStatusCode::ResourceExhausted);

        // Oversized (> 4 MiB) payload sent directly (bypassing client guard) is rejected
        // by the tonic server with RESOURCE_EXHAUSTED.
        let mut raw_grpc = tonic::client::Grpc::new(client.channel.clone())
            .max_encoding_message_size(MAX_GRPC_MESSAGE_BYTES + 1024)
            .max_decoding_message_size(MAX_GRPC_MESSAGE_BYTES + 1024);
        raw_grpc.ready().await.unwrap();
        let srv_cap_status = raw_grpc
            .unary(
                Request::new(huge),
                PathAndQuery::from_static("/csi.v1.Identity/GetPluginInfo"),
                RawBytesCodec,
            )
            .await
            .unwrap_err();
        assert_eq!(
            status_to_csi_error(srv_cap_status).code,
            CsiStatusCode::ResourceExhausted
        );

        // Malformed protobuf wire bytes sent to the server return INVALID_ARGUMENT.
        let bad_pb_err = client
            .unary("/csi.v1.Identity/GetPluginInfo", &[0xff; 16])
            .await
            .unwrap_err();
        assert_eq!(bad_pb_err.code, CsiStatusCode::InvalidArgument);

        // Bounded shutdown completes promptly even when a peer stalls mid-connection.
        let _stalled_peer = UnixStream::connect(&sock).await.unwrap();
        let start = tokio::time::Instant::now();
        server.shutdown().await;
        assert!(
            start.elapsed() < SERVER_SHUTDOWN_GRACE + Duration::from_secs(2),
            "bounded shutdown took too long: {:?}",
            start.elapsed()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prost_csi_v19_wire_fixtures_match_official_spec() {
        // Official CSI v1.9.0 csi.proto wire fixtures:
        // ProbeResponse: field 1 = google.protobuf.BoolValue { field 1 = bool value }
        assert_eq!(encode_probe_resp(&ProbeResponse { ready: None }), b"");
        assert_eq!(
            encode_probe_resp(&ProbeResponse { ready: Some(false) }),
            &[0x0a, 0x00]
        );
        assert_eq!(
            encode_probe_resp(&ProbeResponse { ready: Some(true) }),
            &[0x0a, 0x02, 0x08, 0x01]
        );
        assert_eq!(decode_probe_resp(&[0x0a, 0x00]).unwrap().ready, Some(false));
        assert_eq!(
            decode_probe_resp(&[0x0a, 0x02, 0x08, 0x01]).unwrap().ready,
            Some(true)
        );

        // ControllerServiceCapability.RPC.Type.SINGLE_NODE_MULTI_WRITER == 13 (0x0d) in CSI v1.9.
        let caps_wire = encode_controller_get_caps_resp(&ControllerGetCapabilitiesResponse {
            capabilities: vec![ControllerRpcCapability::SingleNodeMultiWriter],
        });
        assert_eq!(caps_wire, &[0x0a, 0x04, 0x0a, 0x02, 0x08, 0x0d]);
        assert_eq!(
            decode_controller_get_caps_resp(&[0x0a, 0x04, 0x0a, 0x02, 0x08, 0x0d])
                .unwrap()
                .capabilities,
            vec![ControllerRpcCapability::SingleNodeMultiWriter]
        );

        // NodeGetInfoResponse: field 1 = node_id ("n1"), field 2 = max_volumes_per_node (42)
        let node_info_wire = [0x0a, 0x02, b'n', b'1', 0x10, 42];
        let decoded_info = decode_node_get_info_resp(&node_info_wire).unwrap();
        assert_eq!(decoded_info.node_id, "n1");
        assert_eq!(decoded_info.max_volumes_per_node, 42);
        assert_eq!(encode_node_get_info_resp(&decoded_info), node_info_wire);
    }

    #[test]
    fn prost_csi_v19_wire_round_trip_preserves_all_nested_fields() {
        // BoolValue tri-state: None, Some(false), Some(true)
        for ready in [None, Some(false), Some(true)] {
            let wire = encode_probe_resp(&ProbeResponse { ready });
            assert_eq!(decode_probe_resp(&wire).unwrap().ready, ready);
        }

        // CreateVolumeRequest with Block + Mount caps, parameters, secrets, content source
        let req = CreateVolumeRequest {
            name: "vol-prost".into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1024 * 1024,
                limit_bytes: 2 * 1024 * 1024,
            }),
            volume_capabilities: vec![
                VolumeCapability::block(AccessMode::SingleNodeWriter),
                VolumeCapability {
                    access_type: AccessType::Mount {
                        fs_type: "cowfs".into(),
                        mount_flags: vec!["noatime".into(), "ro".into()],
                    },
                    access_mode: AccessMode::MultiNodeReaderOnly,
                },
            ],
            parameters: BTreeMap::from([("tier".into(), "fast".into())]),
            secrets: BTreeMap::from([("tok".into(), "s".into())]),
            volume_content_source: Some(VolumeContentSource::Snapshot {
                snapshot_id: "snap-1".into(),
            }),
        };
        assert_eq!(
            decode_create_volume_req(&encode_create_volume_req(&req)).unwrap(),
            req
        );

        // NodeGetVolumeStatsResponse + NodeGetInfoResponse + ListVolumesResponse
        let stats = NodeGetVolumeStatsResponse {
            usage: vec![
                VolumeUsage {
                    available: 100,
                    total: 200,
                    used: 100,
                    unit: VolumeUsageUnit::Bytes,
                },
                VolumeUsage {
                    available: 10,
                    total: 20,
                    used: 10,
                    unit: VolumeUsageUnit::Inodes,
                },
            ],
        };
        assert_eq!(
            decode_node_volume_stats_resp(&encode_node_volume_stats_resp(&stats)).unwrap(),
            stats
        );

        let info = NodeGetInfoResponse {
            node_id: "node-7".into(),
            max_volumes_per_node: 128,
            accessible_topology: Some(Topology {
                segments: BTreeMap::from([("topology.os/node".into(), "node-7".into())]),
            }),
        };
        assert_eq!(
            decode_node_get_info_resp(&encode_node_get_info_resp(&info)).unwrap(),
            info
        );
    }
}
