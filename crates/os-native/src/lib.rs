//! `os-native` — Standalone headless native host for the portable Rust/Wasm/WASIX OS (#82).
//!
//! Boots the exact same cryptographically signed Release v2 bundle completely offline through
//! Stage 0 -> Stage 1 (`early_init.wasm`) -> Stage 2 (`init.wasm`), persists state in native
//! `CowFs<NativeSqliteHeadStore, NativePackStore>`, runs Wasm/WASIX processes on Wasmtime 51,
//! and serves authenticated `HostAdapter v2` remote seats over Unix sockets, TCP, and WebSocket.

pub mod accounts;
pub mod attach_cli;
pub mod boot;
pub mod boot_ctl;
pub mod cluster_http;
pub mod dev_backend;
pub mod errno;
pub mod export_host;
pub mod ext_ctl;
pub mod gpt_disk;
pub mod gui_host;
pub mod homed_ctl;
pub mod homed_seam;
pub mod host_dir_fs;
pub mod http_client;
pub mod io_uring_actor;
pub mod kernel_actor;
pub mod kernel_rpc;
pub mod kubelet;
pub mod mount_host;
pub mod netd;
pub mod oci_runtime;
pub mod overlay;
pub mod pipes;
pub mod proc_runner;
pub mod pty;
pub mod release;
pub mod sandbox;
pub mod seat_proto;
pub mod seat_server;
pub mod shared_mem;
pub mod signals;
pub mod tls;
pub mod tpm_ctl;
pub mod varlink_bridge;
pub mod wasi_host;
#[cfg(test)]
mod p2_tests;

pub use attach_cli::{SeatClient, send_control_request};
pub use boot::{BootedKernelInfo, ExecOutput, NativeBootConfig, NativeOsHost};
pub use gpt_disk::{DiscoveredDpsPartition, NativeGptImage};
pub use gui_host::{
    GUI_BUNDLE_READ_CHUNK, MAX_GUI_PIN_READ_CHUNK, MAX_GUI_PINNED_FDS, NativeGreeterStatus,
    NativeGuiEvent, NativeLocalAccountSummary, NativePixelCmd, NativePixelOp,
    NativeSurfaceBindingInfo, NativeSystemLifecycleEvent,
};
pub use kernel_actor::{NativeBootProfile, NativeRootSpec, NativeWriterMode};
pub use kernel_rpc::HostInspect;
pub use netd::{ClusterDnsResolver, ClusterStateDnsResolver, NativeNetdConfig, NetdHostServer};
pub use overlay::{HostTunMode, NativeCniAttachment, NativeOverlayConfig, NativeOverlaySwitch};
pub use seat_proto::{
    ClientFrame, ControlReply, ControlRequest, ServerFrame, TokenRecord, TokenStore,
};
pub use seat_server::{SeatServerConfig, SeatServerHandle};
pub use tpm_ctl::{
    DEFAULT_TPM2_DEVICE_SPEC, NativeTpmCtlController, PreUnlockExtraSidecar,
    PreUnlockMeasurementEvent, PreUnlockMeasurementInput, PreUnlockStage1Confext,
    Stage1EarlyConfextDigest, TPM_CTL_RDEV, TPM2_DEVICE_ENV_VAR,
    build_pre_unlock_measurement_events, build_stage1_early_confext_event, predict_pre_unlock_pcrs,
    resolve_tpm2_device_spec,
};
pub use varlink_bridge::{
    AsyncVarlinkHandler, NativeVarlinkTlsClient, NativeVarlinkTlsServer,
    NativeVarlinkTlsServerConfig, NativeVarlinkTlsSession, VarlinkBridgeTarget,
    VarlinkCallCliOptions, VarlinkCallCliResult, VarlinkIamConfig, execute_varlink_call,
    parse_varlink_call_cli_args,
};
