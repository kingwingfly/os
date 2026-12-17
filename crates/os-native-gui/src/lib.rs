//! Native Linux/Desktop windowing host for `os-native` (`Boundary::Gui` v1, #148).
//!
//! Strictly native-only: attempting to compile this crate for `wasm32` fails immediately at
//! compile time, and `scripts/conformance/check-browser.mjs` bans any dependency edge from
//! `wasm32*` targets into `os-native-gui`, `tao`, `wry`, `wgpu`, `softbuffer`, or GTK/WebKit.

#[cfg(target_arch = "wasm32")]
compile_error!(
    "os-native-gui is strictly native-only and MUST NEVER be compiled for wasm32 targets"
);

#[cfg(not(target_arch = "wasm32"))]
pub mod config;
#[cfg(not(target_arch = "wasm32"))]
pub mod document;
#[cfg(not(target_arch = "wasm32"))]
pub mod host;
#[cfg(not(target_arch = "wasm32"))]
pub mod input;
#[cfg(not(target_arch = "wasm32"))]
pub mod pixel;
#[cfg(not(target_arch = "wasm32"))]
pub mod runtime;

#[cfg(not(target_arch = "wasm32"))]
pub use config::{NativeGuiCliConfig, PreferredPixelBackend, WindowingMode};
#[cfg(not(target_arch = "wasm32"))]
pub use document::{
    BUILTIN_GUI_APPS, DOCUMENT_CSP, DOCUMENT_URI_SCHEME, DocumentControlEvent, DocumentIpcPayload,
    PreparedDocumentBundle, builtin_app_exec_path, builtin_app_launch_argv,
    is_allowed_surface_navigation, parse_document_ipc,
};
#[cfg(not(target_arch = "wasm32"))]
pub use host::{
    KernelGuiBridge, NativeWindowManager, PixelSurfaceHandle, SurfaceRecord, WindowHostBackend,
};
#[cfg(not(target_arch = "wasm32"))]
pub use pixel::{PixelPresentError, rasterize_software2d_frame};
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::run_native_gui;
