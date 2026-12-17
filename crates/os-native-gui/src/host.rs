//! Headless-testable native window manager state machine bridging `os-native` (`NativeGuiEvent`,
//! `InputEvent`, `DisplayEvent`, `PIN_FD` reads, app launches) and a pluggable [`WindowHostBackend`]
//! (implemented by `tao` + `wry`/WebKitGTK + `wgpu`/`Software2d` in [`crate::runtime`] and by
//! deterministic mock backends in CI tests).

use crate::config::{PreferredPixelBackend, WindowingMode};
use crate::document::{
    DocumentIpcPayload, PreparedDocumentBundle, build_dispatch_asset_chunk_js,
    build_dispatch_asset_eof_js, build_dispatch_asset_range_js, build_dispatch_asset_ready_js,
    build_dispatch_control_ack_js, build_dispatch_message_js, build_dispatch_theme_js,
    builtin_app_launch_argv, parse_document_ipc,
};
use crate::input::{key_event_to_input, pointer_down};
use crate::pixel::PixelPresentError;
use os_abi::Errno;
use os_gui_proto::{
    A11y, AssetStreamMode, DisplayCmd, DisplayEvent, DragMode, InputEvent, KeyInput, PixelBackend,
    Rect, SurfaceId, SurfaceRole, WindowChromeSpec, WindowState,
};
use os_native::{NativeGuiEvent, NativeOsHost, NativePixelCmd};
use std::collections::HashMap;
use std::sync::Arc;

/// Chunk size used when eagerly streaming a kernel-pinned asset into a Document WebView (`256 KiB`).
const EAGER_ASSET_STREAM_CHUNK: u32 = 256 * 1024;

/// Opaque native window / surface identifier returned by [`WindowHostBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PixelSurfaceHandle(pub u64);

/// Abstract kernel GUI bridge (real [`NativeOsHost`] in production, recording mock in tests).
pub trait KernelGuiBridge {
    fn inject_input(&mut self, event: InputEvent) -> Result<(), Errno>;
    fn inject_display(&mut self, pid: u32, event: DisplayEvent) -> Result<(), Errno>;
    fn read_pinned_asset(
        &mut self,
        pin_id: u64,
        surface_id: SurfaceId,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, Errno>;
    fn launch_builtin_app(&mut self, argv: Vec<String>) -> Result<u32, Errno>;
}

/// Real [`KernelGuiBridge`] backed by a live [`NativeOsHost`].
pub struct NativeHostKernelBridge {
    host: Arc<NativeOsHost>,
}

impl NativeHostKernelBridge {
    pub fn new(host: Arc<NativeOsHost>) -> Self {
        Self { host }
    }
}

impl KernelGuiBridge for NativeHostKernelBridge {
    fn inject_input(&mut self, event: InputEvent) -> Result<(), Errno> {
        self.host.inject_gui_input(event)
    }

    fn inject_display(&mut self, pid: u32, event: DisplayEvent) -> Result<(), Errno> {
        self.host.inject_gui_display(pid, event)
    }

    fn read_pinned_asset(
        &mut self,
        pin_id: u64,
        surface_id: SurfaceId,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, Errno> {
        self.host
            .read_gui_pinned_asset(pin_id, surface_id, offset, length)
    }

    fn launch_builtin_app(&mut self, argv: Vec<String>) -> Result<u32, Errno> {
        self.host
            .spawn_detached_command(0, argv, Vec::new(), Some("/".into()))
    }
}

/// Abstract native windowing, Document WebView, and Pixel presentation backend (implemented by
/// `tao` + `wry`/WebKitGTK + `wgpu`/`softbuffer` in [`crate::runtime`] and by deterministic mock
/// backends in CI tests).
pub trait WindowHostBackend {
    /// Create a native pixel window (Rootless) or attach a pixel target to the Desktop window,
    /// returning `(handle, actual_backend, actual_width, actual_height)`.
    fn create_pixel_surface(
        &mut self,
        surface_id: SurfaceId,
        title: &str,
        rect: Rect,
        requested: PixelBackend,
        mode: WindowingMode,
    ) -> Result<(PixelSurfaceHandle, PixelBackend, u32, u32), String>;

    /// Create a sandboxed `SurfaceKind::Document` WebView window hosting a verified SHA-384
    /// [`PreparedDocumentBundle`] isolated to its own per-surface origin (`os-surface://...`).
    fn create_document_surface(
        &mut self,
        surface_id: SurfaceId,
        title: &str,
        rect: Rect,
        bundle: PreparedDocumentBundle,
        mode: WindowingMode,
    ) -> Result<PixelSurfaceHandle, String>;

    /// Execute a host-generated dispatch script inside a Document WebView (`onmessage`, `onbinary`,
    /// `control-result`, `os-theme`).
    fn eval_document_script(&mut self, handle: PixelSurfaceHandle, script: &str);

    /// Recreate the pixel renderer for an existing window handle (e.g. `WebGpu` -> `Software2d`
    /// after device loss), returning `(actual_backend, actual_width, actual_height)`.
    fn recreate_pixel_surface(
        &mut self,
        handle: PixelSurfaceHandle,
        requested: PixelBackend,
        width: u32,
        height: u32,
    ) -> Result<(PixelBackend, u32, u32), String>;

    /// Paint a solid/study frame onto an active pixel surface.
    fn paint_pixel(
        &mut self,
        handle: PixelSurfaceHandle,
        color: u32,
    ) -> Result<(), PixelPresentError>;

    /// Resize the backing swapchain / software buffer of an active pixel surface.
    fn resize_pixel(
        &mut self,
        handle: PixelSurfaceHandle,
        width: u32,
        height: u32,
    ) -> Result<(), PixelPresentError>;

    /// Update a native window's title and resizability from `DisplayCmd::UpdateSurfaceChrome`.
    fn set_window_chrome(&mut self, handle: PixelSurfaceHandle, chrome: &WindowChromeSpec);

    /// Update a native window's outer/inner geometry from `DisplayCmd::Geometry`.
    fn set_window_geometry(&mut self, handle: PixelSurfaceHandle, rect: Rect, state: WindowState);

    /// Focus / raise a native window.
    fn focus_window(&mut self, handle: PixelSurfaceHandle);

    /// Destroy a native surface window (or release its pixel/document view in Desktop mode).
    fn destroy_surface(&mut self, handle: PixelSurfaceHandle, mode: WindowingMode);
}

/// Tracked state of one mapped OS GUI surface (`Pixel` or sandboxed `Document`).
#[derive(Clone, Debug)]
pub struct SurfaceRecord {
    pub surface_id: SurfaceId,
    pub owner_pid: u32,
    pub role: SurfaceRole,
    pub rect: Rect,
    pub generation: u32,
    pub is_pixel: bool,
    pub app_id: Option<String>,
    pub handle: Option<PixelSurfaceHandle>,
    pub backend: Option<PixelBackend>,
    pub lost: bool,
    pub title: String,
    pub a11y: Option<A11y>,
    pub last_color: Option<u32>,
    /// Per-surface secret capability token authenticating WebView -> Host IPC frames.
    pub ipc_token: Option<String>,
    /// Per-surface secret non-enumerable `window[dispatch_hook]` name for Host -> WebView scripts.
    pub dispatch_hook: Option<String>,
    /// True once `/bridge.js` signals `DocumentIpcPayload::Ready`.
    pub doc_ready: bool,
    /// Queued dispatch scripts awaiting initial `DocumentIpcPayload::Ready`.
    pub pending_scripts: Vec<String>,
    /// Surface-local `asset_id -> kernel pin_id` map populated strictly by `DisplayCmd::StreamAsset`.
    pub asset_pins: HashMap<u64, u64>,
}

/// Core window manager driving `DisplayCmd` / `NativePixelCmd`, sandboxed Document IPC, and native
/// host input in both `Desktop` and `Rootless` modes.
pub struct NativeWindowManager<B: WindowHostBackend, K: KernelGuiBridge> {
    pub mode: WindowingMode,
    pub preferred_backend: PreferredPixelBackend,
    pub exit_on_last_window: bool,
    pub viewport: Rect,
    pub theme: String,
    pub backend: B,
    pub kernel: K,
    surfaces: HashMap<SurfaceId, SurfaceRecord>,
    handle_to_surface: HashMap<PixelSurfaceHandle, SurfaceId>,
    focused_surface: Option<SurfaceId>,
    ever_mapped_window: bool,
    exit_requested: bool,
}

impl<B: WindowHostBackend, K: KernelGuiBridge> NativeWindowManager<B, K> {
    pub fn new(
        mode: WindowingMode,
        preferred_backend: PreferredPixelBackend,
        viewport: Rect,
        exit_on_last_window: bool,
        backend: B,
        kernel: K,
    ) -> Self {
        Self {
            mode,
            preferred_backend,
            exit_on_last_window,
            viewport,
            theme: "light".to_string(),
            backend,
            kernel,
            surfaces: HashMap::new(),
            handle_to_surface: HashMap::new(),
            focused_surface: None,
            ever_mapped_window: false,
            exit_requested: false,
        }
    }

    pub fn surface(&self, surface_id: SurfaceId) -> Option<&SurfaceRecord> {
        self.surfaces.get(&surface_id)
    }

    pub fn surface_for_handle(&self, handle: PixelSurfaceHandle) -> Option<SurfaceId> {
        self.handle_to_surface.get(&handle).copied()
    }

    pub fn focused_surface(&self) -> Option<SurfaceId> {
        self.focused_surface
    }

    pub fn surface_count(&self) -> usize {
        self.surfaces.len()
    }

    pub fn should_exit(&self) -> bool {
        self.exit_requested
            || (self.mode == WindowingMode::Rootless
                && self.exit_on_last_window
                && self.ever_mapped_window
                && self.surfaces.is_empty())
    }

    pub fn request_exit(&mut self) {
        self.exit_requested = true;
    }

    /// Broadcast a theme change (`"light"` or `"dark"`) to all live Document surfaces.
    pub fn set_theme(&mut self, theme: &str) {
        let next = if theme == "dark" { "dark" } else { "light" };
        self.theme = next.to_string();
        let targets: Vec<SurfaceId> = self.surfaces.keys().copied().collect();
        for sid in targets {
            if let Some(hook) = self
                .surfaces
                .get(&sid)
                .and_then(|r| r.dispatch_hook.clone())
            {
                let js = build_dispatch_theme_js(&hook, next);
                self.dispatch_script_to_surface(sid, js);
            }
        }
    }

    fn dispatch_script_to_surface(&mut self, surface_id: SurfaceId, js: String) {
        let Some(record) = self.surfaces.get_mut(&surface_id) else {
            return;
        };
        if record.is_pixel {
            return;
        }
        let Some(handle) = record.handle else {
            return;
        };
        if !record.doc_ready {
            if record.pending_scripts.len() < 1024 {
                record.pending_scripts.push(js);
            }
            return;
        }
        self.backend.eval_document_script(handle, &js);
    }

    /// Process a single [`NativeGuiEvent`] emitted by `os-native`.
    pub fn handle_kernel_event(&mut self, event: NativeGuiEvent) {
        match event {
            NativeGuiEvent::Display(cmd) => self.handle_display_cmd(cmd),
            NativeGuiEvent::Pixel(cmd) => self.handle_pixel_cmd(cmd),
        }
    }

    fn handle_display_cmd(&mut self, cmd: DisplayCmd) {
        match cmd {
            DisplayCmd::Map {
                surface_id,
                owner_pid,
                role,
                rect,
                document,
                app_id,
                generation,
            } => {
                let is_pixel = document.is_none();
                let title = app_id
                    .clone()
                    .unwrap_or_else(|| format!("OS Surface {surface_id}"));
                let mut record = SurfaceRecord {
                    surface_id,
                    owner_pid,
                    role,
                    rect,
                    generation,
                    is_pixel,
                    app_id,
                    handle: None,
                    backend: None,
                    lost: false,
                    title: title.clone(),
                    a11y: None,
                    last_color: None,
                    ipc_token: None,
                    dispatch_hook: None,
                    doc_ready: false,
                    pending_scripts: Vec::new(),
                    asset_pins: HashMap::new(),
                };

                if let Some(verified_doc) = document {
                    match PreparedDocumentBundle::prepare(surface_id, &verified_doc, &self.theme) {
                        Ok(prepared) => {
                            record.ipc_token = Some(prepared.ipc_token.clone());
                            record.dispatch_hook = Some(prepared.dispatch_hook.clone());
                            match self.backend.create_document_surface(
                                surface_id,
                                &title,
                                rect,
                                prepared,
                                self.mode,
                            ) {
                                Ok(handle) => {
                                    record.handle = Some(handle);
                                    self.handle_to_surface.insert(handle, surface_id);
                                    self.ever_mapped_window = true;
                                    if self.focused_surface.is_none() {
                                        self.focused_surface = Some(surface_id);
                                    }
                                    self.surfaces.insert(surface_id, record);
                                }
                                Err(err) => {
                                    eprintln!(
                                        "os-native-gui: failed to create Document WebView for surface {surface_id}: {err}"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            eprintln!(
                                "os-native-gui: rejected unverified Document bundle for surface {surface_id}: {err}"
                            );
                        }
                    }
                } else {
                    let requested = self.preferred_backend.initial_request();
                    match self.backend.create_pixel_surface(
                        surface_id,
                        &title,
                        rect,
                        requested,
                        self.mode,
                    ) {
                        Ok((handle, actual_backend, actual_w, actual_h)) => {
                            record.handle = Some(handle);
                            record.backend = Some(actual_backend);
                            record.rect.width = actual_w;
                            record.rect.height = actual_h;
                            self.handle_to_surface.insert(handle, surface_id);
                            self.ever_mapped_window = true;
                            if self.focused_surface.is_none() {
                                self.focused_surface = Some(surface_id);
                            }
                            self.surfaces.insert(surface_id, record);
                            let _ = self.kernel.inject_display(
                                owner_pid,
                                DisplayEvent::SurfaceReady {
                                    surface_id,
                                    generation,
                                    backend: actual_backend,
                                    width: actual_w,
                                    height: actual_h,
                                },
                            );
                        }
                        Err(reason) => {
                            record.lost = true;
                            self.surfaces.insert(surface_id, record);
                            let _ = self.kernel.inject_display(
                                owner_pid,
                                DisplayEvent::SurfaceDeviceLost {
                                    surface_id,
                                    generation,
                                    reason: truncate_reason(&reason),
                                    fallback: PixelBackend::Software2d,
                                },
                            );
                        }
                    }
                }
            }

            DisplayCmd::DocumentReply { surface_id, text } => {
                if let Some(hook) = self
                    .surfaces
                    .get(&surface_id)
                    .and_then(|r| r.dispatch_hook.clone())
                {
                    let js = build_dispatch_message_js(&hook, &text);
                    self.dispatch_script_to_surface(surface_id, js);
                }
            }

            DisplayCmd::StreamAsset {
                surface_id,
                owner_pid,
                asset_id,
                mime,
                mode,
                pin_id,
                size,
            } => {
                let Some((hook, valid_owner)) = self.surfaces.get_mut(&surface_id).map(|rec| {
                    let ok = !rec.is_pixel && rec.owner_pid == owner_pid;
                    if ok {
                        rec.asset_pins.insert(asset_id, pin_id);
                    }
                    (rec.dispatch_hook.clone(), ok)
                }) else {
                    return;
                };
                if !valid_owner {
                    return;
                }
                let Some(hook) = hook else {
                    return;
                };
                match mode {
                    AssetStreamMode::RangePull => {
                        let js = build_dispatch_asset_ready_js(&hook, asset_id, &mime, size);
                        self.dispatch_script_to_surface(surface_id, js);
                    }
                    AssetStreamMode::Blob => {
                        let mut offset = 0u64;
                        let mut error: Option<&str> = None;
                        while offset < size {
                            let len = (size - offset).min(u64::from(EAGER_ASSET_STREAM_CHUNK)) as u32;
                            match self
                                .kernel
                                .read_pinned_asset(pin_id, surface_id, offset, len)
                            {
                                Ok(chunk) if chunk.is_empty() => break,
                                Ok(chunk) => {
                                    offset = offset.saturating_add(chunk.len() as u64);
                                    let js =
                                        build_dispatch_asset_chunk_js(&hook, asset_id, &mime, &chunk);
                                    self.dispatch_script_to_surface(surface_id, js);
                                }
                                Err(_) => {
                                    error = Some("EIO");
                                    break;
                                }
                            }
                        }
                        let eof_js = build_dispatch_asset_eof_js(&hook, asset_id, &mime, error);
                        self.dispatch_script_to_surface(surface_id, eof_js);
                    }
                }
            }

            DisplayCmd::ReleaseAsset {
                surface_id,
                asset_id,
            } => {
                if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                    if let Some(aid) = asset_id {
                        rec.asset_pins.remove(&aid);
                    } else {
                        rec.asset_pins.clear();
                    }
                }
            }

            DisplayCmd::LaunchApp { app_id } => {
                if let Some(argv) = builtin_app_launch_argv(&app_id)
                    && let Err(e) = self.kernel.launch_builtin_app(argv.clone())
                {
                    eprintln!("os-native-gui: failed to launch app '{app_id}' ({argv:?}): {e:?}");
                }
            }

            DisplayCmd::RecreatePixelCanvas {
                surface_id,
                generation,
                width,
                height,
                backend: requested,
            } => {
                let Some(record) = self.surfaces.get_mut(&surface_id) else {
                    return;
                };
                if !record.is_pixel || generation <= record.generation {
                    return;
                }
                let owner_pid = record.owner_pid;
                let title = record.title.clone();
                let rect = Rect {
                    x: record.rect.x,
                    y: record.rect.y,
                    width: width.max(1),
                    height: height.max(1),
                };
                let recreate_res = if let Some(handle) = record.handle {
                    self.backend
                        .recreate_pixel_surface(handle, requested, rect.width, rect.height)
                        .map(|(b, w, h)| (handle, b, w, h))
                } else {
                    self.backend
                        .create_pixel_surface(surface_id, &title, rect, requested, self.mode)
                };
                match recreate_res {
                    Ok((handle, actual_backend, actual_w, actual_h)) => {
                        record.handle = Some(handle);
                        record.generation = generation;
                        record.backend = Some(actual_backend);
                        record.lost = false;
                        record.rect.width = actual_w;
                        record.rect.height = actual_h;
                        self.handle_to_surface.insert(handle, surface_id);
                        let _ = self.kernel.inject_display(
                            owner_pid,
                            DisplayEvent::SurfaceReady {
                                surface_id,
                                generation,
                                backend: actual_backend,
                                width: actual_w,
                                height: actual_h,
                            },
                        );
                    }
                    Err(reason) => {
                        record.generation = generation;
                        record.lost = true;
                        let _ = self.kernel.inject_display(
                            owner_pid,
                            DisplayEvent::SurfaceDeviceLost {
                                surface_id,
                                generation,
                                reason: truncate_reason(&reason),
                                fallback: PixelBackend::Software2d,
                            },
                        );
                    }
                }
            }

            DisplayCmd::Geometry {
                surface_id,
                rect,
                state,
                ..
            } => {
                if let Some(record) = self.surfaces.get_mut(&surface_id) {
                    record.rect = rect;
                    if let Some(handle) = record.handle
                        && self.mode == WindowingMode::Rootless
                    {
                        self.backend.set_window_geometry(handle, rect, state);
                    }
                }
            }

            DisplayCmd::UpdateSurfaceChrome { surface_id, chrome } => {
                if let Some(record) = self.surfaces.get_mut(&surface_id) {
                    if !chrome.title.is_empty() {
                        record.title = chrome.title.clone();
                    }
                    if let Some(handle) = record.handle
                        && self.mode == WindowingMode::Rootless
                    {
                        self.backend.set_window_chrome(handle, &chrome);
                    }
                }
            }

            DisplayCmd::SetA11y { surface_id, a11y } => {
                if let Some(record) = self.surfaces.get_mut(&surface_id) {
                    record.a11y = Some(a11y);
                }
            }

            DisplayCmd::Focus { surface_id, .. } => {
                self.focused_surface = surface_id;
                if let Some(sid) = surface_id
                    && let Some(handle) = self.surfaces.get(&sid).and_then(|r| r.handle)
                    && self.mode == WindowingMode::Rootless
                {
                    self.backend.focus_window(handle);
                }
            }

            DisplayCmd::Unmap { surface_id } => {
                if let Some(removed) = self.surfaces.remove(&surface_id)
                    && let Some(handle) = removed.handle
                {
                    self.handle_to_surface.remove(&handle);
                    self.backend.destroy_surface(handle, self.mode);
                }
                if self.focused_surface == Some(surface_id) {
                    self.focused_surface = self.surfaces.keys().copied().next();
                }
            }

            DisplayCmd::SeatReset => {
                let drained: Vec<SurfaceRecord> = self.surfaces.drain().map(|(_, v)| v).collect();
                self.handle_to_surface.clear();
                self.focused_surface = None;
                for rec in drained {
                    if let Some(handle) = rec.handle {
                        self.backend.destroy_surface(handle, self.mode);
                    }
                }
            }

            _ => {}
        }
    }

    fn handle_pixel_cmd(&mut self, cmd: NativePixelCmd) {
        match cmd {
            NativePixelCmd::Paint {
                surface_id,
                owner_pid,
                generation,
                color,
            } => {
                let Some(record) = self.surfaces.get_mut(&surface_id) else {
                    return;
                };
                if !record.is_pixel
                    || record.lost
                    || record.owner_pid != owner_pid
                    || record.generation != generation
                {
                    return;
                }
                let Some(handle) = record.handle else {
                    return;
                };
                record.last_color = Some(color);
                match self.backend.paint_pixel(handle, color) {
                    Ok(()) => {}
                    Err(PixelPresentError::DeviceLost(reason)) => {
                        record.lost = true;
                        let _ = self.kernel.inject_display(
                            owner_pid,
                            DisplayEvent::SurfaceDeviceLost {
                                surface_id,
                                generation,
                                reason: truncate_reason(&reason),
                                fallback: PixelBackend::Software2d,
                            },
                        );
                    }
                    Err(PixelPresentError::PresentFailed(err)) => {
                        eprintln!(
                            "os-native-gui: paint_pixel surface {surface_id} gen {generation} failed: {err}"
                        );
                    }
                }
            }
            NativePixelCmd::Resize {
                surface_id,
                owner_pid,
                width,
                height,
            } => {
                let Some(record) = self.surfaces.get_mut(&surface_id) else {
                    return;
                };
                if !record.is_pixel || record.lost || record.owner_pid != owner_pid {
                    return;
                }
                let Some(handle) = record.handle else {
                    return;
                };
                let w = width.max(1);
                let h = height.max(1);
                record.rect.width = w;
                record.rect.height = h;
                if let Err(PixelPresentError::DeviceLost(reason)) =
                    self.backend.resize_pixel(handle, w, h)
                {
                    let generation = record.generation;
                    record.lost = true;
                    let _ = self.kernel.inject_display(
                        owner_pid,
                        DisplayEvent::SurfaceDeviceLost {
                            surface_id,
                            generation,
                            reason: truncate_reason(&reason),
                            fallback: PixelBackend::Software2d,
                        },
                    );
                }
            }
        }
    }

    /// Authenticate and handle an IPC JSON frame emitted by a sandboxed Document WebView.
    pub fn on_document_ipc(&mut self, handle: PixelSurfaceHandle, raw: &str) {
        let Some(surface_id) = self.handle_to_surface.get(&handle).copied() else {
            return;
        };
        let Some((expected_token, dispatch_hook)) = self.surfaces.get(&surface_id).and_then(|r| {
            if r.is_pixel {
                None
            } else {
                Some((r.ipc_token.clone()?, r.dispatch_hook.clone()?))
            }
        }) else {
            return;
        };

        let Ok(payload) = parse_document_ipc(&expected_token, raw) else {
            return;
        };

        match payload {
            DocumentIpcPayload::Ready => {
                let queued = if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                    rec.doc_ready = true;
                    std::mem::take(&mut rec.pending_scripts)
                } else {
                    Vec::new()
                };
                for script in queued {
                    self.backend.eval_document_script(handle, &script);
                }
            }
            DocumentIpcPayload::Message { text } => {
                let _ = self
                    .kernel
                    .inject_input(InputEvent::DocumentMessage { surface_id, text });
            }
            DocumentIpcPayload::Control { serial, event } => {
                let accepted = match event.into_input_event(surface_id) {
                    Some(input_ev) => {
                        if matches!(
                            input_ev,
                            InputEvent::FocusRequest { .. } | InputEvent::PointerDown { .. }
                        ) {
                            self.focused_surface = Some(surface_id);
                        }
                        self.kernel.inject_input(input_ev).is_ok()
                    }
                    None => false,
                };
                let ack_js = build_dispatch_control_ack_js(&dispatch_hook, serial, accepted);
                self.dispatch_script_to_surface(surface_id, ack_js);
            }
            DocumentIpcPayload::AssetRead {
                req_id,
                asset_id,
                offset,
                length,
            } => {
                let pin_id = self
                    .surfaces
                    .get(&surface_id)
                    .and_then(|r| r.asset_pins.get(&asset_id).copied());
                let js = match pin_id {
                    Some(pid) => {
                        match self
                            .kernel
                            .read_pinned_asset(pid, surface_id, offset, length)
                        {
                            Ok(bytes) => {
                                build_dispatch_asset_range_js(&dispatch_hook, req_id, Ok(&bytes))
                            }
                            Err(errno) => {
                                let code = format!("{errno:?}");
                                build_dispatch_asset_range_js(&dispatch_hook, req_id, Err(&code))
                            }
                        }
                    }
                    None => build_dispatch_asset_range_js(&dispatch_hook, req_id, Err("ENOENT")),
                };
                self.dispatch_script_to_surface(surface_id, js);
            }
        }
    }

    /// Resolve the target OS surface for a native window handle (handles both Rootless per-surface
    /// windows and Desktop single-window mode).
    fn resolve_target_surface(&self, handle: PixelSurfaceHandle) -> Option<SurfaceId> {
        if let Some(sid) = self.handle_to_surface.get(&handle).copied() {
            return Some(sid);
        }
        if self.mode == WindowingMode::Desktop {
            return self
                .focused_surface
                .or_else(|| self.surfaces.keys().copied().next());
        }
        None
    }

    /// Route a native window close request to compositor (or request Desktop host exit).
    pub fn on_window_close_requested(&mut self, handle: PixelSurfaceHandle) {
        if self.mode == WindowingMode::Desktop {
            self.exit_requested = true;
            return;
        }
        if let Some(surface_id) = self.resolve_target_surface(handle) {
            let _ = self.kernel.inject_input(InputEvent::ChromeAction {
                surface_id,
                state: None,
            });
        }
    }

    /// Route a native window resize event (updates swapchain/buffer + notifies compositor).
    pub fn on_window_resized(&mut self, handle: PixelSurfaceHandle, width: u32, height: u32) {
        let w = width.max(1);
        let h = height.max(1);
        if self.mode == WindowingMode::Desktop {
            self.viewport.width = w;
            self.viewport.height = h;
            let _ = self.kernel.inject_input(InputEvent::Viewport {
                bounds: self.viewport,
                mode: DragMode::LocalLease,
            });
        }
        if let Some(surface_id) = self.resolve_target_surface(handle)
            && let Some(record) = self.surfaces.get_mut(&surface_id)
        {
            record.rect.width = w;
            record.rect.height = h;
            if record.is_pixel
                && !record.lost
                && let Some(surf_handle) = record.handle
                && let Err(PixelPresentError::DeviceLost(reason)) =
                    self.backend.resize_pixel(surf_handle, w, h)
            {
                let owner_pid = record.owner_pid;
                let generation = record.generation;
                record.lost = true;
                let _ = self.kernel.inject_display(
                    owner_pid,
                    DisplayEvent::SurfaceDeviceLost {
                        surface_id,
                        generation,
                        reason: truncate_reason(&reason),
                        fallback: PixelBackend::Software2d,
                    },
                );
            }
        }
    }

    /// Route a native window focus change.
    pub fn on_window_focused(&mut self, handle: PixelSurfaceHandle, focused: bool) {
        if !focused {
            return;
        }
        if let Some(surface_id) = self.resolve_target_surface(handle) {
            self.focused_surface = Some(surface_id);
            let _ = self
                .kernel
                .inject_input(InputEvent::FocusRequest { surface_id });
        }
    }

    /// Route a native pointer button press (for Pixel windows; Document windows route trusted
    /// DOM pointer events through `/bridge.js`).
    pub fn on_pointer_down(
        &mut self,
        handle: PixelSurfaceHandle,
        x: i32,
        y: i32,
        button: i16,
        timestamp_ms: u64,
    ) {
        if let Some(surface_id) = self.resolve_target_surface(handle)
            && self.surfaces.get(&surface_id).is_some_and(|r| r.is_pixel)
        {
            self.focused_surface = Some(surface_id);
            let _ = self
                .kernel
                .inject_input(pointer_down(surface_id, x, y, button, timestamp_ms));
        }
    }

    /// Route a native pointer move (Pixel windows).
    pub fn on_pointer_move(&mut self, handle: PixelSurfaceHandle, x: i32, y: i32) {
        if let Some(surface_id) = self.resolve_target_surface(handle)
            && self.surfaces.get(&surface_id).is_some_and(|r| r.is_pixel)
        {
            let _ = self.kernel.inject_input(InputEvent::PointerMove {
                surface_id,
                pointer_id: 1,
                x,
                y,
            });
        }
    }

    /// Route a native pointer button release (Pixel windows).
    pub fn on_pointer_up(&mut self, handle: PixelSurfaceHandle, x: i32, y: i32, button: i16) {
        if let Some(surface_id) = self.resolve_target_surface(handle)
            && self.surfaces.get(&surface_id).is_some_and(|r| r.is_pixel)
        {
            let _ = self.kernel.inject_input(InputEvent::PointerUp {
                surface_id,
                pointer_id: 1,
                button,
                x,
                y,
                canceled: false,
            });
        }
    }

    /// Route a native keyboard press (Pixel windows).
    pub fn on_key_down(&mut self, handle: PixelSurfaceHandle, input: KeyInput) {
        if let Some(surface_id) = self.resolve_target_surface(handle)
            && self.surfaces.get(&surface_id).is_some_and(|r| r.is_pixel)
        {
            let _ = self
                .kernel
                .inject_input(key_event_to_input(surface_id, input));
        }
    }

    /// Repaint the last submitted color on a Pixel window (e.g. `Event::RedrawRequested`).
    pub fn on_redraw_requested(&mut self, handle: PixelSurfaceHandle) {
        if let Some(surface_id) = self.resolve_target_surface(handle)
            && let Some(record) = self.surfaces.get(&surface_id)
            && record.is_pixel
            && !record.lost
            && let (Some(surf_handle), Some(color)) = (record.handle, record.last_color)
        {
            let owner_pid = record.owner_pid;
            let generation = record.generation;
            if let Err(PixelPresentError::DeviceLost(reason)) =
                self.backend.paint_pixel(surf_handle, color)
            {
                if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                    rec.lost = true;
                }
                let _ = self.kernel.inject_display(
                    owner_pid,
                    DisplayEvent::SurfaceDeviceLost {
                        surface_id,
                        generation,
                        reason: truncate_reason(&reason),
                        fallback: PixelBackend::Software2d,
                    },
                );
            }
        }
    }
}

fn truncate_reason(raw: &str) -> String {
    raw.chars().take(256).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use os_gui_proto::{DocumentBundle, DocumentSource, sha384_hex, verify_document};

    #[derive(Default)]
    struct MockKernel {
        inputs: Vec<InputEvent>,
        displays: Vec<(u32, DisplayEvent)>,
        pinned_assets: HashMap<(u64, SurfaceId), Vec<u8>>,
        launched_apps: Vec<String>,
    }

    impl KernelGuiBridge for MockKernel {
        fn inject_input(&mut self, event: InputEvent) -> Result<(), Errno> {
            self.inputs.push(event);
            Ok(())
        }

        fn inject_display(&mut self, pid: u32, event: DisplayEvent) -> Result<(), Errno> {
            self.displays.push((pid, event));
            Ok(())
        }

        fn read_pinned_asset(
            &mut self,
            pin_id: u64,
            surface_id: SurfaceId,
            offset: u64,
            length: u32,
        ) -> Result<Vec<u8>, Errno> {
            let data = self
                .pinned_assets
                .get(&(pin_id, surface_id))
                .ok_or(Errno::ENOENT)?;
            let start = (offset as usize).min(data.len());
            let end = start.saturating_add(length as usize).min(data.len());
            Ok(data[start..end].to_vec())
        }

        fn launch_builtin_app(&mut self, argv: Vec<String>) -> Result<u32, Errno> {
            self.launched_apps.push(argv.join(" "));
            Ok(100 + self.launched_apps.len() as u32)
        }
    }

    #[derive(Default)]
    struct MockBackend {
        next_handle: u64,
        fail_webgpu_init: bool,
        lose_next_paint: bool,
        created: Vec<(PixelSurfaceHandle, SurfaceId, PixelBackend, u32, u32)>,
        created_docs: Vec<(PixelSurfaceHandle, SurfaceId, String)>,
        eval_scripts: Vec<(PixelSurfaceHandle, String)>,
        recreated: Vec<(PixelSurfaceHandle, PixelBackend, u32, u32)>,
        painted: Vec<(PixelSurfaceHandle, u32)>,
        resized: Vec<(PixelSurfaceHandle, u32, u32)>,
        chrome_titles: Vec<(PixelSurfaceHandle, String)>,
        destroyed: Vec<PixelSurfaceHandle>,
    }

    impl WindowHostBackend for MockBackend {
        fn create_pixel_surface(
            &mut self,
            surface_id: SurfaceId,
            _title: &str,
            rect: Rect,
            requested: PixelBackend,
            _mode: WindowingMode,
        ) -> Result<(PixelSurfaceHandle, PixelBackend, u32, u32), String> {
            let actual = if requested == PixelBackend::WebGpu && self.fail_webgpu_init {
                PixelBackend::Software2d
            } else {
                requested
            };
            self.next_handle += 1;
            let handle = PixelSurfaceHandle(self.next_handle);
            let w = rect.width.max(1);
            let h = rect.height.max(1);
            self.created.push((handle, surface_id, actual, w, h));
            Ok((handle, actual, w, h))
        }

        fn create_document_surface(
            &mut self,
            surface_id: SurfaceId,
            _title: &str,
            _rect: Rect,
            bundle: PreparedDocumentBundle,
            _mode: WindowingMode,
        ) -> Result<PixelSurfaceHandle, String> {
            self.next_handle += 1;
            let handle = PixelSurfaceHandle(self.next_handle);
            self.created_docs
                .push((handle, surface_id, bundle.origin_host));
            Ok(handle)
        }

        fn eval_document_script(&mut self, handle: PixelSurfaceHandle, script: &str) {
            self.eval_scripts.push((handle, script.to_string()));
        }

        fn recreate_pixel_surface(
            &mut self,
            handle: PixelSurfaceHandle,
            requested: PixelBackend,
            width: u32,
            height: u32,
        ) -> Result<(PixelBackend, u32, u32), String> {
            self.recreated.push((handle, requested, width, height));
            Ok((requested, width, height))
        }

        fn paint_pixel(
            &mut self,
            handle: PixelSurfaceHandle,
            color: u32,
        ) -> Result<(), PixelPresentError> {
            if std::mem::take(&mut self.lose_next_paint) {
                return Err(PixelPresentError::DeviceLost(
                    "simulated vulkan lost".into(),
                ));
            }
            self.painted.push((handle, color));
            Ok(())
        }

        fn resize_pixel(
            &mut self,
            handle: PixelSurfaceHandle,
            width: u32,
            height: u32,
        ) -> Result<(), PixelPresentError> {
            self.resized.push((handle, width, height));
            Ok(())
        }

        fn set_window_chrome(&mut self, handle: PixelSurfaceHandle, chrome: &WindowChromeSpec) {
            self.chrome_titles.push((handle, chrome.title.clone()));
        }

        fn set_window_geometry(
            &mut self,
            _handle: PixelSurfaceHandle,
            _rect: Rect,
            _state: WindowState,
        ) {
        }

        fn focus_window(&mut self, _handle: PixelSurfaceHandle) {}

        fn destroy_surface(&mut self, handle: PixelSurfaceHandle, _mode: WindowingMode) {
            self.destroyed.push(handle);
        }
    }

    fn make_verified_doc(label: &str) -> os_gui_proto::VerifiedDocument {
        let raw = serde_json::to_vec(&DocumentBundle {
            html: format!("<main>{label}</main>"),
            css: "main { display: block; }".into(),
            js: format!("console.log('{label}');"),
        })
        .unwrap();
        verify_document(
            &DocumentSource {
                bundle_path: format!("/usr/share/gui/{label}.json"),
                expected_sha384: sha384_hex(&raw),
            },
            &raw,
        )
        .unwrap()
    }

    #[test]
    fn rootless_pixel_lifecycle_generation_fence_device_loss_and_input_routing() {
        let viewport = Rect {
            x: 0,
            y: 0,
            width: 1280,
            height: 800,
        };
        let mut wm = NativeWindowManager::new(
            WindowingMode::Rootless,
            PreferredPixelBackend::Auto,
            viewport,
            true,
            MockBackend::default(),
            MockKernel::default(),
        );

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 42,
            owner_pid: 7,
            role: SurfaceRole::Window,
            rect: Rect {
                x: 40,
                y: 50,
                width: 320,
                height: 240,
            },
            document: None,
            app_id: Some("gui-sample-pixel".into()),
            generation: 1,
        }));
        assert_eq!(wm.surface_count(), 1);
        let handle = wm.surface(42).unwrap().handle.unwrap();

        wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Paint {
            surface_id: 42,
            owner_pid: 99,
            generation: 1,
            color: 0xff0000,
        }));
        wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Paint {
            surface_id: 42,
            owner_pid: 7,
            generation: 2,
            color: 0xff0000,
        }));
        assert!(wm.backend.painted.is_empty());

        wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Paint {
            surface_id: 42,
            owner_pid: 7,
            generation: 1,
            color: 0x297268,
        }));
        assert_eq!(wm.backend.painted, vec![(handle, 0x297268)]);

        wm.backend.lose_next_paint = true;
        wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Paint {
            surface_id: 42,
            owner_pid: 7,
            generation: 1,
            color: 0x112233,
        }));
        assert!(wm.surface(42).unwrap().lost);

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::RecreatePixelCanvas {
            surface_id: 42,
            generation: 2,
            width: 320,
            height: 240,
            backend: PixelBackend::Software2d,
        }));
        assert!(!wm.surface(42).unwrap().lost);
        assert_eq!(wm.surface(42).unwrap().generation, 2);

        wm.on_pointer_down(handle, 12, 34, 0, 1000);
        wm.on_key_down(
            handle,
            KeyInput {
                key: "Delete".into(),
                code: "Delete".into(),
                ..Default::default()
            },
        );
        wm.on_window_resized(handle, 640, 480);
        wm.on_window_close_requested(handle);
        assert_eq!(wm.backend.resized, vec![(handle, 640, 480)]);

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Unmap {
            surface_id: 42,
        }));
        assert_eq!(wm.backend.destroyed, vec![handle]);
        assert!(wm.should_exit());
    }

    #[test]
    fn desktop_mode_viewport_resize_and_auto_software_fallback() {
        let mut backend = MockBackend::default();
        backend.fail_webgpu_init = true;
        let mut wm = NativeWindowManager::new(
            WindowingMode::Desktop,
            PreferredPixelBackend::Auto,
            Rect {
                x: 0,
                y: 0,
                width: 1024,
                height: 768,
            },
            true,
            backend,
            MockKernel::default(),
        );

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 10,
            owner_pid: 5,
            role: SurfaceRole::Window,
            rect: Rect {
                x: 0,
                y: 0,
                width: 1024,
                height: 768,
            },
            document: None,
            app_id: None,
            generation: 1,
        }));
        assert_eq!(
            wm.kernel.displays[0],
            (
                5,
                DisplayEvent::SurfaceReady {
                    surface_id: 10,
                    generation: 1,
                    backend: PixelBackend::Software2d,
                    width: 1024,
                    height: 768,
                }
            )
        );
        let handle = wm.surface(10).unwrap().handle.unwrap();
        wm.on_window_resized(handle, 1600, 900);
        assert_eq!(
            wm.kernel.inputs[0],
            InputEvent::Viewport {
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: 1600,
                    height: 900,
                },
                mode: DragMode::LocalLease,
            }
        );
        wm.on_window_close_requested(handle);
        assert!(wm.should_exit());
    }

    #[test]
    fn document_surface_ipc_auth_reply_queue_pinned_asset_range_and_launch_app() {
        let mut kernel = MockKernel::default();
        kernel
            .pinned_assets
            .insert((500, 88), b"0123456789abcdef".to_vec());
        let mut wm = NativeWindowManager::new(
            WindowingMode::Rootless,
            PreferredPixelBackend::Auto,
            Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            true,
            MockBackend::default(),
            kernel,
        );

        // 1. Map Document surface 88 (`preview`).
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 88,
            owner_pid: 12,
            role: SurfaceRole::Window,
            rect: Rect {
                x: 0,
                y: 0,
                width: 900,
                height: 600,
            },
            document: Some(make_verified_doc("preview")),
            app_id: Some("preview".into()),
            generation: 1,
        }));
        assert_eq!(wm.backend.created_docs.len(), 1);
        let handle = wm.surface(88).unwrap().handle.unwrap();
        let token = wm.surface(88).unwrap().ipc_token.clone().unwrap();

        // 2. DocumentReply arriving BEFORE Ready is queued and flushed on Ready!
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::DocumentReply {
            surface_id: 88,
            text: "early-reply".into(),
        }));
        assert!(wm.backend.eval_scripts.is_empty());

        // Spoofed token MUST be ignored!
        wm.on_document_ipc(
            handle,
            &serde_json::json!({
                "token": "0".repeat(32),
                "payload": { "type": "message", "text": "spoofed" }
            })
            .to_string(),
        );
        assert!(wm.kernel.inputs.is_empty());

        // Authentic Ready flushes the queued DocumentReply!
        wm.on_document_ipc(
            handle,
            &serde_json::json!({
                "token": token,
                "payload": { "type": "ready" }
            })
            .to_string(),
        );
        assert_eq!(wm.backend.eval_scripts.len(), 1);
        assert!(wm.backend.eval_scripts[0].1.contains("early-reply"));

        // 3. Control event emits InputEvent AND returns causal control-result ack.
        wm.on_document_ipc(
            handle,
            &serde_json::json!({
                "token": token,
                "payload": {
                    "type": "control",
                    "serial": 1,
                    "event": { "op": "pointer_down", "pointer_id": 1, "button": 0, "x": 10, "y": 20, "pressed_at": 42 }
                }
            })
            .to_string(),
        );
        assert!(matches!(
            wm.kernel.inputs[0],
            InputEvent::PointerDown {
                surface_id: 88,
                x: 10,
                y: 20,
                ..
            }
        ));
        assert!(wm.backend.eval_scripts.last().unwrap().1.contains("\"kind\":\"control-result\""));

        // 4. StreamAsset RangePull binds asset_id 7 -> kernel pin_id 500; AssetRead reads slice!
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::StreamAsset {
            surface_id: 88,
            owner_pid: 12,
            asset_id: 7,
            mime: "application/pdf".into(),
            mode: AssetStreamMode::RangePull,
            pin_id: 500,
            size: 16,
        }));
        assert!(wm.backend.eval_scripts.last().unwrap().1.contains("\"kind\":\"asset-ready\""));

        wm.on_document_ipc(
            handle,
            &serde_json::json!({
                "token": token,
                "payload": { "type": "asset_read", "req_id": 3, "asset_id": 7, "offset": 4, "length": 6 }
            })
            .to_string(),
        );
        let range_js = &wm.backend.eval_scripts.last().unwrap().1;
        assert!(range_js.contains("\"kind\":\"asset-range\""));
        assert!(range_js.contains(&crate::document::base64_encode(b"456789")));

        // Unknown asset_id (trying to guess raw kernel pin_id 500!) fails closed with ENOENT.
        wm.on_document_ipc(
            handle,
            &serde_json::json!({
                "token": token,
                "payload": { "type": "asset_read", "req_id": 4, "asset_id": 500, "offset": 0, "length": 4 }
            })
            .to_string(),
        );
        assert!(wm.backend.eval_scripts.last().unwrap().1.contains("\"error\":\"ENOENT\""));

        // 5. LaunchApp maps all built-in apps and ignores unknown IDs.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::LaunchApp {
            app_id: "terminal".into(),
        }));
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::LaunchApp {
            app_id: "evil-unlisted".into(),
        }));
        assert_eq!(wm.kernel.launched_apps, vec!["/usr/bin/terminal"]);
    }
}
