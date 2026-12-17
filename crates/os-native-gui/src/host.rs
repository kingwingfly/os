//! Headless-testable native window manager state machine bridging `os-native` (`NativeGuiEvent`,
//! `InputEvent`, `DisplayEvent`) and a pluggable [`WindowHostBackend`] (implemented by `tao` +
//! `wgpu`/`Software2d` in [`crate::runtime`] and by mock windows in unit tests).

use crate::config::{PreferredPixelBackend, WindowingMode};
use crate::input::{key_event_to_input, pointer_down};
use crate::pixel::PixelPresentError;
use os_abi::Errno;
use os_gui_proto::{
    A11y, DisplayCmd, DisplayEvent, DragMode, InputEvent, KeyInput, PixelBackend, Rect,
    SurfaceId, SurfaceRole, WindowChromeSpec, WindowState,
};
use os_native::{NativeGuiEvent, NativeOsHost, NativePixelCmd};
use std::collections::HashMap;
use std::sync::Arc;

/// Opaque native window / pixel surface identifier returned by [`WindowHostBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PixelSurfaceHandle(pub u64);

/// Abstract kernel GUI bridge (real [`NativeOsHost`] in production, recording mock in tests).
pub trait KernelGuiBridge {
    fn inject_input(&mut self, event: InputEvent) -> Result<(), Errno>;
    fn inject_display(&mut self, pid: u32, event: DisplayEvent) -> Result<(), Errno>;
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
}

/// Abstract native windowing and pixel presentation backend (implemented by `tao` + `wgpu`/
/// `softbuffer` in [`crate::runtime`] and by a deterministic mock backend in CI tests).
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

    /// Destroy a native surface window (or release its pixel renderer in Desktop mode).
    fn destroy_surface(&mut self, handle: PixelSurfaceHandle, mode: WindowingMode);
}

/// Tracked state of one mapped OS GUI surface.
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
}

/// Core Phase 2 window manager driving `DisplayCmd` / `NativePixelCmd` and native host input.
pub struct NativeWindowManager<B: WindowHostBackend, K: KernelGuiBridge> {
    pub mode: WindowingMode,
    pub preferred_backend: PreferredPixelBackend,
    pub exit_on_last_window: bool,
    pub viewport: Rect,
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
                };

                if is_pixel {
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
                } else {
                    // Phase 3 (#148) mounts sandboxed wry/WebKitGTK WebViews for Document surfaces.
                    self.surfaces.insert(surface_id, record);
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
            && record.is_pixel
            && !record.lost
            && let Some(surf_handle) = record.handle
        {
            record.rect.width = w;
            record.rect.height = h;
            if let Err(PixelPresentError::DeviceLost(reason)) =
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

    /// Route a native pointer button press.
    pub fn on_pointer_down(
        &mut self,
        handle: PixelSurfaceHandle,
        x: i32,
        y: i32,
        button: i16,
        timestamp_ms: u64,
    ) {
        if let Some(surface_id) = self.resolve_target_surface(handle) {
            self.focused_surface = Some(surface_id);
            let _ = self
                .kernel
                .inject_input(pointer_down(surface_id, x, y, button, timestamp_ms));
        }
    }

    /// Route a native pointer move.
    pub fn on_pointer_move(&mut self, handle: PixelSurfaceHandle, x: i32, y: i32) {
        if let Some(surface_id) = self.resolve_target_surface(handle) {
            let _ = self.kernel.inject_input(InputEvent::PointerMove {
                surface_id,
                pointer_id: 1,
                x,
                y,
            });
        }
    }

    /// Route a native pointer button release.
    pub fn on_pointer_up(&mut self, handle: PixelSurfaceHandle, x: i32, y: i32, button: i16) {
        if let Some(surface_id) = self.resolve_target_surface(handle) {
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

    /// Route a native keyboard press.
    pub fn on_key_down(&mut self, handle: PixelSurfaceHandle, input: KeyInput) {
        if let Some(surface_id) = self.resolve_target_surface(handle) {
            let _ = self
                .kernel
                .inject_input(key_event_to_input(surface_id, input));
        }
    }

    /// Repaint the last submitted color on a window (e.g. `Event::RedrawRequested`).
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

    #[derive(Default)]
    struct MockKernel {
        inputs: Vec<InputEvent>,
        displays: Vec<(u32, DisplayEvent)>,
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
    }

    #[derive(Default)]
    struct MockBackend {
        next_handle: u64,
        fail_webgpu_init: bool,
        lose_next_paint: bool,
        created: Vec<(PixelSurfaceHandle, SurfaceId, PixelBackend, u32, u32)>,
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
                return Err(PixelPresentError::DeviceLost("simulated vulkan lost".into()));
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

        // 1. Map Pixel surface gen 1 -> emits SurfaceReady gen 1 (WebGpu).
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
        assert_eq!(wm.kernel.displays.len(), 1);
        assert_eq!(
            wm.kernel.displays[0],
            (
                7,
                DisplayEvent::SurfaceReady {
                    surface_id: 42,
                    generation: 1,
                    backend: PixelBackend::WebGpu,
                    width: 320,
                    height: 240,
                }
            )
        );
        let handle = wm.surface(42).unwrap().handle.unwrap();

        // 2. Paint with wrong PID or wrong generation MUST be dropped; valid gen 1 paints!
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

        // 3. GPU device loss on paint -> emits SurfaceDeviceLost(fallback: Software2d), blocks
        //    further gen 1 paints, then RecreatePixelCanvas(gen 2, Software2d) recovers cleanly!
        wm.backend.lose_next_paint = true;
        wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Paint {
            surface_id: 42,
            owner_pid: 7,
            generation: 1,
            color: 0x112233,
        }));
        assert!(wm.surface(42).unwrap().lost);
        assert!(matches!(
            wm.kernel.displays.last().unwrap(),
            (
                7,
                DisplayEvent::SurfaceDeviceLost {
                    surface_id: 42,
                    generation: 1,
                    fallback: PixelBackend::Software2d,
                    ..
                }
            )
        ));

        // Stale gen 1 recreate MUST be ignored; gen 2 Software2d succeeds and emits SurfaceReady gen 2!
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::RecreatePixelCanvas {
            surface_id: 42,
            generation: 1,
            width: 320,
            height: 240,
            backend: PixelBackend::Software2d,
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
        assert_eq!(wm.surface(42).unwrap().backend, Some(PixelBackend::Software2d));
        assert_eq!(
            wm.kernel.displays.last().unwrap(),
            &(
                7,
                DisplayEvent::SurfaceReady {
                    surface_id: 42,
                    generation: 2,
                    backend: PixelBackend::Software2d,
                    width: 320,
                    height: 240,
                }
            )
        );

        // Paint on gen 2 succeeds!
        wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Paint {
            surface_id: 42,
            owner_pid: 7,
            generation: 2,
            color: 0x297268,
        }));
        assert_eq!(wm.backend.painted.len(), 2);

        // 4. Pointer, key, chrome, resize, and close routing.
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
        assert!(matches!(
            wm.kernel.inputs[0],
            InputEvent::PointerDown {
                surface_id: 42,
                x: 12,
                y: 34,
                ..
            }
        ));
        assert!(matches!(
            wm.kernel.inputs[1],
            InputEvent::Key { surface_id: 42, .. }
        ));
        assert_eq!(
            wm.kernel.inputs[2],
            InputEvent::ChromeAction {
                surface_id: 42,
                state: None
            }
        );

        // 5. Unmap destroys native window and marks rootless host ready to exit!
        assert!(!wm.should_exit());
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
        // Automatic fallback reports Software2d in SurfaceReady!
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

        // Desktop window resize emits Viewport AND resizes pixel surface.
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
        assert_eq!(wm.backend.resized, vec![(handle, 1600, 900)]);

        // Closing the single Desktop window requests clean host exit.
        assert!(!wm.should_exit());
        wm.on_window_close_requested(handle);
        assert!(wm.should_exit());
    }
}
