//! Live Wayland/X11 `tao` + `wry`/WebKitGTK + `wgpu`/`Software2d` runtime connecting
//! `NativeOsHost` to [`NativeWindowManager`] (#148 Phases 2–4).

use crate::config::{NativeGuiCliConfig, WindowingMode};
use crate::desktop_shell::{
    DESKTOP_SHELL_CSP, DESKTOP_SHELL_SCHEME, PreparedDesktopShellBundle,
    is_allowed_desktop_shell_navigation,
};
use crate::document::{
    DOCUMENT_CSP, DOCUMENT_URI_SCHEME, PreparedDocumentBundle, is_allowed_surface_navigation,
};
use crate::host::{
    NativeHostKernelBridge, NativeWindowManager, PixelSurfaceHandle, SOFT_REBOOT_RESTART_DEADLINE,
    WindowHostBackend, attach_desktop_seat, recover_desktop_after_soft_reboot,
    start_desktop_graphical_session,
};
use crate::input::{mouse_button_code, now_ms, translate_key_input};
use crate::pixel::{NativePixelSurface, PixelPresentError};
use os_gui_proto::{
    DragMode, InputEvent, PixelBackend, PixelSceneFrame, Rect, SurfaceId, WindowChromeSpec,
    WindowState,
};
use os_native::{NativeGuiEvent, NativeOsHost, NativeSystemLifecycleEvent};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tao::dpi::{LogicalPosition, LogicalSize};
use tao::event::{ElementState, Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy, EventLoopWindowTarget};
use tao::keyboard::ModifiersState;
#[cfg(target_os = "linux")]
use tao::platform::unix::WindowExtUnix;
use tao::window::{Fullscreen, Window, WindowBuilder, WindowId};
use tokio::sync::mpsc;
#[cfg(target_os = "linux")]
use wry::WebViewBuilderExtUnix;
use wry::{NewWindowResponse, WebView, WebViewBuilder};

/// Custom wake events pushed onto the `tao` main thread from the kernel pump or WebView IPC.
#[derive(Debug)]
enum NativeGuiWake {
    KernelEvent(NativeGuiEvent),
    DocumentIpc {
        handle: PixelSurfaceHandle,
        raw: String,
    },
    DesktopShellIpc(String),
    SoftRebootRecovered(Result<(), String>),
    KernelChannelClosed,
}

struct LiveNativeWindow {
    window: Arc<Window>,
    pixel: Option<NativePixelSurface>,
    webview: Option<WebView>,
}

/// Real `tao` + `wry`/WebKitGTK + `wgpu`/`Software2d` implementation of [`WindowHostBackend`].
///
/// Safety: the raw `EventLoopWindowTarget` pointer is strictly valid only while inside
/// `EventLoop::run`'s closure on the main GUI thread, and `TaoWindowBackend` is never sent
/// off the main thread.
struct TaoWindowBackend {
    target: *const EventLoopWindowTarget<NativeGuiWake>,
    proxy: EventLoopProxy<NativeGuiWake>,
    next_handle: u64,
    desktop_window: Option<(PixelSurfaceHandle, Arc<Window>)>,
    desktop_shell_webview: Option<WebView>,
    desktop_shell_auth: Option<(String, String)>,
    windows: HashMap<PixelSurfaceHandle, LiveNativeWindow>,
    window_id_to_handle: HashMap<WindowId, PixelSurfaceHandle>,
}

impl TaoWindowBackend {
    fn new(
        target: &EventLoopWindowTarget<NativeGuiWake>,
        proxy: EventLoopProxy<NativeGuiWake>,
        mode: WindowingMode,
        viewport: Rect,
        active_user: &str,
    ) -> Result<Self, String> {
        let mut backend = Self {
            target: target as *const _,
            proxy,
            next_handle: 1,
            desktop_window: None,
            desktop_shell_webview: None,
            desktop_shell_auth: None,
            windows: HashMap::new(),
            window_id_to_handle: HashMap::new(),
        };
        if mode == WindowingMode::Desktop {
            let win = Arc::new(
                WindowBuilder::new()
                    .with_title("OS Desktop")
                    .with_inner_size(LogicalSize::new(viewport.width, viewport.height))
                    .build(target)
                    .map_err(|e| format!("create desktop tao window: {e}"))?,
            );
            let shell_bundle = PreparedDesktopShellBundle::prepare("light", active_user)?;
            let shell_auth = (
                shell_bundle.ipc_token.clone(),
                shell_bundle.dispatch_hook.clone(),
            );
            let shell_wv = backend.build_desktop_shell_webview(&win, shell_bundle)?;
            let handle = PixelSurfaceHandle(backend.next_handle);
            backend.next_handle += 1;
            backend.window_id_to_handle.insert(win.id(), handle);
            backend.windows.insert(
                handle,
                LiveNativeWindow {
                    window: Arc::clone(&win),
                    pixel: None,
                    webview: None,
                },
            );
            backend.desktop_window = Some((handle, win));
            backend.desktop_shell_webview = Some(shell_wv);
            backend.desktop_shell_auth = Some(shell_auth);
        }
        Ok(backend)
    }

    fn take_desktop_shell_auth(&mut self) -> Option<(String, String)> {
        self.desktop_shell_auth.take()
    }

    fn build_desktop_shell_webview(
        &self,
        window: &Window,
        bundle: PreparedDesktopShellBundle,
    ) -> Result<WebView, String> {
        let entry_url = bundle.entry_url();
        let nav_origin = bundle.origin_host.clone();
        let proto_bundle = Arc::new(bundle);
        let ipc_proxy = self.proxy.clone();

        let builder = WebViewBuilder::new()
            .with_incognito(true)
            .with_devtools(false)
            .with_custom_protocol(DESKTOP_SHELL_SCHEME.to_string(), move |_id, req| {
                let uri = req.uri().to_string();
                let (status, content_type, body) = proto_bundle.serve_request(&uri);
                wry::http::Response::builder()
                    .status(status)
                    .header("Content-Type", content_type)
                    .header("Content-Security-Policy", DESKTOP_SHELL_CSP)
                    .header("X-Content-Type-Options", "nosniff")
                    .header("Referrer-Policy", "no-referrer")
                    .header("Cache-Control", "no-store")
                    .body(Cow::Owned(body))
                    .unwrap_or_else(|_| {
                        wry::http::Response::builder()
                            .status(500)
                            .body(Cow::Borrowed(&b"Internal Error"[..]))
                            .unwrap()
                    })
            })
            .with_navigation_handler(move |url| {
                is_allowed_desktop_shell_navigation(&nav_origin, &url)
            })
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |req| {
                let _ = ipc_proxy.send_event(NativeGuiWake::DesktopShellIpc(req.into_body()));
            })
            .with_url(&entry_url);

        #[cfg(target_os = "linux")]
        {
            let vbox = window
                .default_vbox()
                .ok_or_else(|| "tao window missing default GTK vbox".to_string())?;
            builder
                .build_gtk(vbox)
                .map_err(|e| format!("wry desktop shell build_gtk: {e}"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            builder
                .build(window)
                .map_err(|e| format!("wry desktop shell build: {e}"))
        }
    }

    fn handle_for_window_id(&self, id: WindowId) -> Option<PixelSurfaceHandle> {
        self.window_id_to_handle.get(&id).copied()
    }

    fn target_ref(&self) -> &EventLoopWindowTarget<NativeGuiWake> {
        // SAFETY: `TaoWindowBackend` is constructed and used exclusively inside `EventLoop::run`.
        unsafe { &*self.target }
    }

    fn build_sandboxed_webview(
        &self,
        window: &Window,
        handle: PixelSurfaceHandle,
        bundle: PreparedDocumentBundle,
    ) -> Result<WebView, String> {
        let entry_url = bundle.entry_url();
        let nav_origin = bundle.origin_host.clone();
        let proto_bundle = Arc::new(bundle);
        let ipc_proxy = self.proxy.clone();

        let builder = WebViewBuilder::new()
            .with_incognito(true)
            .with_devtools(false)
            .with_custom_protocol(DOCUMENT_URI_SCHEME.to_string(), move |_id, req| {
                let uri = req.uri().to_string();
                let (status, content_type, body) = proto_bundle.serve_request(&uri);
                wry::http::Response::builder()
                    .status(status)
                    .header("Content-Type", content_type)
                    .header("Content-Security-Policy", DOCUMENT_CSP)
                    .header("X-Content-Type-Options", "nosniff")
                    .header("Referrer-Policy", "no-referrer")
                    .header("Cache-Control", "no-store")
                    .body(Cow::Owned(body))
                    .unwrap_or_else(|_| {
                        wry::http::Response::builder()
                            .status(500)
                            .body(Cow::Borrowed(&b"Internal Error"[..]))
                            .unwrap()
                    })
            })
            .with_navigation_handler(move |url| is_allowed_surface_navigation(&nav_origin, &url))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .with_ipc_handler(move |req| {
                let _ = ipc_proxy.send_event(NativeGuiWake::DocumentIpc {
                    handle,
                    raw: req.into_body(),
                });
            })
            .with_url(&entry_url);

        #[cfg(target_os = "linux")]
        {
            let vbox = window
                .default_vbox()
                .ok_or_else(|| "tao window missing default GTK vbox".to_string())?;
            builder
                .build_gtk(vbox)
                .map_err(|e| format!("wry build_gtk: {e}"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            builder
                .build(window)
                .map_err(|e| format!("wry build: {e}"))
        }
    }
}

impl WindowHostBackend for TaoWindowBackend {
    fn create_pixel_surface(
        &mut self,
        _surface_id: SurfaceId,
        title: &str,
        rect: Rect,
        requested: PixelBackend,
        mode: WindowingMode,
    ) -> Result<(PixelSurfaceHandle, PixelBackend, u32, u32), String> {
        let w = rect.width.max(1);
        let h = rect.height.max(1);

        if mode == WindowingMode::Desktop
            && let Some((handle, win)) = self.desktop_window.as_ref()
        {
            let inner = win.inner_size();
            let pw = inner.width.max(1);
            let ph = inner.height.max(1);
            let (surf, actual_backend) =
                NativePixelSurface::open(Arc::clone(win), requested, pw, ph)?;
            if let Some(entry) = self.windows.get_mut(handle) {
                entry.pixel = Some(surf);
            }
            return Ok((*handle, actual_backend, pw, ph));
        }

        let target = self.target_ref();
        let win = Arc::new(
            WindowBuilder::new()
                .with_title(title)
                .with_inner_size(LogicalSize::new(w, h))
                .build(target)
                .map_err(|e| format!("create rootless pixel tao window: {e}"))?,
        );
        let inner = win.inner_size();
        let pw = inner.width.max(1);
        let ph = inner.height.max(1);
        let (surf, actual_backend) = NativePixelSurface::open(Arc::clone(&win), requested, pw, ph)?;
        let handle = PixelSurfaceHandle(self.next_handle);
        self.next_handle += 1;
        self.window_id_to_handle.insert(win.id(), handle);
        self.windows.insert(
            handle,
            LiveNativeWindow {
                window: win,
                pixel: Some(surf),
                webview: None,
            },
        );
        Ok((handle, actual_backend, pw, ph))
    }

    fn create_document_surface(
        &mut self,
        _surface_id: SurfaceId,
        title: &str,
        rect: Rect,
        bundle: PreparedDocumentBundle,
        mode: WindowingMode,
    ) -> Result<PixelSurfaceHandle, String> {
        let w = rect.width.max(200);
        let h = rect.height.max(120);

        if mode == WindowingMode::Desktop
            && let Some((handle, win)) = self.desktop_window.as_ref()
        {
            let webview = self.build_sandboxed_webview(win, *handle, bundle)?;
            if let Some(entry) = self.windows.get_mut(handle) {
                entry.webview = Some(webview);
            }
            return Ok(*handle);
        }

        let target = self.target_ref();
        let win = Arc::new(
            WindowBuilder::new()
                .with_title(title)
                .with_inner_size(LogicalSize::new(w, h))
                .build(target)
                .map_err(|e| format!("create rootless document tao window: {e}"))?,
        );
        let handle = PixelSurfaceHandle(self.next_handle);
        self.next_handle += 1;
        let webview = self.build_sandboxed_webview(&win, handle, bundle)?;
        self.window_id_to_handle.insert(win.id(), handle);
        self.windows.insert(
            handle,
            LiveNativeWindow {
                window: win,
                pixel: None,
                webview: Some(webview),
            },
        );
        Ok(handle)
    }

    fn eval_document_script(&mut self, handle: PixelSurfaceHandle, script: &str) {
        if let Some(entry) = self.windows.get(&handle)
            && let Some(webview) = entry.webview.as_ref()
            && let Err(err) = webview.evaluate_script(script)
        {
            eprintln!("os-native-gui: webview evaluate_script failed: {err}");
        }
    }

    fn recreate_pixel_surface(
        &mut self,
        handle: PixelSurfaceHandle,
        requested: PixelBackend,
        width: u32,
        height: u32,
    ) -> Result<(PixelBackend, u32, u32), String> {
        let entry = self
            .windows
            .get_mut(&handle)
            .ok_or_else(|| "pixel window handle not found".to_string())?;
        // Drop the old GPU/software surface BEFORE opening the replacement on the same window.
        entry.pixel = None;
        let inner = entry.window.inner_size();
        let pw = inner.width.max(width.max(1));
        let ph = inner.height.max(height.max(1));
        let (surf, actual_backend) =
            NativePixelSurface::open(Arc::clone(&entry.window), requested, pw, ph)?;
        entry.pixel = Some(surf);
        Ok((actual_backend, pw, ph))
    }

    fn paint_pixel(
        &mut self,
        handle: PixelSurfaceHandle,
        color: u32,
    ) -> Result<(), PixelPresentError> {
        let Some(entry) = self.windows.get_mut(&handle) else {
            return Ok(());
        };
        let Some(pixel) = entry.pixel.as_mut() else {
            return Ok(());
        };
        pixel.paint(color)
    }

    fn present_pixel_scene(
        &mut self,
        handle: PixelSurfaceHandle,
        scene: &PixelSceneFrame,
    ) -> Result<(), PixelPresentError> {
        let Some(entry) = self.windows.get_mut(&handle) else {
            return Ok(());
        };
        let Some(pixel) = entry.pixel.as_mut() else {
            return Ok(());
        };
        pixel.render_scene(scene)
    }

    fn resize_pixel(
        &mut self,
        handle: PixelSurfaceHandle,
        width: u32,
        height: u32,
    ) -> Result<(), PixelPresentError> {
        let Some(entry) = self.windows.get_mut(&handle) else {
            return Ok(());
        };
        let Some(pixel) = entry.pixel.as_mut() else {
            return Ok(());
        };
        pixel.resize(width, height)
    }

    fn set_window_chrome(&mut self, handle: PixelSurfaceHandle, chrome: &WindowChromeSpec) {
        if let Some(entry) = self.windows.get(&handle) {
            if !chrome.title.is_empty() {
                entry.window.set_title(&chrome.title);
            }
            entry.window.set_resizable(chrome.resizable);
        }
    }

    fn set_window_geometry(
        &mut self,
        handle: PixelSurfaceHandle,
        rect: Rect,
        state: WindowState,
    ) {
        if let Some(entry) = self.windows.get(&handle) {
            match state {
                WindowState::Minimized => entry.window.set_minimized(true),
                WindowState::Maximized => entry.window.set_maximized(true),
                _ => {
                    entry.window.set_maximized(false);
                    entry
                        .window
                        .set_inner_size(LogicalSize::new(rect.width.max(1), rect.height.max(1)));
                    entry
                        .window
                        .set_outer_position(LogicalPosition::new(rect.x, rect.y));
                }
            }
        }
    }

    fn focus_window(&mut self, handle: PixelSurfaceHandle) {
        if let Some(entry) = self.windows.get(&handle) {
            entry.window.set_focus();
        }
    }

    fn destroy_surface(&mut self, handle: PixelSurfaceHandle, mode: WindowingMode) {
        if mode == WindowingMode::Desktop {
            if let Some(entry) = self.windows.get_mut(&handle) {
                entry.pixel = None;
                entry.webview = None;
            }
            return;
        }
        if let Some(entry) = self.windows.remove(&handle) {
            self.window_id_to_handle.remove(&entry.window.id());
        }
    }

    fn eval_desktop_shell_script(&mut self, script: &str) {
        if let Some(webview) = self.desktop_shell_webview.as_ref()
            && let Err(err) = webview.evaluate_script(script)
        {
            eprintln!("os-native-gui: desktop shell evaluate_script failed: {err}");
        }
    }

    fn set_window_fullscreen(
        &mut self,
        handle: Option<PixelSurfaceHandle>,
        active: bool,
    ) -> Result<bool, String> {
        let win = if let Some(h) = handle {
            self.windows.get(&h).map(|e| Arc::clone(&e.window))
        } else {
            self.desktop_window
                .as_ref()
                .map(|(_, w)| Arc::clone(w))
                .or_else(|| self.windows.values().next().map(|e| Arc::clone(&e.window)))
        };
        let Some(window) = win else {
            return Err("no native window available for fullscreen".into());
        };
        window.set_fullscreen(if active {
            Some(Fullscreen::Borderless(None))
        } else {
            None
        });
        Ok(window.fullscreen().is_some())
    }
}

/// Boot `os-native`, start `/usr/bin/compositor` (plus `graphical.target` & `/usr/bin/desktop-shell`
/// in Desktop mode), launch initial guest GUI apps, and run the native Wayland/X11 `tao` + `wry`
/// event loop until cleanly closed.
pub fn run_native_gui(cfg: NativeGuiCliConfig) -> Result<(), String> {
    let (gui_tx, mut gui_rx) = mpsc::unbounded_channel::<NativeGuiEvent>();
    let boot_cfg = cfg.to_boot_config(gui_tx);
    let host = Arc::new(NativeOsHost::boot(boot_cfg)?);

    // Resolve initial active local user UID from booted `/etc/passwd` + `systemd-homed`.
    let (initial_uid, initial_user) = match host.local_greeter_status(0) {
        Ok(status) => {
            if let Some(matched) = status
                .accounts
                .into_iter()
                .find(|a| a.username == cfg.default_user || a.uid.to_string() == cfg.default_user)
            {
                (matched.uid, matched.username)
            } else {
                (0, "root".to_string())
            }
        }
        Err(_) => (0, "root".to_string()),
    };

    let initial_launches: Vec<Vec<String>> = if cfg.launch_commands.is_empty()
        && cfg.mode == WindowingMode::Desktop
    {
        vec![vec!["/usr/bin/terminal".into()], vec!["/usr/bin/files".into()]]
    } else {
        cfg.launch_commands.clone()
    };

    if cfg.mode == WindowingMode::Desktop {
        if let Err(err) = start_desktop_graphical_session(&host, initial_uid)
            .and_then(|()| attach_desktop_seat(&host, cfg.viewport, Duration::from_secs(10)))
        {
            let _ = host.shutdown_blocking();
            return Err(err);
        }
    } else {
        // Rootless mode: start compositor.service directly and send initial Viewport.
        let start_out = host
            .exec_command_blocking(
                0,
                vec![
                    "/usr/bin/service".into(),
                    "start".into(),
                    "compositor.service".into(),
                ],
                Vec::new(),
                Some("/".into()),
                &[],
                Duration::from_secs(15),
            )
            .map_err(|e| format!("failed to start compositor.service: {e:?}"))?;
        if start_out.exit_code != 0 {
            let _ = host.shutdown_blocking();
            return Err(format!(
                "compositor.service failed (code {}): {}",
                start_out.exit_code,
                String::from_utf8_lossy(&start_out.stderr)
            ));
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match host.inject_gui_input(InputEvent::Viewport {
                bounds: cfg.viewport,
                mode: DragMode::LocalLease,
            }) {
                Ok(()) => break,
                Err(os_abi::Errno::ENODEV) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    let _ = host.shutdown_blocking();
                    return Err(format!(
                        "compositor did not claim /dev/display within 10s ({e:?})"
                    ));
                }
            }
        }
    }

    // Launch initial guest GUI processes under the active local UID.
    for argv in &initial_launches {
        if let Err(e) = host.spawn_detached_command(initial_uid, argv.clone(), Vec::new(), None) {
            eprintln!("os-native-gui: warning: failed to launch {:?}: {e:?}", argv);
        }
    }

    let event_loop = EventLoopBuilder::<NativeGuiWake>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let proxy_for_backend = event_loop.create_proxy();
    let proxy_for_soft_reboot = event_loop.create_proxy();

    // Background pump forwarding `NativeGuiEvent`s onto the `tao` event loop with zero busy polling.
    std::thread::Builder::new()
        .name("os-native-gui-pump".to_string())
        .spawn(move || {
            while let Some(ev) = gui_rx.blocking_recv() {
                if proxy.send_event(NativeGuiWake::KernelEvent(ev)).is_err() {
                    break;
                }
            }
            let _ = proxy.send_event(NativeGuiWake::KernelChannelClosed);
        })
        .map_err(|e| format!("spawn gui event pump thread: {e}"))?;

    let host_for_loop = Arc::clone(&host);
    let host_for_shutdown = Arc::clone(&host);
    let mode = cfg.mode;
    let preferred_backend = cfg.pixel_backend;
    let viewport = cfg.viewport;
    let exit_on_last = cfg.exit_on_last_window;
    let default_desktop_apps = initial_launches;

    let mut manager: Option<NativeWindowManager<TaoWindowBackend, NativeHostKernelBridge>> = None;
    let mut modifiers = ModifiersState::empty();
    let mut cursor_positions: HashMap<WindowId, (i32, i32)> = HashMap::new();
    let mut did_shutdown = false;

    event_loop.run(move |event, target, control_flow| {
        *control_flow = ControlFlow::Wait;

        if manager.is_none() {
            match TaoWindowBackend::new(
                target,
                proxy_for_backend.clone(),
                mode,
                viewport,
                &initial_user,
            ) {
                Ok(mut backend) => {
                    let shell_auth = backend.take_desktop_shell_auth();
                    let bridge = NativeHostKernelBridge::new(Arc::clone(&host_for_loop));
                    let mut wm = NativeWindowManager::new(
                        mode,
                        preferred_backend,
                        viewport,
                        exit_on_last,
                        backend,
                        bridge,
                    );
                    if let Some((token, hook)) = shell_auth {
                        wm.attach_desktop_shell(token, hook);
                    }
                    wm.set_active_user(initial_uid, initial_user.clone());
                    wm.set_default_desktop_apps(default_desktop_apps.clone());
                    manager = Some(wm);
                }
                Err(e) => {
                    eprintln!("os-native-gui: fatal window backend init error: {e}");
                    *control_flow = ControlFlow::Exit;
                    return;
                }
            }
        }

        let Some(wm) = manager.as_mut() else {
            return;
        };

        match event {
            Event::UserEvent(NativeGuiWake::KernelEvent(ev)) => {
                if let NativeGuiEvent::System(NativeSystemLifecycleEvent::SoftReboot {
                    soft_reboot_count,
                    ..
                }) = &ev
                {
                    wm.on_soft_reboot_started(*soft_reboot_count);
                    if wm.mode == WindowingMode::Desktop {
                        let recovery_host = Arc::clone(&host_for_loop);
                        let recovery_uid = wm.active_uid();
                        let recovery_vp = wm.viewport;
                        let recovery_proxy = proxy_for_soft_reboot.clone();
                        let _ = std::thread::Builder::new()
                            .name("os-native-gui-soft-reboot".to_string())
                            .spawn(move || {
                                let res = recover_desktop_after_soft_reboot(
                                    &recovery_host,
                                    recovery_uid,
                                    recovery_vp,
                                    SOFT_REBOOT_RESTART_DEADLINE,
                                );
                                let _ = recovery_proxy
                                    .send_event(NativeGuiWake::SoftRebootRecovered(res));
                            });
                    }
                } else {
                    wm.handle_kernel_event(ev);
                }
            }
            Event::UserEvent(NativeGuiWake::DocumentIpc { handle, raw }) => {
                wm.on_document_ipc(handle, &raw);
            }
            Event::UserEvent(NativeGuiWake::DesktopShellIpc(raw)) => {
                wm.on_desktop_shell_ipc(&raw);
            }
            Event::UserEvent(NativeGuiWake::SoftRebootRecovered(res)) => {
                wm.on_soft_reboot_finished(res);
            }
            Event::UserEvent(NativeGuiWake::KernelChannelClosed) => {
                wm.request_exit();
            }
            Event::WindowEvent {
                window_id,
                event: win_ev,
                ..
            } => {
                let Some(handle) = wm.backend.handle_for_window_id(window_id) else {
                    return;
                };
                match win_ev {
                    WindowEvent::CloseRequested => wm.on_window_close_requested(handle),
                    WindowEvent::Resized(size) => {
                        wm.on_window_resized(handle, size.width, size.height);
                    }
                    WindowEvent::Focused(focused) => wm.on_window_focused(handle, focused),
                    WindowEvent::ModifiersChanged(new_mods) => modifiers = new_mods,
                    WindowEvent::CursorMoved { position, .. } => {
                        let x = position.x.round() as i32;
                        let y = position.y.round() as i32;
                        cursor_positions.insert(window_id, (x, y));
                        wm.on_pointer_move(handle, x, y);
                    }
                    WindowEvent::MouseInput { state, button, .. } => {
                        let (x, y) = cursor_positions.get(&window_id).copied().unwrap_or((0, 0));
                        let code = mouse_button_code(button);
                        match state {
                            ElementState::Pressed => {
                                wm.on_pointer_down(handle, x, y, code, now_ms())
                            }
                            ElementState::Released => wm.on_pointer_up(handle, x, y, code),
                            _ => {}
                        }
                    }
                    WindowEvent::KeyboardInput { event: key_ev, .. } => {
                        if key_ev.state == ElementState::Pressed {
                            let input = translate_key_input(
                                &key_ev.logical_key,
                                key_ev.physical_key,
                                modifiers,
                            );
                            wm.on_key_down(handle, input);
                        }
                    }
                    _ => {}
                }
            }
            Event::RedrawRequested(window_id) => {
                if let Some(handle) = wm.backend.handle_for_window_id(window_id) {
                    wm.on_redraw_requested(handle);
                }
            }
            Event::LoopDestroyed => {
                if !did_shutdown {
                    did_shutdown = true;
                    let _ = host_for_shutdown.shutdown_blocking();
                }
                return;
            }
            _ => {}
        }

        if wm.should_exit() {
            if !did_shutdown {
                did_shutdown = true;
                let _ = host_for_shutdown.shutdown_blocking();
            }
            *control_flow = ControlFlow::Exit;
        }
    });
}
