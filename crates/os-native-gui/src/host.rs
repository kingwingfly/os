//! Headless-testable native window manager state machine bridging `os-native` (`NativeGuiEvent`,
//! `InputEvent`, `DisplayEvent`, `PIN_FD` reads, app launches) and a pluggable [`WindowHostBackend`]
//! (implemented by `tao` + `wry`/WebKitGTK + `wgpu`/`Software2d` in [`crate::runtime`] and by
//! deterministic mock backends in CI tests).

use crate::config::{PreferredPixelBackend, WindowingMode};
use crate::desktop_shell::{
    DesktopGreeterOp, DesktopPowerAction, DesktopShellIpcPayload, DesktopSurfaceInput,
    PreparedDesktopDocumentFrame, build_desktop_shell_dispatch_js, parse_desktop_shell_ipc,
};
use crate::document::{
    DocumentControlEvent, DocumentIpcPayload, PreparedDocumentBundle, base64_encode,
    build_dispatch_asset_chunk_js, build_dispatch_asset_eof_js, build_dispatch_asset_range_js,
    build_dispatch_asset_ready_js, build_dispatch_control_ack_js, build_dispatch_message_js,
    build_dispatch_theme_js, builtin_app_launch_argv, parse_document_ipc,
};
use crate::input::{is_lock_shortcut, key_event_to_input, pointer_down};
use crate::pixel::PixelPresentError;
use os_abi::Errno;
use os_gui_proto::{
    A11y, AssetStreamMode, DisplayCmd, DisplayEvent, DragLease, DragMode, InputEvent, KeyInput,
    PixelBackend, Rect, ShellStateView, SurfaceId, SurfaceRole, WindowChromeSpec, WindowState,
};
use os_native::{
    NativeGreeterStatus, NativeGuiEvent, NativeLocalAccountSummary, NativeOsHost, NativePixelCmd,
    NativeSystemLifecycleEvent,
};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Chunk size used when eagerly streaming a kernel-pinned asset into a Document WebView (`256 KiB`).
const EAGER_ASSET_STREAM_CHUNK: u32 = 256 * 1024;

/// Default Stage 2 `systemd-soft-reboot` graphical restart deadline (`12 s`, matching browser OS).
pub const SOFT_REBOOT_RESTART_DEADLINE: Duration = Duration::from_secs(12);

/// Start `graphical.target` (`compositor.service` + `multi-user.target`) and the supervised
/// `/usr/bin/desktop-shell` unit (`desktop-shell-root.service` for uid 0, or
/// `user-session@<uid>.service` + per-user `desktop-shell.service` for non-root UIDs).
pub fn start_desktop_graphical_session(host: &NativeOsHost, active_uid: u32) -> Result<(), String> {
    let start_gfx = host
        .exec_command_blocking(
            0,
            vec![
                "/usr/bin/service".into(),
                "start".into(),
                "graphical.target".into(),
            ],
            Vec::new(),
            Some("/".into()),
            &[],
            Duration::from_secs(15),
        )
        .map_err(|e| format!("service start graphical.target: {e:?}"))?;
    if start_gfx.exit_code != 0 {
        return Err(format!(
            "graphical.target failed (code {}): {}",
            start_gfx.exit_code,
            String::from_utf8_lossy(&start_gfx.stderr)
        ));
    }
    start_desktop_shell_unit(host, active_uid)
}

/// Start the active user's supervised `/usr/bin/desktop-shell` unit.
pub fn start_desktop_shell_unit(host: &NativeOsHost, uid: u32) -> Result<(), String> {
    if uid == 0 {
        let out = host
            .exec_command_blocking(
                0,
                vec![
                    "/usr/bin/service".into(),
                    "start".into(),
                    "desktop-shell-root.service".into(),
                ],
                Vec::new(),
                Some("/".into()),
                &[],
                Duration::from_secs(15),
            )
            .map_err(|e| format!("service start desktop-shell-root.service: {e:?}"))?;
        if out.exit_code != 0 {
            return Err(format!(
                "desktop-shell-root.service failed (code {}): {}",
                out.exit_code,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        return Ok(());
    }

    let user_unit = format!("user-session@{uid}.service");
    let start_user_mgr = host
        .exec_command_blocking(
            0,
            vec!["/usr/bin/service".into(), "start".into(), user_unit.clone()],
            Vec::new(),
            Some("/".into()),
            &[],
            Duration::from_secs(15),
        )
        .map_err(|e| format!("service start {user_unit}: {e:?}"))?;
    if start_user_mgr.exit_code != 0 {
        return Err(format!(
            "{user_unit} failed (code {}): {}",
            start_user_mgr.exit_code,
            String::from_utf8_lossy(&start_user_mgr.stderr)
        ));
    }

    // Per-user `init --user <uid>` binds `/run/user/<uid>/manager.sock` asynchronously; retry briefly.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let out = host
            .exec_command_blocking(
                uid,
                vec![
                    "/usr/bin/service".into(),
                    "--user".into(),
                    "start".into(),
                    "desktop-shell.service".into(),
                ],
                Vec::new(),
                Some("/".into()),
                &[],
                Duration::from_secs(10),
            )
            .map_err(|e| format!("service --user start desktop-shell.service: {e:?}"))?;
        if out.exit_code == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "desktop-shell.service (uid {uid}) failed (code {}): {last_err}",
                out.exit_code
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Stop the outgoing user's supervised `/usr/bin/desktop-shell` unit.
pub fn stop_desktop_shell_unit(host: &NativeOsHost, uid: u32) -> Result<(), String> {
    let argv = if uid == 0 {
        vec![
            "/usr/bin/service".into(),
            "stop".into(),
            "desktop-shell-root.service".into(),
        ]
    } else {
        vec![
            "/usr/bin/service".into(),
            "--user".into(),
            "stop".into(),
            "desktop-shell.service".into(),
        ]
    };
    let out = host
        .exec_command_blocking(
            uid,
            argv,
            Vec::new(),
            Some("/".into()),
            &[],
            Duration::from_secs(10),
        )
        .map_err(|e| format!("stop desktop-shell (uid {uid}): {e:?}"))?;
    if out.exit_code != 0 {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if !err.is_empty() {
            return Err(format!("stop desktop-shell (uid {uid}) failed: {err}"));
        }
    }
    Ok(())
}

/// Wait for compositor to claim `/dev/display` + `/dev/input`, send initial `Viewport`, and
/// emit `SeatLayoutInit` (`seat0`) so `/usr/bin/desktop-shell` publishes its initial `ShellState`.
pub fn attach_desktop_seat(
    host: &NativeOsHost,
    viewport: Rect,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        match host.inject_gui_input(InputEvent::Viewport {
            bounds: viewport,
            mode: DragMode::LocalLease,
        }) {
            Ok(()) => break,
            Err(Errno::ENODEV) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                return Err(format!(
                    "compositor did not accept Viewport within {:?}: {e:?}",
                    timeout
                ));
            }
        }
    }
    let _ = host.inject_gui_input(InputEvent::SeatLayoutInit {
        seat_id: "seat0".to_string(),
    });
    Ok(())
}

/// Run the bounded Stage 2 `systemd-soft-reboot` graphical restart sequence with exponential
/// backoff (`50..500 ms`, `deadline` default `12 s`) against a live [`NativeOsHost`].
pub fn recover_desktop_after_soft_reboot(
    host: &NativeOsHost,
    active_uid: u32,
    viewport: Rect,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    host.wait_for_boot_healthy(timeout)?;
    let mut delay_ms = 50u64;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out restarting graphical session after soft-reboot".into());
        }
        match start_desktop_graphical_session(host, active_uid)
            .and_then(|()| attach_desktop_seat(host, viewport, remaining.min(Duration::from_secs(4))))
        {
            Ok(()) => return Ok(()),
            Err(err) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(format!(
                        "soft-reboot graphical recovery failed after {:?}: {err}",
                        timeout
                    ));
                }
                std::thread::sleep(Duration::from_millis(delay_ms).min(left));
                delay_ms = (delay_ms * 2).min(500);
            }
        }
    }
}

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

    /// Spawn a built-in GUI app under a specific local UID (Desktop Mode session switching).
    fn launch_builtin_app_as_uid(&mut self, _uid: u32, argv: Vec<String>) -> Result<u32, Errno> {
        self.launch_builtin_app(argv)
    }

    /// Start `graphical.target` + active user's `/usr/bin/desktop-shell` unit.
    fn start_graphical_session(&mut self, _active_uid: u32) -> Result<(), String> {
        Ok(())
    }

    /// Start ONLY the supervised `/usr/bin/desktop-shell` unit for `uid`.
    fn start_desktop_shell(&mut self, _uid: u32) -> Result<(), String> {
        Ok(())
    }

    /// Stop the supervised `/usr/bin/desktop-shell` unit for `uid`.
    fn stop_desktop_shell(&mut self, _uid: u32) -> Result<(), String> {
        Ok(())
    }

    /// Start `greeter.service` (`SurfaceRole::Greeter` / `Lock`).
    fn start_greeter(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// Stop `greeter.service` after local authentication succeeds.
    fn stop_greeter(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// Snapshot active user and all login-eligible local POSIX + `systemd-homed` accounts.
    fn greeter_status(&mut self, active_uid: u32) -> Result<NativeGreeterStatus, Errno> {
        let acct = NativeLocalAccountSummary {
            username: if active_uid == 0 {
                "root".into()
            } else {
                active_uid.to_string()
            },
            uid: active_uid,
            gid: active_uid,
            home: if active_uid == 0 {
                "/root".into()
            } else {
                "/".into()
            },
            has_password: active_uid != 0,
            is_homed: false,
            active: true,
        };
        Ok(NativeGreeterStatus {
            username: acct.username.clone(),
            uid: acct.uid,
            gid: acct.gid,
            home: acct.home.clone(),
            has_password: acct.has_password,
            accounts: vec![acct],
        })
    }

    /// Verify password for unlocking `uid`'s active Desktop session.
    fn unlock_verify(&mut self, _uid: u32, _password: &str) -> Result<(), Errno> {
        Ok(())
    }

    /// Authenticate a target local POSIX or `systemd-homed` account (activating homed LUKS2 if needed).
    fn authenticate_switch(
        &mut self,
        username: &str,
        _password: &str,
    ) -> Result<NativeLocalAccountSummary, Errno> {
        if username == "root" {
            Ok(NativeLocalAccountSummary {
                username: "root".into(),
                uid: 0,
                gid: 0,
                home: "/root".into(),
                has_password: false,
                is_homed: false,
                active: true,
            })
        } else {
            Err(Errno::ENOENT)
        }
    }

    /// Terminate an outgoing user's GUI client process cleanly (`SIGTERM`).
    fn kill_surface_owner(&mut self, _pid: u32) -> Result<(), Errno> {
        Ok(())
    }

    /// Execute an ordered power action (`service soft-reboot` / `reboot` / `poweroff`).
    fn request_power_action(&mut self, _action: DesktopPowerAction) -> Result<(), String> {
        Ok(())
    }

    /// Wait for Stage 2 PID 1 to re-establish `/run/os/boot-healthy` after `systemd-soft-reboot`.
    fn wait_post_soft_reboot_ready(&mut self, _timeout: Duration) -> Result<(), String> {
        Ok(())
    }
}

/// Real [`KernelGuiBridge`] backed by a live [`NativeOsHost`].
pub struct NativeHostKernelBridge {
    host: Arc<NativeOsHost>,
}

impl NativeHostKernelBridge {
    pub fn new(host: Arc<NativeOsHost>) -> Self {
        Self { host }
    }

    pub fn host(&self) -> &Arc<NativeOsHost> {
        &self.host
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

    fn launch_builtin_app_as_uid(&mut self, uid: u32, argv: Vec<String>) -> Result<u32, Errno> {
        self.host.spawn_detached_command(uid, argv, Vec::new(), None)
    }

    fn start_graphical_session(&mut self, active_uid: u32) -> Result<(), String> {
        start_desktop_graphical_session(&self.host, active_uid)
    }

    fn start_desktop_shell(&mut self, uid: u32) -> Result<(), String> {
        start_desktop_shell_unit(&self.host, uid)
    }

    fn stop_desktop_shell(&mut self, uid: u32) -> Result<(), String> {
        stop_desktop_shell_unit(&self.host, uid)
    }

    fn start_greeter(&mut self) -> Result<(), String> {
        let out = self
            .host
            .exec_command_blocking(
                0,
                vec![
                    "/usr/bin/service".into(),
                    "start".into(),
                    "greeter.service".into(),
                ],
                Vec::new(),
                Some("/".into()),
                &[],
                Duration::from_secs(10),
            )
            .map_err(|e| format!("service start greeter.service: {e:?}"))?;
        if out.exit_code != 0 {
            return Err(format!(
                "greeter.service start failed (code {}): {}",
                out.exit_code,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    }

    fn stop_greeter(&mut self) -> Result<(), String> {
        let out = self
            .host
            .exec_command_blocking(
                0,
                vec![
                    "/usr/bin/service".into(),
                    "stop".into(),
                    "greeter.service".into(),
                ],
                Vec::new(),
                Some("/".into()),
                &[],
                Duration::from_secs(10),
            )
            .map_err(|e| format!("service stop greeter.service: {e:?}"))?;
        if out.exit_code != 0 {
            return Err(format!(
                "greeter.service stop failed (code {}): {}",
                out.exit_code,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Ok(())
    }

    fn greeter_status(&mut self, active_uid: u32) -> Result<NativeGreeterStatus, Errno> {
        self.host.local_greeter_status(active_uid)
    }

    fn unlock_verify(&mut self, uid: u32, password: &str) -> Result<(), Errno> {
        self.host.local_unlock_verify(uid, password)
    }

    fn authenticate_switch(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<NativeLocalAccountSummary, Errno> {
        self.host.local_authenticate_switch(username, password)
    }

    fn kill_surface_owner(&mut self, pid: u32) -> Result<(), Errno> {
        self.host.kill_gui_process(pid, 15)
    }

    fn request_power_action(&mut self, action: DesktopPowerAction) -> Result<(), String> {
        let argv = match action {
            DesktopPowerAction::SoftReboot => {
                let mut cmd = vec!["/usr/bin/service".into(), "soft-reboot".into()];
                if let Some(qid) = self.host.active_boot_qualified_id() {
                    cmd.push(format!("--target={qid}"));
                }
                cmd
            }
            DesktopPowerAction::Reboot => vec!["/usr/bin/service".into(), "reboot".into()],
            DesktopPowerAction::PowerOff => vec!["/usr/bin/service".into(), "poweroff".into()],
            DesktopPowerAction::CloseHost => return Ok(()),
        };
        let label = argv.join(" ");
        self.host
            .spawn_detached_command(0, argv, Vec::new(), Some("/".into()))
            .map(|_| ())
            .map_err(|e| format!("{label}: {e:?}"))
    }

    fn wait_post_soft_reboot_ready(&mut self, timeout: Duration) -> Result<(), String> {
        self.host.wait_for_boot_healthy(timeout).map(|_| ())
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

    /// Execute a host-generated dispatch script inside the trusted Desktop Mode shell WebView
    /// (`os-shell://desktop-<nonce>/`). Rootless backends inherit the default no-op.
    fn eval_desktop_shell_script(&mut self, _script: &str) {}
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
    /// True when this surface is rendered inside the Desktop Mode shell WebView (`os-shell://...`).
    pub in_desktop_shell: bool,
    /// True when this surface is a `SurfaceKind::Host` background/panel/launcher placeholder owned
    /// by `/usr/bin/desktop-shell` and rendered directly by the native Desktop Shell chrome.
    pub is_host_shell: bool,
}

/// Core window manager driving `DisplayCmd` / `NativePixelCmd`, sandboxed Document IPC,
/// single-window Desktop Mode shell chrome, `LocalLease` drag/resize, Greeter/`homed` user
/// switching, power actions, and Stage 2 `systemd-soft-reboot` recovery.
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
    // ---- Desktop Mode (#148 Phase 4) ----
    active_uid: u32,
    active_user: String,
    desktop_shell_ipc_token: Option<String>,
    desktop_shell_dispatch_hook: Option<String>,
    desktop_shell_ready: bool,
    pending_desktop_shell_scripts: Vec<String>,
    shell_state: Option<ShellStateView>,
    greeter_surfaces: HashSet<SurfaceId>,
    modal_active: bool,
    active_drag_lease: Option<DragLease>,
    drag_mode: DragMode,
    restarting_graphical: bool,
    powered_off: bool,
    soft_reboot_count: u64,
    layout_ready_seat: Option<String>,
    default_desktop_apps: Vec<Vec<String>>,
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
            active_uid: 0,
            active_user: "root".to_string(),
            desktop_shell_ipc_token: None,
            desktop_shell_dispatch_hook: None,
            desktop_shell_ready: false,
            pending_desktop_shell_scripts: Vec::new(),
            shell_state: None,
            greeter_surfaces: HashSet::new(),
            modal_active: false,
            active_drag_lease: None,
            drag_mode: DragMode::LocalLease,
            restarting_graphical: false,
            powered_off: false,
            soft_reboot_count: 0,
            layout_ready_seat: None,
            default_desktop_apps: Vec::new(),
        }
    }

    /// Attach the trusted Desktop Mode shell WebView capability token and dispatch hook.
    pub fn attach_desktop_shell(&mut self, ipc_token: String, dispatch_hook: String) {
        self.desktop_shell_ipc_token = Some(ipc_token);
        self.desktop_shell_dispatch_hook = Some(dispatch_hook);
    }

    /// Configure the active local session identity (`uid` + `username`) shown in the Desktop topbar.
    pub fn set_active_user(&mut self, uid: u32, username: String) {
        self.active_uid = uid;
        self.active_user = username.clone();
        self.dispatch_desktop_shell_cmd(json!({
            "kind": "active-user",
            "uid": uid,
            "username": username,
        }));
    }

    /// Configure initial apps relaunched after a Stage 2 `systemd-soft-reboot` graphical restart.
    pub fn set_default_desktop_apps(&mut self, apps: Vec<Vec<String>>) {
        self.default_desktop_apps = apps;
    }

    pub fn active_uid(&self) -> u32 {
        self.active_uid
    }

    pub fn active_user(&self) -> &str {
        &self.active_user
    }

    pub fn desktop_shell_attached(&self) -> bool {
        self.desktop_shell_dispatch_hook.is_some()
    }

    pub fn shell_state(&self) -> Option<&ShellStateView> {
        self.shell_state.as_ref()
    }

    pub fn modal_active(&self) -> bool {
        self.modal_active || !self.greeter_surfaces.is_empty()
    }

    pub fn greeter_surface_count(&self) -> usize {
        self.greeter_surfaces.len()
    }

    pub fn active_drag_lease(&self) -> Option<&DragLease> {
        self.active_drag_lease.as_ref()
    }

    pub fn drag_mode(&self) -> DragMode {
        self.drag_mode
    }

    pub fn is_restarting_graphical(&self) -> bool {
        self.restarting_graphical
    }

    pub fn is_powered_off(&self) -> bool {
        self.powered_off
    }

    pub fn soft_reboot_count(&self) -> u64 {
        self.soft_reboot_count
    }

    pub fn layout_ready_seat(&self) -> Option<&str> {
        self.layout_ready_seat.as_deref()
    }

    pub fn surface(&self, surface_id: SurfaceId) -> Option<&SurfaceRecord> {
        self.surfaces.get(&surface_id)
    }

    pub fn surfaces(&self) -> impl Iterator<Item = &SurfaceRecord> {
        self.surfaces.values()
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

    fn dispatch_desktop_shell_cmd(&mut self, payload: serde_json::Value) {
        let Some(hook) = self.desktop_shell_dispatch_hook.as_deref() else {
            return;
        };
        let js = build_desktop_shell_dispatch_js(hook, &payload);
        if !self.desktop_shell_ready {
            if self.pending_desktop_shell_scripts.len() < 2048 {
                self.pending_desktop_shell_scripts.push(js);
            }
            return;
        }
        self.backend.eval_desktop_shell_script(&js);
    }

    /// Broadcast a theme change (`"light"` or `"dark"`) to the Desktop Shell and all Document surfaces.
    pub fn set_theme(&mut self, theme: &str) {
        let next = if theme == "dark" { "dark" } else { "light" };
        self.theme = next.to_string();
        if self.desktop_shell_attached() {
            self.dispatch_desktop_shell_cmd(json!({
                "kind": "theme",
                "theme": next,
            }));
        }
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
        if record.is_pixel || record.in_desktop_shell {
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

    fn dispatch_desktop_doc_cmd(&mut self, surface_id: SurfaceId, payload: serde_json::Value) {
        let Some(hook) = self.desktop_shell_dispatch_hook.as_deref() else {
            return;
        };
        let js = build_desktop_shell_dispatch_js(hook, &payload);
        let ready = self
            .surfaces
            .get(&surface_id)
            .is_some_and(|r| r.doc_ready);
        if !ready {
            if let Some(rec) = self.surfaces.get_mut(&surface_id)
                && rec.pending_scripts.len() < 1024
            {
                rec.pending_scripts.push(js);
            }
            return;
        }
        if !self.desktop_shell_ready {
            if self.pending_desktop_shell_scripts.len() < 2048 {
                self.pending_desktop_shell_scripts.push(js);
            }
            return;
        }
        self.backend.eval_desktop_shell_script(&js);
    }

    /// Trigger the modal Lock Screen / Greeter via `greeter.service` (`Ctrl+Alt+L` or topbar menu).
    pub fn trigger_lock_screen(&mut self) {
        if self.modal_active() || self.powered_off {
            return;
        }
        if let Err(err) = self.kernel.start_greeter() {
            eprintln!("os-native-gui: failed to start greeter.service: {err}");
        }
    }

    /// Handle a Stage 2 `systemd-soft-reboot` cutover notification emitted by `os-native`.
    pub fn on_soft_reboot_started(&mut self, soft_reboot_count: u64) {
        self.soft_reboot_count = soft_reboot_count;
        self.restarting_graphical = true;
        self.active_drag_lease = None;
        // Stage 2 `systemd-soft-reboot` deactivates all `systemd-homed` bindings (`60001..=60513`)
        // across the root pivot; reset the seat identity back to local `root` (`uid 0`) so
        // post-cutover `graphical.target` + `desktop-shell-root.service` reattach cleanly.
        if os_abi::homed::valid_homed_uid(self.active_uid) {
            self.active_uid = 0;
            self.active_user = "root".to_string();
            self.dispatch_desktop_shell_cmd(json!({
                "kind": "active-user",
                "uid": 0,
                "username": "root",
            }));
        }
        self.dispatch_desktop_shell_cmd(json!({
            "kind": "soft-reboot",
            "active": true,
            "soft_reboot_count": soft_reboot_count,
            "message": format!("Restarting OS userspace (Stage 2 soft-reboot #{soft_reboot_count})…"),
        }));
    }

    /// Complete a background Stage 2 soft-reboot graphical recovery and relaunch default apps.
    pub fn on_soft_reboot_finished(&mut self, result: Result<(), String>) {
        self.restarting_graphical = false;
        match result {
            Ok(()) => {
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "soft-reboot",
                    "active": false,
                }));
                let apps = self.default_desktop_apps.clone();
                let uid = self.active_uid;
                for argv in apps {
                    let _ = self.kernel.launch_builtin_app_as_uid(uid, argv);
                }
            }
            Err(err) => {
                eprintln!("os-native-gui: soft-reboot graphical recovery failed: {err}");
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "soft-reboot",
                    "active": true,
                    "message": format!("Graphical restart failed: {err}"),
                }));
            }
        }
    }

    /// Synchronously run the Stage 2 `systemd-soft-reboot` graphical restart loop with exponential
    /// backoff (`50..500 ms`, bounded by `timeout`), reattaching `graphical.target`,
    /// `/usr/bin/desktop-shell`, `Viewport`, `SeatLayoutInit`, and default apps.
    pub fn restart_graphical_after_soft_reboot(
        &mut self,
        timeout: Duration,
    ) -> Result<(), String> {
        self.restarting_graphical = true;
        let deadline = Instant::now() + timeout;
        if let Err(err) = self.kernel.wait_post_soft_reboot_ready(timeout) {
            self.on_soft_reboot_finished(Err(err.clone()));
            return Err(err);
        }
        let mut delay_ms = 50u64;
        let res = loop {
            if self.powered_off {
                break Err("system powered off during soft-reboot recovery".into());
            }
            match self.kernel.start_graphical_session(self.active_uid) {
                Ok(()) => {
                    let vp_res = self.kernel.inject_input(InputEvent::Viewport {
                        bounds: self.viewport,
                        mode: DragMode::LocalLease,
                    });
                    if vp_res.is_ok() {
                        let _ = self.kernel.inject_input(InputEvent::SeatLayoutInit {
                            seat_id: "seat0".into(),
                        });
                        break Ok(());
                    }
                    let err = format!("Viewport inject failed: {:?}", vp_res.err());
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break Err(err);
                    }
                    std::thread::sleep(Duration::from_millis(delay_ms).min(left));
                    delay_ms = (delay_ms * 2).min(500);
                }
                Err(err) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break Err(err);
                    }
                    std::thread::sleep(Duration::from_millis(delay_ms).min(left));
                    delay_ms = (delay_ms * 2).min(500);
                }
            }
        };
        self.on_soft_reboot_finished(res.clone());
        res
    }

    /// Authenticate and switch the active Desktop local user (`root` <-> `systemd-homed`
    /// `60001..=60513` or another local POSIX account), rotating the supervised
    /// `desktop-shell` unit, terminating outgoing-UID windows, dismissing `greeter.service`,
    /// and relaunching session apps under the new UID.
    pub fn switch_local_user(
        &mut self,
        username: &str,
        password: &str,
    ) -> Result<NativeLocalAccountSummary, String> {
        let target = self
            .kernel
            .authenticate_switch(username, password)
            .map_err(|e| format!("Authentication failed ({e:?})"))?;

        let prev_uid = self.active_uid;
        if target.uid != prev_uid {
            let had_terminal = self
                .surfaces
                .values()
                .any(|s| s.app_id.as_deref() == Some("terminal"));
            let had_files = self
                .surfaces
                .values()
                .any(|s| s.app_id.as_deref() == Some("files"));

            // Stop outgoing desktop-shell before launching the new UID's shell.
            let _ = self.kernel.stop_desktop_shell(prev_uid);

            // Terminate outgoing UID's window processes cleanly (`SIGTERM`).
            let outgoing_pids: HashSet<u32> = self
                .surfaces
                .values()
                .filter(|s| s.role == SurfaceRole::Window && !s.is_host_shell)
                .map(|s| s.owner_pid)
                .collect();
            for pid in outgoing_pids {
                let _ = self.kernel.kill_surface_owner(pid);
            }

            if let Err(err) = self.kernel.start_desktop_shell(target.uid) {
                let _ = self.kernel.start_desktop_shell(prev_uid);
                return Err(format!("Failed to start desktop shell for {}: {err}", target.username));
            }
            self.set_active_user(target.uid, target.username.clone());
            let _ = self.kernel.stop_greeter();

            // Relaunch user apps under the new unprivileged UID (terminal first to preserve focus).
            if had_terminal {
                let _ = self
                    .kernel
                    .launch_builtin_app_as_uid(target.uid, vec!["/usr/bin/terminal".into()]);
            }
            if had_files {
                let _ = self
                    .kernel
                    .launch_builtin_app_as_uid(target.uid, vec!["/usr/bin/files".into()]);
            }
        } else {
            self.kernel.stop_greeter()?;
        }

        Ok(target)
    }

    /// Process a single [`NativeGuiEvent`] emitted by `os-native`.
    pub fn handle_kernel_event(&mut self, event: NativeGuiEvent) {
        match event {
            NativeGuiEvent::Display(cmd) => self.handle_display_cmd(cmd),
            NativeGuiEvent::Pixel(cmd) => self.handle_pixel_cmd(cmd),
            NativeGuiEvent::System(sys) => self.handle_system_event(sys),
        }
    }

    fn handle_system_event(&mut self, event: NativeSystemLifecycleEvent) {
        match event {
            NativeSystemLifecycleEvent::SoftReboot {
                soft_reboot_count, ..
            } => {
                self.on_soft_reboot_started(soft_reboot_count);
            }
            NativeSystemLifecycleEvent::Shutdown { reboot, .. } => {
                self.powered_off = true;
                self.restarting_graphical = false;
                self.modal_active = true;
                self.active_drag_lease = None;
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "poweroff",
                    "reboot": reboot,
                    "detail": if reboot {
                        "OS completed ordered unmount and reboot shutdown."
                    } else {
                        "All filesystems were flushed and closed cleanly."
                    },
                }));
                if !self.desktop_shell_attached() {
                    self.exit_requested = true;
                }
            }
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
                // Modal Greeter / Lock surface (`greeter.service`): mask Desktop chrome and
                // display the local POSIX + `systemd-homed` unlock / switch-user modal.
                if role.modal() {
                    self.greeter_surfaces.insert(surface_id);
                    self.modal_active = true;
                    let status = self.kernel.greeter_status(self.active_uid).ok();
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "greeter-modal",
                        "active": true,
                        "status": status,
                    }));
                    return;
                }

                // `SurfaceKind::Host` shell surfaces (`desktop-background`, `desktop-panel`,
                // `Launcher`) owned by `/usr/bin/desktop-shell` are rendered directly by the
                // native Desktop Shell chrome (matching `web/gui/compat-bridge.js`).
                if document.is_none()
                    && matches!(
                        role,
                        SurfaceRole::Background | SurfaceRole::Panel | SurfaceRole::Launcher
                    )
                {
                    let title = app_id
                        .clone()
                        .unwrap_or_else(|| format!("OS Shell {surface_id}"));
                    self.surfaces.insert(
                        surface_id,
                        SurfaceRecord {
                            surface_id,
                            owner_pid,
                            role,
                            rect,
                            generation,
                            is_pixel: false,
                            app_id,
                            handle: None,
                            backend: None,
                            lost: false,
                            title,
                            a11y: None,
                            last_color: None,
                            ipc_token: None,
                            dispatch_hook: None,
                            doc_ready: false,
                            pending_scripts: Vec::new(),
                            asset_pins: HashMap::new(),
                            in_desktop_shell: self.desktop_shell_attached(),
                            is_host_shell: true,
                        },
                    );
                    return;
                }

                let is_pixel = document.is_none();
                let title = app_id
                    .clone()
                    .unwrap_or_else(|| format!("OS Surface {surface_id}"));
                let in_desktop = self.mode == WindowingMode::Desktop && self.desktop_shell_attached();
                let mut record = SurfaceRecord {
                    surface_id,
                    owner_pid,
                    role,
                    rect,
                    generation,
                    is_pixel,
                    app_id: app_id.clone(),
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
                    in_desktop_shell: in_desktop,
                    is_host_shell: false,
                };

                if in_desktop {
                    if let Some(verified_doc) = document {
                        match PreparedDesktopDocumentFrame::prepare(
                            surface_id,
                            &verified_doc,
                            &self.theme,
                        ) {
                            Ok(frame) => {
                                self.ever_mapped_window = true;
                                if self.focused_surface.is_none() {
                                    self.focused_surface = Some(surface_id);
                                }
                                self.surfaces.insert(surface_id, record);
                                self.dispatch_desktop_shell_cmd(json!({
                                    "kind": "map-document",
                                    "surface_id": surface_id,
                                    "owner_pid": owner_pid,
                                    "role": role,
                                    "app_id": app_id,
                                    "title": title,
                                    "rect": rect,
                                    "boot_nonce": frame.boot_nonce,
                                    "srcdoc": frame.srcdoc_html,
                                }));
                            }
                            Err(err) => {
                                eprintln!(
                                    "os-native-gui: rejected unverified Desktop Document bundle for surface {surface_id}: {err}"
                                );
                            }
                        }
                    } else {
                        let w = rect.width.max(1);
                        let h = rect.height.max(1);
                        record.backend = Some(PixelBackend::Software2d);
                        record.rect.width = w;
                        record.rect.height = h;
                        self.ever_mapped_window = true;
                        if self.focused_surface.is_none() {
                            self.focused_surface = Some(surface_id);
                        }
                        self.surfaces.insert(surface_id, record);
                        self.dispatch_desktop_shell_cmd(json!({
                            "kind": "map-pixel",
                            "surface_id": surface_id,
                            "owner_pid": owner_pid,
                            "role": role,
                            "app_id": app_id,
                            "title": title,
                            "rect": Rect { x: rect.x, y: rect.y, width: w, height: h },
                            "generation": generation,
                        }));
                        let _ = self.kernel.inject_display(
                            owner_pid,
                            DisplayEvent::SurfaceReady {
                                surface_id,
                                generation,
                                backend: PixelBackend::Software2d,
                                width: w,
                                height: h,
                            },
                        );
                    }
                    return;
                }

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
                if self
                    .surfaces
                    .get(&surface_id)
                    .is_some_and(|r| r.in_desktop_shell && !r.is_pixel)
                {
                    self.dispatch_desktop_doc_cmd(
                        surface_id,
                        json!({
                            "kind": "doc-message",
                            "surface_id": surface_id,
                            "text": text,
                        }),
                    );
                    return;
                }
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
                let Some((hook, in_desktop, valid_owner)) =
                    self.surfaces.get_mut(&surface_id).map(|rec| {
                        let ok = !rec.is_pixel && rec.owner_pid == owner_pid;
                        if ok {
                            rec.asset_pins.insert(asset_id, pin_id);
                        }
                        (rec.dispatch_hook.clone(), rec.in_desktop_shell, ok)
                    })
                else {
                    return;
                };
                if !valid_owner {
                    return;
                }
                if in_desktop {
                    match mode {
                        AssetStreamMode::RangePull => {
                            self.dispatch_desktop_doc_cmd(
                                surface_id,
                                json!({
                                    "kind": "doc-asset-ready",
                                    "surface_id": surface_id,
                                    "asset_id": asset_id,
                                    "mime": mime,
                                    "size": size,
                                }),
                            );
                        }
                        AssetStreamMode::Blob => {
                            let mut offset = 0u64;
                            let mut error: Option<&str> = None;
                            while offset < size {
                                let len =
                                    (size - offset).min(u64::from(EAGER_ASSET_STREAM_CHUNK)) as u32;
                                match self
                                    .kernel
                                    .read_pinned_asset(pin_id, surface_id, offset, len)
                                {
                                    Ok(chunk) if chunk.is_empty() => break,
                                    Ok(chunk) => {
                                        offset = offset.saturating_add(chunk.len() as u64);
                                        self.dispatch_desktop_doc_cmd(
                                            surface_id,
                                            json!({
                                                "kind": "doc-asset-chunk",
                                                "surface_id": surface_id,
                                                "asset_id": asset_id,
                                                "mime": mime,
                                                "bytes_b64": base64_encode(&chunk),
                                            }),
                                        );
                                    }
                                    Err(_) => {
                                        error = Some("EIO");
                                        break;
                                    }
                                }
                            }
                            self.dispatch_desktop_doc_cmd(
                                surface_id,
                                json!({
                                    "kind": "doc-asset-eof",
                                    "surface_id": surface_id,
                                    "asset_id": asset_id,
                                    "mime": mime,
                                    "error": error,
                                }),
                            );
                        }
                    }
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
                    && let Err(e) = self
                        .kernel
                        .launch_builtin_app_as_uid(self.active_uid, argv.clone())
                {
                    eprintln!("os-native-gui: failed to launch app '{app_id}' ({argv:?}): {e:?}");
                }
            }

            DisplayCmd::ShellState { state } => {
                self.shell_state = Some(state.clone());
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "shell-state",
                    "state": state,
                }));
            }

            DisplayCmd::LayoutReady { seat_id } => {
                self.layout_ready_seat = Some(seat_id);
            }

            DisplayCmd::SetDragMode { mode } => {
                self.drag_mode = mode;
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "set-drag-mode",
                    "mode": mode,
                }));
            }

            DisplayCmd::BeginInteractiveOp { lease } => {
                self.active_drag_lease = Some(lease.clone());
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "begin-drag",
                    "lease": lease,
                }));
            }

            DisplayCmd::DragFrame {
                serial,
                surface_id,
                lease_id,
                rect,
            } => {
                if let Some(record) = self.surfaces.get_mut(&surface_id) {
                    record.rect = rect;
                }
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "drag-frame",
                    "serial": serial,
                    "surface_id": surface_id,
                    "lease_id": lease_id,
                    "rect": rect,
                }));
            }

            DisplayCmd::CancelInteractiveOp { lease_id } => {
                if self
                    .active_drag_lease
                    .as_ref()
                    .is_some_and(|l| l.lease_id == lease_id)
                {
                    self.active_drag_lease = None;
                }
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "cancel-drag",
                    "lease_id": lease_id,
                }));
            }

            DisplayCmd::Notify {
                id,
                owner_pid,
                title,
                body,
            } => {
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "notify",
                    "id": id,
                    "owner_pid": owner_pid,
                    "title": title,
                    "body": body,
                }));
            }

            DisplayCmd::DismissNotification { id } => {
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "dismiss-notification",
                    "id": id,
                }));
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
                if record.in_desktop_shell {
                    record.generation = generation;
                    record.backend = Some(PixelBackend::Software2d);
                    record.lost = false;
                    record.rect.width = rect.width;
                    record.rect.height = rect.height;
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "resize-pixel",
                        "surface_id": surface_id,
                        "width": rect.width,
                        "height": rect.height,
                    }));
                    let _ = self.kernel.inject_display(
                        owner_pid,
                        DisplayEvent::SurfaceReady {
                            surface_id,
                            generation,
                            backend: PixelBackend::Software2d,
                            width: rect.width,
                            height: rect.height,
                        },
                    );
                    return;
                }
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
                visible,
                filled,
                z_index,
            } => {
                let mut in_desktop = false;
                if let Some(record) = self.surfaces.get_mut(&surface_id) {
                    record.rect = rect;
                    in_desktop = record.in_desktop_shell && !record.is_host_shell;
                    if let Some(handle) = record.handle
                        && self.mode == WindowingMode::Rootless
                    {
                        self.backend.set_window_geometry(handle, rect, state);
                    }
                }
                if in_desktop {
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "geometry",
                        "surface_id": surface_id,
                        "rect": rect,
                        "state": state,
                        "visible": visible,
                        "filled": filled,
                        "z_index": z_index,
                    }));
                }
            }

            DisplayCmd::UpdateSurfaceChrome { surface_id, chrome } => {
                let mut in_desktop = false;
                if let Some(record) = self.surfaces.get_mut(&surface_id) {
                    if !chrome.title.is_empty() {
                        record.title = chrome.title.clone();
                    }
                    in_desktop = record.in_desktop_shell && !record.is_host_shell;
                    if let Some(handle) = record.handle
                        && self.mode == WindowingMode::Rootless
                    {
                        self.backend.set_window_chrome(handle, &chrome);
                    }
                }
                if in_desktop {
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "chrome",
                        "surface_id": surface_id,
                        "chrome": chrome,
                    }));
                }
            }

            DisplayCmd::SetA11y { surface_id, a11y } => {
                if let Some(record) = self.surfaces.get_mut(&surface_id) {
                    record.a11y = Some(a11y);
                }
            }

            DisplayCmd::Focus { surface_id, modal } => {
                self.focused_surface = surface_id;
                self.modal_active = modal || !self.greeter_surfaces.is_empty();
                if self.desktop_shell_attached() {
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "focus",
                        "surface_id": surface_id,
                        "modal": self.modal_active,
                    }));
                }
                if let Some(sid) = surface_id
                    && let Some(handle) = self.surfaces.get(&sid).and_then(|r| r.handle)
                    && self.mode == WindowingMode::Rootless
                {
                    self.backend.focus_window(handle);
                }
            }

            DisplayCmd::Unmap { surface_id } => {
                if self.greeter_surfaces.remove(&surface_id) {
                    let still_modal = !self.greeter_surfaces.is_empty();
                    self.modal_active = still_modal;
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "greeter-modal",
                        "active": still_modal,
                    }));
                    return;
                }
                if self
                    .active_drag_lease
                    .as_ref()
                    .is_some_and(|l| l.surface_id == surface_id)
                {
                    self.active_drag_lease = None;
                }
                let mut notify_desktop = false;
                if let Some(removed) = self.surfaces.remove(&surface_id) {
                    notify_desktop = removed.in_desktop_shell && !removed.is_host_shell;
                    if let Some(handle) = removed.handle {
                        self.handle_to_surface.remove(&handle);
                        self.backend.destroy_surface(handle, self.mode);
                    }
                }
                if notify_desktop {
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "unmap",
                        "surface_id": surface_id,
                    }));
                }
                if self.focused_surface == Some(surface_id) {
                    self.focused_surface = self
                        .surfaces
                        .values()
                        .find(|r| !r.is_host_shell)
                        .map(|r| r.surface_id);
                }
            }

            DisplayCmd::SeatReset => {
                let drained: Vec<SurfaceRecord> = self.surfaces.drain().map(|(_, v)| v).collect();
                self.handle_to_surface.clear();
                self.focused_surface = None;
                self.active_drag_lease = None;
                self.greeter_surfaces.clear();
                self.modal_active = false;
                self.shell_state = None;
                self.layout_ready_seat = None;
                for rec in drained {
                    if let Some(handle) = rec.handle {
                        self.backend.destroy_surface(handle, self.mode);
                    }
                }
                if self.desktop_shell_attached() {
                    self.dispatch_desktop_shell_cmd(json!({ "kind": "seat-reset" }));
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "greeter-modal",
                        "active": false,
                    }));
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
                record.last_color = Some(color);
                if record.in_desktop_shell {
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "paint-pixel",
                        "surface_id": surface_id,
                        "color": color,
                    }));
                    return;
                }
                let Some(handle) = record.handle else {
                    return;
                };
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
                let w = width.max(1);
                let h = height.max(1);
                record.rect.width = w;
                record.rect.height = h;
                if record.in_desktop_shell {
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "resize-pixel",
                        "surface_id": surface_id,
                        "width": w,
                        "height": h,
                    }));
                    return;
                }
                let Some(handle) = record.handle else {
                    return;
                };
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

    /// Authenticate and handle an IPC JSON frame emitted by a Rootless sandboxed Document WebView.
    pub fn on_document_ipc(&mut self, handle: PixelSurfaceHandle, raw: &str) {
        let Some(surface_id) = self.handle_to_surface.get(&handle).copied() else {
            return;
        };
        let Some((expected_token, dispatch_hook)) = self.surfaces.get(&surface_id).and_then(|r| {
            if r.is_pixel || r.in_desktop_shell {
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
                let accepted = match &event {
                    DocumentControlEvent::Shortcut { key } if key == "lock" => {
                        self.trigger_lock_screen();
                        true
                    }
                    _ => match event.into_input_event(surface_id) {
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
                    },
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

    /// Authenticate and handle a typed IPC JSON frame emitted by the trusted Desktop Shell WebView
    /// (`os-shell://desktop-<nonce>/`).
    pub fn on_desktop_shell_ipc(&mut self, raw: &str) {
        let Some(expected_token) = self.desktop_shell_ipc_token.as_deref() else {
            return;
        };
        let Ok(payload) = parse_desktop_shell_ipc(expected_token, raw) else {
            return;
        };

        match payload {
            DesktopShellIpcPayload::ShellReady {
                desktop_width,
                desktop_height,
            } => {
                self.desktop_shell_ready = true;
                let queued = std::mem::take(&mut self.pending_desktop_shell_scripts);
                for script in queued {
                    self.backend.eval_desktop_shell_script(&script);
                }
                self.viewport = Rect {
                    x: 0,
                    y: 0,
                    width: desktop_width.max(64),
                    height: desktop_height.max(64),
                };
                let _ = self.kernel.inject_input(InputEvent::Viewport {
                    bounds: self.viewport,
                    mode: self.drag_mode,
                });
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "active-user",
                    "uid": self.active_uid,
                    "username": self.active_user,
                }));
            }
            DesktopShellIpcPayload::ViewportResized { width, height } => {
                self.viewport = Rect {
                    x: 0,
                    y: 0,
                    width: width.max(64),
                    height: height.max(64),
                };
                let _ = self.kernel.inject_input(InputEvent::Viewport {
                    bounds: self.viewport,
                    mode: self.drag_mode,
                });
            }
            DesktopShellIpcPayload::DocumentReady { surface_id } => {
                let queued = if let Some(rec) = self.surfaces.get_mut(&surface_id)
                    && rec.in_desktop_shell
                {
                    rec.doc_ready = true;
                    std::mem::take(&mut rec.pending_scripts)
                } else {
                    Vec::new()
                };
                for script in queued {
                    if self.desktop_shell_ready {
                        self.backend.eval_desktop_shell_script(&script);
                    } else if self.pending_desktop_shell_scripts.len() < 2048 {
                        self.pending_desktop_shell_scripts.push(script);
                    }
                }
            }
            DesktopShellIpcPayload::DocumentMessage { surface_id, text } => {
                if self
                    .surfaces
                    .get(&surface_id)
                    .is_some_and(|r| r.in_desktop_shell && !r.is_pixel)
                {
                    let _ = self
                        .kernel
                        .inject_input(InputEvent::DocumentMessage { surface_id, text });
                }
            }
            DesktopShellIpcPayload::DocumentControl {
                surface_id,
                serial,
                event,
            } => {
                if !self
                    .surfaces
                    .get(&surface_id)
                    .is_some_and(|r| r.in_desktop_shell && !r.is_pixel)
                {
                    return;
                }
                let accepted = match &event {
                    DocumentControlEvent::Shortcut { key } if key == "lock" => {
                        self.trigger_lock_screen();
                        true
                    }
                    _ => match event.into_input_event(surface_id) {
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
                    },
                };
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "doc-control-ack",
                    "surface_id": surface_id,
                    "serial": serial,
                    "accepted": accepted,
                }));
            }
            DesktopShellIpcPayload::DocumentAssetRead {
                surface_id,
                req_id,
                asset_id,
                offset,
                length,
            } => {
                let pin_id = self
                    .surfaces
                    .get(&surface_id)
                    .and_then(|r| r.asset_pins.get(&asset_id).copied());
                let payload = match pin_id {
                    Some(pid) => match self
                        .kernel
                        .read_pinned_asset(pid, surface_id, offset, length)
                    {
                        Ok(bytes) => json!({
                            "kind": "doc-asset-range",
                            "surface_id": surface_id,
                            "req_id": req_id,
                            "bytes_b64": base64_encode(&bytes),
                        }),
                        Err(errno) => json!({
                            "kind": "doc-asset-range",
                            "surface_id": surface_id,
                            "req_id": req_id,
                            "error": format!("{errno:?}"),
                        }),
                    },
                    None => json!({
                        "kind": "doc-asset-range",
                        "surface_id": surface_id,
                        "req_id": req_id,
                        "error": "ENOENT",
                    }),
                };
                self.dispatch_desktop_shell_cmd(payload);
            }
            DesktopShellIpcPayload::SurfaceInput { event } => match event {
                DesktopSurfaceInput::Shortcut { key, .. } if key == "lock" => {
                    self.trigger_lock_screen();
                }
                DesktopSurfaceInput::InteractiveOpEnd {
                    lease_id,
                    surface_id,
                    rect,
                    snap_hint,
                    canceled,
                } => {
                    if self
                        .active_drag_lease
                        .as_ref()
                        .is_some_and(|l| l.lease_id == lease_id)
                    {
                        self.active_drag_lease = None;
                    }
                    let _ = self.kernel.inject_input(InputEvent::InteractiveOpEnd {
                        lease_id,
                        surface_id,
                        rect,
                        snap_hint,
                        canceled,
                    });
                }
                other => {
                    if let Some(input_ev) = other.into_input_event() {
                        if let InputEvent::FocusRequest { surface_id } = &input_ev {
                            self.focused_surface = Some(*surface_id);
                        }
                        let _ = self.kernel.inject_input(input_ev);
                    }
                }
            },
            DesktopShellIpcPayload::ShellAction { action } => {
                let _ = self
                    .kernel
                    .inject_input(InputEvent::ShellInput { action });
            }
            DesktopShellIpcPayload::Greeter { op } => match op {
                DesktopGreeterOp::Refresh => {
                    if let Ok(status) = self.kernel.greeter_status(self.active_uid) {
                        self.dispatch_desktop_shell_cmd(json!({
                            "kind": "greeter-modal",
                            "active": self.modal_active(),
                            "status": status,
                        }));
                    }
                }
                DesktopGreeterOp::Lock => {
                    self.trigger_lock_screen();
                }
                DesktopGreeterOp::Unlock { password } => {
                    match self.kernel.unlock_verify(self.active_uid, &password) {
                        Ok(()) => {
                            if let Err(err) = self.kernel.stop_greeter() {
                                self.dispatch_desktop_shell_cmd(json!({
                                    "kind": "greeter-error",
                                    "message": err,
                                }));
                            }
                        }
                        Err(_) => {
                            self.dispatch_desktop_shell_cmd(json!({
                                "kind": "greeter-error",
                                "message": "Invalid password.",
                            }));
                        }
                    }
                }
                DesktopGreeterOp::SwitchUser { username, password } => {
                    if let Err(err) = self.switch_local_user(&username, &password) {
                        self.dispatch_desktop_shell_cmd(json!({
                            "kind": "greeter-error",
                            "message": err,
                        }));
                    }
                }
            },
            DesktopShellIpcPayload::Power { op } => match op {
                DesktopPowerAction::CloseHost => {
                    self.exit_requested = true;
                }
                action => {
                    if let Err(err) = self.kernel.request_power_action(action) {
                        self.dispatch_desktop_shell_cmd(json!({
                            "kind": "notify",
                            "id": 0,
                            "owner_pid": 0,
                            "title": "System Power",
                            "body": err,
                        }));
                    }
                }
            },
            DesktopShellIpcPayload::ThemeChanged { theme } => {
                self.set_theme(&theme);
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

    /// Route a native keyboard press (Pixel windows & global `Ctrl+Alt+L` lock shortcut).
    pub fn on_key_down(&mut self, handle: PixelSurfaceHandle, input: KeyInput) {
        if is_lock_shortcut(&input) {
            self.trigger_lock_screen();
            return;
        }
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
        launched_as_uid: Vec<(u32, String)>,
        started_shells: Vec<u32>,
        stopped_shells: Vec<u32>,
        greeter_starts: u32,
        greeter_stops: u32,
        killed_pids: Vec<u32>,
        power_actions: Vec<DesktopPowerAction>,
        unlock_password: Option<String>,
        switch_targets: HashMap<String, (String, NativeLocalAccountSummary)>,
        soft_reboot_fail_attempts: u32,
        graphical_restarts: u32,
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

        fn launch_builtin_app_as_uid(&mut self, uid: u32, argv: Vec<String>) -> Result<u32, Errno> {
            let cmd = argv.join(" ");
            self.launched_apps.push(cmd.clone());
            self.launched_as_uid.push((uid, cmd));
            Ok(200 + self.launched_as_uid.len() as u32)
        }

        fn start_graphical_session(&mut self, active_uid: u32) -> Result<(), String> {
            self.graphical_restarts += 1;
            if self.soft_reboot_fail_attempts > 0 {
                self.soft_reboot_fail_attempts -= 1;
                return Err("transient ECONNREFUSED".into());
            }
            self.started_shells.push(active_uid);
            Ok(())
        }

        fn start_desktop_shell(&mut self, uid: u32) -> Result<(), String> {
            self.started_shells.push(uid);
            Ok(())
        }

        fn stop_desktop_shell(&mut self, uid: u32) -> Result<(), String> {
            self.stopped_shells.push(uid);
            Ok(())
        }

        fn start_greeter(&mut self) -> Result<(), String> {
            self.greeter_starts += 1;
            Ok(())
        }

        fn stop_greeter(&mut self) -> Result<(), String> {
            self.greeter_stops += 1;
            Ok(())
        }

        fn unlock_verify(&mut self, _uid: u32, password: &str) -> Result<(), Errno> {
            match self.unlock_password.as_deref() {
                Some(expected) if expected != password => Err(Errno::EACCES),
                _ => Ok(()),
            }
        }

        fn authenticate_switch(
            &mut self,
            username: &str,
            password: &str,
        ) -> Result<NativeLocalAccountSummary, Errno> {
            let Some((expected_pw, acct)) = self.switch_targets.get(username) else {
                return Err(Errno::ENOENT);
            };
            if expected_pw != password {
                return Err(Errno::EACCES);
            }
            Ok(acct.clone())
        }

        fn kill_surface_owner(&mut self, pid: u32) -> Result<(), Errno> {
            self.killed_pids.push(pid);
            Ok(())
        }

        fn request_power_action(&mut self, action: DesktopPowerAction) -> Result<(), String> {
            self.power_actions.push(action);
            Ok(())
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
        desktop_scripts: Vec<String>,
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

        fn eval_desktop_shell_script(&mut self, script: &str) {
            self.desktop_scripts.push(script.to_string());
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

    #[test]
    fn desktop_shell_lifecycle_drag_lease_greeter_user_switch_and_soft_reboot() {
        let mut kernel = MockKernel::default();
        kernel.unlock_password = Some("secret-root".into());
        kernel.switch_targets.insert(
            "alice".into(),
            (
                "alice-pass".into(),
                NativeLocalAccountSummary {
                    username: "alice".into(),
                    uid: 60001,
                    gid: 60001,
                    home: "/home/alice".into(),
                    has_password: true,
                    is_homed: true,
                    active: true,
                },
            ),
        );
        let mut wm = NativeWindowManager::new(
            WindowingMode::Desktop,
            PreferredPixelBackend::Auto,
            Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            false,
            MockBackend::default(),
            kernel,
        );
        let shell_token = "aabbccddeeff00112233445566778899".to_string();
        wm.attach_desktop_shell(shell_token.clone(), "__hook".into());
        wm.set_default_desktop_apps(vec![vec!["/usr/bin/terminal".into()]]);

        // 1. Desktop-shell Host surfaces (Background & Panel) must NOT create native pixel surfaces.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 1,
            owner_pid: 20,
            role: SurfaceRole::Background,
            rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            document: None,
            app_id: Some("desktop-background".into()),
            generation: 1,
        }));
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 2,
            owner_pid: 20,
            role: SurfaceRole::Panel,
            rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 44,
            },
            document: None,
            app_id: Some("desktop-panel".into()),
            generation: 1,
        }));
        assert!(wm.backend.created.is_empty());
        assert!(wm.surface(1).unwrap().is_host_shell);
        assert!(wm.surface(2).unwrap().is_host_shell);

        // 2. Map a Document window (`terminal`) into Desktop Shell & confirm pre-ready queuing.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 10,
            owner_pid: 31,
            role: SurfaceRole::Window,
            rect: Rect {
                x: 40,
                y: 40,
                width: 640,
                height: 420,
            },
            document: Some(make_verified_doc("terminal")),
            app_id: Some("terminal".into()),
            generation: 1,
        }));
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::DocumentReply {
            surface_id: 10,
            text: "queued-before-shell-ready".into(),
        }));
        // Shell is not ready yet so nothing has been evaluated yet.
        assert!(wm.backend.desktop_scripts.is_empty());

        // 3. ShellReady flushes map-document & injects Viewport; DocumentReady flushes DocumentReply.
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": { "type": "shell_ready", "desktop_width": 1280, "desktop_height": 764 }
            })
            .to_string(),
        );
        assert!(wm
            .backend
            .desktop_scripts
            .iter()
            .any(|s| s.contains("\"kind\":\"map-document\"") && s.contains("script-src 'sha384-")));
        assert!(!wm
            .backend
            .desktop_scripts
            .iter()
            .any(|s| s.contains("queued-before-shell-ready")));

        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": { "type": "document_ready", "surface_id": 10 }
            })
            .to_string(),
        );
        assert!(wm
            .backend
            .desktop_scripts
            .iter()
            .any(|s| s.contains("queued-before-shell-ready")));

        // 4. LocalLease drag begin -> progress -> end clears active_drag_lease & forwards to compositor.
        let lease = DragLease {
            lease_id: 99,
            surface_id: 10,
            op: os_gui_proto::InteractiveOp::Move,
            start_rect: Rect {
                x: 40,
                y: 40,
                width: 640,
                height: 420,
            },
            restore_rect: None,
            pointer_id: 1_000_001,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 764,
            },
            min_size: os_gui_proto::Size {
                width: 240,
                height: 160,
            },
            max_size: None,
            snap_zones: vec![
                os_gui_proto::SnapZone::Top,
                os_gui_proto::SnapZone::Left,
                os_gui_proto::SnapZone::Right,
            ],
            expires_at_ms: 99_999,
        };
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::BeginInteractiveOp {
            lease,
        }));
        assert_eq!(wm.active_drag_lease().unwrap().lease_id, 99);
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": {
                    "type": "surface_input",
                    "event": {
                        "op": "interactive_op_end",
                        "lease_id": 99,
                        "surface_id": 10,
                        "rect": { "x": 10, "y": 40, "width": 640, "height": 420 },
                        "snap_hint": "left",
                        "canceled": false
                    }
                }
            })
            .to_string(),
        );
        assert!(wm.active_drag_lease().is_none());
        assert!(wm.kernel.inputs.iter().any(|ev| matches!(
            ev,
            InputEvent::InteractiveOpEnd {
                lease_id: 99,
                snap_hint: Some(os_gui_proto::SnapZone::Left),
                canceled: false,
                ..
            }
        )));

        // 5. Reserved Ctrl+Alt+L (`lock`) triggers greeter.service; greeter maps modal surface.
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": {
                    "type": "surface_input",
                    "event": { "op": "shortcut", "surface_id": 10, "key": "lock" }
                }
            })
            .to_string(),
        );
        assert_eq!(wm.kernel.greeter_starts, 1);

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 50,
            owner_pid: 40,
            role: SurfaceRole::Greeter,
            rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 764,
            },
            document: None,
            app_id: Some("greeter".into()),
            generation: 1,
        }));
        assert!(wm.modal_active());
        assert_eq!(wm.greeter_surface_count(), 1);

        // Wrong password fails closed with greeter-error and NEVER stops greeter.
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": { "type": "greeter", "op": { "op": "unlock", "password": "wrong" } }
            })
            .to_string(),
        );
        assert_eq!(wm.kernel.greeter_stops, 0);
        assert!(wm
            .backend
            .desktop_scripts
            .last()
            .unwrap()
            .contains("\"kind\":\"greeter-error\""));

        // Switch user to homed user `alice` (uid 60001): stops root shell, kills root app pid 31,
        // starts alice shell, stops greeter, updates active user, and relaunches terminal as 60001!
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": {
                    "type": "greeter",
                    "op": { "op": "switch_user", "username": "alice", "password": "alice-pass" }
                }
            })
            .to_string(),
        );
        assert_eq!(wm.active_uid(), 60001);
        assert_eq!(wm.active_user(), "alice");
        assert_eq!(wm.kernel.stopped_shells, vec![0]);
        assert_eq!(wm.kernel.started_shells, vec![60001]);
        assert_eq!(wm.kernel.killed_pids, vec![31]);
        assert_eq!(wm.kernel.greeter_stops, 1);
        assert_eq!(
            wm.kernel.launched_as_uid,
            vec![(60001, "/usr/bin/terminal".into())]
        );

        // Unmapping greeter clears modal state.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Unmap {
            surface_id: 50,
        }));
        assert!(!wm.modal_active());

        // 6. Stage 2 soft-reboot cutover: SeatReset + SoftReboot event + exponential-backoff recovery!
        //    Since `alice` (60001) is a `systemd-homed` user whose LUKS2 home is deactivated on
        //    soft-reboot, the host cleanly resets seat identity back to uid 0 before reattaching.
        wm.kernel.soft_reboot_fail_attempts = 2;
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::SeatReset));
        wm.handle_kernel_event(NativeGuiEvent::System(
            NativeSystemLifecycleEvent::SoftReboot {
                soft_reboot_count: 1,
                attempt_id: 2,
            },
        ));
        assert!(wm.is_restarting_graphical());
        assert_eq!(wm.soft_reboot_count(), 1);
        assert_eq!(wm.active_uid(), 0);
        wm.restart_graphical_after_soft_reboot(Duration::from_secs(2))
            .unwrap();
        assert!(!wm.is_restarting_graphical());
        assert_eq!(wm.kernel.graphical_restarts, 3);
        assert!(wm
            .kernel
            .inputs
            .iter()
            .any(|e| matches!(e, InputEvent::SeatLayoutInit { seat_id } if seat_id == "seat0")));

        // 7. Ordered power actions (`poweroff` + PID 1 shutdown event + CloseHost).
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": { "type": "power", "op": "power_off" }
            })
            .to_string(),
        );
        assert_eq!(wm.kernel.power_actions, vec![DesktopPowerAction::PowerOff]);
        wm.handle_kernel_event(NativeGuiEvent::System(
            NativeSystemLifecycleEvent::Shutdown {
                reboot: false,
                boot_menu: false,
            },
        ));
        assert!(wm.is_powered_off());
        assert!(wm
            .backend
            .desktop_scripts
            .last()
            .unwrap()
            .contains("\"kind\":\"poweroff\""));
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": { "type": "power", "op": "close_host" }
            })
            .to_string(),
        );
        assert!(wm.should_exit());
    }
}
