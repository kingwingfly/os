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
    build_dispatch_pdf_frame_js, build_dispatch_theme_js, builtin_app_launch_argv,
    parse_document_ipc,
};
use crate::input::{is_lock_shortcut, key_event_to_input, pointer_down};
use crate::pixel::PixelPresentError;
use crate::portal::{LinuxPortalBackend, PortalBackend, sanitize_export_filename};
use crate::preview_host::NativePreviewEngine;
use crate::renderer::SoftwareSceneRenderer;
use os_abi::Errno;
use os_gui_proto::{
    A11y, AccountPortalAction, AccountPortalOutcome, AssetStreamMode, CloudAccountSummary,
    DesktopPortalAction, DesktopPortalOutcome, DisplayCmd, DisplayEvent, DragLease, DragMode,
    InputEvent, KeyInput, LocalIdentitySummary, MAX_ARCHIVE_BYTES, MAX_CLOUD_API_REQ_BODY_BYTES,
    MAX_EXPORT_FD, MAX_PDF_BYTES, MAX_PIXEL_SCENE_IN_FLIGHT, MediaControlOp, MediaEventPayload,
    MountConsentAction, MountConsentOutcome, PixelBackend, PixelSceneFrame, PortalRequest,
    PortalResponse, PreviewJobKind, PreviewJobOutput, Rect, SessionEventOp, ShellAction,
    ShellStateView, SurfaceId, SurfaceRole, WindowChromeSpec, WindowState,
    valid_cloud_api_method, valid_cloud_api_path,
};
use os_native::{
    MAX_GUI_PIN_READ_CHUNK, NativeGreeterStatus, NativeGuiEvent, NativeLocalAccountSummary,
    NativeOsHost, NativePixelCmd, NativeSystemLifecycleEvent,
};
use serde_json::json;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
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

    /// Release a single kernel-pinned GUI asset FD (`PIN_FD`) after export or preview consumption.
    fn unpin_asset(&mut self, _pin_id: u64) {}

    /// Stage a picked host file at `/run/gui/pick-<request_id>[-<index>]` (`0600`, uid 0) for
    /// compositor `ARM_PICK` + `SCM_RIGHTS` delivery.
    fn stage_picked_file(
        &mut self,
        _request_id: u64,
        _index: u32,
        _total: u32,
        _data: Vec<u8>,
    ) -> Result<(), Errno> {
        Ok(())
    }

    /// Clean up any leftover staged picker files for `request_id`.
    fn cleanup_picked_files(&mut self, _request_id: u64) -> Result<(), Errno> {
        Ok(())
    }

    /// Register a consented host Linux directory as a `hostfs` mount source on `/run/mount/host.sock`.
    fn register_host_folder(
        &mut self,
        _host_path: PathBuf,
        _writable: bool,
        _execute: bool,
        _owner_uid: u32,
    ) -> Result<(String, String, bool), Errno> {
        Err(Errno::ENOSYS)
    }

    /// Renew an existing host Linux directory mount source.
    fn renew_host_folder(
        &mut self,
        _source_id: &str,
        _writable: bool,
        _owner_uid: u32,
    ) -> Result<(), Errno> {
        Err(Errno::ENOSYS)
    }

    /// Query local POSIX + CowFS identity summary for `AccountPortalAction::Status`.
    fn local_identity(&mut self, active_uid: u32) -> Result<LocalIdentitySummary, Errno> {
        Ok(LocalIdentitySummary {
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
            root_volume_uuid: None,
            forked_from: None,
            ephemeral_if_unmodified: false,
            can_sudo: active_uid == 0,
            root_fstype: "cowfs".into(),
        })
    }

    /// Read `$HOME/.config/os/settings.json` for `uid`.
    fn read_user_settings(&mut self, _uid: u32) -> Result<Option<String>, Errno> {
        Ok(None)
    }

    /// Persist `$HOME/.config/os/settings.json` (`0600`) for `uid`.
    fn write_user_settings(
        &mut self,
        _uid: u32,
        _theme: &str,
        _dock_autohide: bool,
    ) -> Result<(), Errno> {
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

    fn unpin_asset(&mut self, pin_id: u64) {
        self.host.unpin_gui_asset(pin_id);
    }

    fn stage_picked_file(
        &mut self,
        request_id: u64,
        index: u32,
        total: u32,
        data: Vec<u8>,
    ) -> Result<(), Errno> {
        self.host
            .stage_gui_picked_file(request_id, index, total, data)
    }

    fn cleanup_picked_files(&mut self, request_id: u64) -> Result<(), Errno> {
        self.host.cleanup_gui_picked_files(request_id)
    }

    fn register_host_folder(
        &mut self,
        host_path: PathBuf,
        writable: bool,
        execute: bool,
        owner_uid: u32,
    ) -> Result<(String, String, bool), Errno> {
        self.host
            .register_host_folder_source(host_path, writable, execute, owner_uid)
    }

    fn renew_host_folder(
        &mut self,
        source_id: &str,
        writable: bool,
        owner_uid: u32,
    ) -> Result<(), Errno> {
        self.host
            .renew_host_folder_source(source_id, writable, owner_uid)
    }

    fn local_identity(&mut self, active_uid: u32) -> Result<LocalIdentitySummary, Errno> {
        self.host.local_identity_summary(active_uid)
    }

    fn read_user_settings(&mut self, uid: u32) -> Result<Option<String>, Errno> {
        self.host.read_user_gui_settings(uid)
    }

    fn write_user_settings(
        &mut self,
        uid: u32,
        theme: &str,
        dock_autohide: bool,
    ) -> Result<(), Errno> {
        self.host
            .write_user_gui_settings(uid, theme, dock_autohide)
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

    /// Present a validated `pixel-scene-v1` 3D/2D scene frame onto an active pixel surface.
    fn present_pixel_scene(
        &mut self,
        _handle: PixelSurfaceHandle,
        _scene: &PixelSceneFrame,
    ) -> Result<(), PixelPresentError> {
        Ok(())
    }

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

    /// Toggle borderless fullscreen on a specific rootless window handle or the Desktop window
    /// (`handle = None`), returning the resulting fullscreen state.
    fn set_window_fullscreen(
        &mut self,
        _handle: Option<PixelSurfaceHandle>,
        active: bool,
    ) -> Result<bool, String> {
        Ok(active)
    }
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
    pub last_scene: Option<PixelSceneFrame>,
    pub pending_scenes: VecDeque<PixelSceneFrame>,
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
    // ---- Native Portals & Preview Engine (#148 Phase 5) ----
    portal: Box<dyn PortalBackend>,
    preview_engine: NativePreviewEngine,
    dock_autohide: bool,
    fullscreen_active: bool,
    fullscreen_surface: Option<SurfaceId>,
    cancelled_picks: HashSet<u64>,
    session_event_subscribers: HashSet<SurfaceId>,
    desktop_pixel_renderers: HashMap<SurfaceId, SoftwareSceneRenderer>,
    /// Bounded retry queue for mandatory `DisplayEvent`s that hit transient `EAGAIN` on `/dev/input`.
    pending_display_events: VecDeque<(u32, DisplayEvent)>,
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
            portal: Box::new(LinuxPortalBackend::new()),
            preview_engine: NativePreviewEngine::new(),
            dock_autohide: false,
            fullscreen_active: false,
            fullscreen_surface: None,
            cancelled_picks: HashSet::new(),
            session_event_subscribers: HashSet::new(),
            desktop_pixel_renderers: HashMap::new(),
            pending_display_events: VecDeque::new(),
        }
    }

    /// Deliver a mandatory `DisplayEvent` to the kernel, retrying on transient `EAGAIN`
    /// so `FramePresented` / `FrameDropped` / `SurfaceReady` / `SurfaceDeviceLost` are never
    /// silently stranded under `/dev/input` queue pressure.
    fn emit_display_event(&mut self, owner_pid: u32, event: DisplayEvent) {
        self.flush_pending_display_events();
        if !self.pending_display_events.is_empty() {
            if self.pending_display_events.len() < 64 {
                self.pending_display_events.push_back((owner_pid, event));
            }
            return;
        }
        if let Err(Errno::EAGAIN) = self.kernel.inject_display(owner_pid, event.clone())
            && self.pending_display_events.len() < 64
        {
            self.pending_display_events.push_back((owner_pid, event));
        }
    }

    /// Retry any queued `DisplayEvent`s that previously hit transient `Errno::EAGAIN`.
    pub fn flush_pending_display_events(&mut self) {
        while let Some((pid, ev)) = self.pending_display_events.pop_front() {
            match self.kernel.inject_display(pid, ev.clone()) {
                Ok(()) => {}
                Err(Errno::EAGAIN) => {
                    self.pending_display_events.push_front((pid, ev));
                    break;
                }
                Err(_) => {
                    // Permanent error (e.g. stale generation or unmapped surface): drop cleanly.
                }
            }
        }
    }

    /// Replace the native Linux portal backend (used by headless/CI tests to inject deterministic
    /// file/folder picker, export, clipboard, and notification mocks).
    pub fn with_portal_backend(mut self, portal: Box<dyn PortalBackend>) -> Self {
        self.portal = portal;
        self
    }

    pub fn dock_autohide(&self) -> bool {
        self.dock_autohide
    }

    pub fn is_fullscreen(&self) -> bool {
        self.fullscreen_active
    }

    pub fn open_preview_pdfs(&self) -> usize {
        self.preview_engine.open_pdf_count()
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
        self.flush_pending_display_events();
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
                            last_scene: None,
                            pending_scenes: VecDeque::new(),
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
                    last_scene: None,
                    pending_scenes: VecDeque::new(),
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
                self.portal.notify(id, owner_pid, &title, &body);
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "notify",
                    "id": id,
                    "owner_pid": owner_pid,
                    "title": title,
                    "body": body,
                }));
            }

            DisplayCmd::DismissNotification { id } => {
                self.portal.dismiss_notification(id);
                self.dispatch_desktop_shell_cmd(json!({
                    "kind": "dismiss-notification",
                    "id": id,
                }));
            }

            DisplayCmd::ClipboardWrite { item } => {
                if let Err(err) = self.portal.clipboard_write(&item) {
                    eprintln!("os-native-gui: clipboard write failed: {err:?}");
                }
            }

            DisplayCmd::PickFile {
                surface_id,
                request_id,
                owner_pid: _,
                multiple,
                cloud_dest: _,
            } => {
                self.handle_pick_file_cmd(surface_id, request_id, multiple);
            }

            DisplayCmd::CancelPicker { request_id } => {
                self.cancelled_picks.insert(request_id);
                let _ = self.kernel.cleanup_picked_files(request_id);
            }

            DisplayCmd::PickerDelivered { request_id } => {
                self.cancelled_picks.remove(&request_id);
                let _ = self.kernel.cleanup_picked_files(request_id);
            }

            DisplayCmd::ExportFile {
                request_id: _,
                surface_id,
                owner_pid,
                filename,
                mime,
                data,
                pin_id,
                size,
            } => {
                self.handle_export_file_cmd(
                    surface_id,
                    owner_pid,
                    &filename,
                    &mime,
                    data.map(|b| b.0),
                    pin_id,
                    size,
                );
            }

            DisplayCmd::SetFullscreen { surface_id, active } => {
                self.handle_set_fullscreen_cmd(surface_id, active);
            }

            DisplayCmd::Portal {
                request_id,
                surface_id,
                owner_pid,
                request,
            } => {
                self.handle_portal_cmd(request_id, surface_id, owner_pid, request);
            }

            DisplayCmd::PreviewJob {
                surface_id,
                owner_pid,
                job_id,
                kind,
                pin_id,
                size,
            } => {
                self.handle_preview_job_cmd(surface_id, owner_pid, job_id, kind, pin_id, size);
            }

            DisplayCmd::MediaControl {
                surface_id,
                owner_pid: _,
                request_id,
                control,
            } => {
                self.handle_media_control_cmd(surface_id, request_id, control);
            }

            DisplayCmd::SessionEvents {
                surface_id,
                owner_pid: _,
                control,
            } => {
                self.handle_session_events_cmd(surface_id, control);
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
                    record.last_scene = None;
                    record.pending_scenes.clear();
                    record.rect.width = rect.width;
                    record.rect.height = rect.height;
                    self.desktop_pixel_renderers.remove(&surface_id);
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
                record.last_scene = None;
                record.pending_scenes.clear();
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
                self.preview_engine.close_surface(surface_id);
                self.session_event_subscribers.remove(&surface_id);
                self.desktop_pixel_renderers.remove(&surface_id);
                if self.fullscreen_surface == Some(surface_id) {
                    let _ = self.backend.set_window_fullscreen(None, false);
                    self.fullscreen_surface = None;
                    self.fullscreen_active = false;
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
                self.preview_engine.clear();
                self.session_event_subscribers.clear();
                self.cancelled_picks.clear();
                self.desktop_pixel_renderers.clear();
                self.pending_display_events.clear();
                if self.fullscreen_active {
                    let _ = self.backend.set_window_fullscreen(None, false);
                    self.fullscreen_active = false;
                    self.fullscreen_surface = None;
                }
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

            DisplayCmd::DndTracking { .. } | DisplayCmd::SetGameEmbed { .. } => {}
        }
    }

    fn read_all_pinned_bytes(
        &mut self,
        pin_id: u64,
        surface_id: SurfaceId,
        size: u64,
        max_bytes: u64,
    ) -> Result<Vec<u8>, Errno> {
        let res = (|| {
            if size > max_bytes {
                return Err(Errno::EFBIG);
            }
            let mut out = Vec::with_capacity((size as usize).min(1024 * 1024));
            let mut offset = 0u64;
            while offset < size {
                let want = (size - offset).min(MAX_GUI_PIN_READ_CHUNK as u64) as u32;
                let chunk = self
                    .kernel
                    .read_pinned_asset(pin_id, surface_id, offset, want)?;
                if chunk.is_empty() {
                    break;
                }
                offset = offset.saturating_add(chunk.len() as u64);
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        })();
        self.kernel.unpin_asset(pin_id);
        res
    }

    fn handle_pick_file_cmd(&mut self, surface_id: SurfaceId, request_id: u64, multiple: bool) {
        if self.cancelled_picks.remove(&request_id) {
            return;
        }
        let picked = match self.portal.pick_files(multiple) {
            Ok(files) => files,
            Err(_) => Vec::new(),
        };
        if self.cancelled_picks.remove(&request_id) || picked.is_empty() {
            let _ = self.kernel.inject_input(InputEvent::PickerResult {
                surface_id,
                request_id,
                chosen: false,
                name: None,
                size: 0,
                index: 0,
                total: 0,
            });
            return;
        }
        let total = picked.len().min(u32::MAX as usize) as u32;
        for (idx, file) in picked.into_iter().take(total as usize).enumerate() {
            let size = file.bytes.len() as u64;
            if self
                .kernel
                .stage_picked_file(request_id, idx as u32, total, file.bytes)
                .is_err()
            {
                let _ = self.kernel.cleanup_picked_files(request_id);
                let _ = self.kernel.inject_input(InputEvent::PickerResult {
                    surface_id,
                    request_id,
                    chosen: false,
                    name: None,
                    size: 0,
                    index: idx as u32,
                    total,
                });
                return;
            }
            let _ = self.kernel.inject_input(InputEvent::PickerResult {
                surface_id,
                request_id,
                chosen: true,
                name: Some(file.name),
                size,
                index: idx as u32,
                total,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_export_file_cmd(
        &mut self,
        surface_id: SurfaceId,
        owner_pid: u32,
        filename: &str,
        mime: &str,
        inline_data: Option<Vec<u8>>,
        pin_id: Option<u64>,
        size: u64,
    ) {
        let valid_owner = self
            .surfaces
            .get(&surface_id)
            .is_some_and(|rec| rec.owner_pid == owner_pid);
        if !valid_owner {
            if let Some(pid) = pin_id {
                self.kernel.unpin_asset(pid);
            }
            return;
        }
        let bytes = match (inline_data, pin_id) {
            (Some(data), None) => {
                if data.len() as u64 > MAX_EXPORT_FD {
                    return;
                }
                data
            }
            (None, Some(pid)) => {
                match self.read_all_pinned_bytes(pid, surface_id, size, MAX_EXPORT_FD) {
                    Ok(data) => data,
                    Err(err) => {
                        eprintln!("os-native-gui: export pinned read failed: {err:?}");
                        return;
                    }
                }
            }
            (_, Some(pid)) => {
                self.kernel.unpin_asset(pid);
                return;
            }
            (None, None) => return,
        };
        let safe_name = sanitize_export_filename(filename);
        if let Err(err) = self.portal.export_file(&safe_name, mime, &bytes)
            && err != Errno::ECANCELED
        {
            eprintln!("os-native-gui: export '{safe_name}' failed: {err:?}");
        }
    }

    fn apply_fullscreen(
        &mut self,
        surface_id: Option<SurfaceId>,
        active: bool,
    ) -> Result<bool, String> {
        let handle = match (self.mode, surface_id) {
            (WindowingMode::Rootless, Some(sid)) => self.surfaces.get(&sid).and_then(|r| r.handle),
            _ => None,
        };
        let actual = self.backend.set_window_fullscreen(handle, active)?;
        self.fullscreen_active = actual;
        self.fullscreen_surface = if actual { surface_id } else { None };
        let _ = self.kernel.inject_input(InputEvent::FullscreenChanged {
            surface_id,
            active: actual,
            error: None,
        });
        Ok(actual)
    }

    fn handle_set_fullscreen_cmd(&mut self, surface_id: SurfaceId, active: bool) {
        if let Err(err) = self.apply_fullscreen(Some(surface_id), active) {
            let _ = self.kernel.inject_input(InputEvent::FullscreenChanged {
                surface_id: Some(surface_id),
                active: self.fullscreen_active,
                error: Some(err),
            });
        }
    }

    fn handle_preview_job_cmd(
        &mut self,
        surface_id: SurfaceId,
        owner_pid: u32,
        job_id: u64,
        kind: PreviewJobKind,
        pin_id: Option<u64>,
        size: u64,
    ) {
        let valid_owner = self
            .surfaces
            .get(&surface_id)
            .is_some_and(|rec| rec.owner_pid == owner_pid);
        if !valid_owner {
            if let Some(pid) = pin_id {
                self.kernel.unpin_asset(pid);
            }
            let _ = self.kernel.inject_input(InputEvent::PreviewJobResult {
                surface_id,
                job_id,
                output: PreviewJobOutput::Error {
                    detail: "surface ownership check failed".into(),
                },
            });
            return;
        }
        let max_bytes = match &kind {
            PreviewJobKind::PdfOpen {} => MAX_PDF_BYTES,
            PreviewJobKind::ListArchive {} => MAX_ARCHIVE_BYTES,
            _ => MAX_EXPORT_FD,
        };
        let pinned_bytes = match pin_id {
            Some(pid) => match self.read_all_pinned_bytes(pid, surface_id, size, max_bytes) {
                Ok(b) => Some(b),
                Err(err) => {
                    let _ = self.kernel.inject_input(InputEvent::PreviewJobResult {
                        surface_id,
                        job_id,
                        output: PreviewJobOutput::Error {
                            detail: format!("failed reading pinned preview input: {err:?}"),
                        },
                    });
                    return;
                }
            },
            None => None,
        };

        let exec = self.preview_engine.execute(surface_id, kind, pinned_bytes);
        if let Some(frame) = exec.pdf_frame {
            if self
                .surfaces
                .get(&surface_id)
                .is_some_and(|r| r.in_desktop_shell && !r.is_pixel)
            {
                self.dispatch_desktop_doc_cmd(
                    surface_id,
                    json!({
                        "kind": "doc-pdf-frame",
                        "surface_id": surface_id,
                        "doc_id": frame.doc_id,
                        "page": frame.page,
                        "width": frame.width,
                        "height": frame.height,
                        "pixels_b64": base64_encode(&frame.pixels),
                    }),
                );
            } else if let Some(hook) = self
                .surfaces
                .get(&surface_id)
                .and_then(|r| r.dispatch_hook.clone())
            {
                let js = build_dispatch_pdf_frame_js(
                    &hook,
                    frame.doc_id,
                    frame.page,
                    frame.width,
                    frame.height,
                    &frame.pixels,
                );
                self.dispatch_script_to_surface(surface_id, js);
            }
        }
        let _ = self.kernel.inject_input(InputEvent::PreviewJobResult {
            surface_id,
            job_id,
            output: exec.output,
        });
    }

    fn handle_portal_cmd(
        &mut self,
        request_id: u64,
        surface_id: SurfaceId,
        owner_pid: u32,
        request: PortalRequest,
    ) {
        let valid_owner = self
            .surfaces
            .get(&surface_id)
            .is_some_and(|rec| rec.owner_pid == owner_pid);
        if !valid_owner {
            let response = PortalResponse::canceled(request.kind(), Errno::EACCES);
            let _ = self.kernel.inject_input(InputEvent::PortalResult {
                request_id,
                surface_id,
                response,
            });
            return;
        }
        let response = match request {
            PortalRequest::Desktop { action } => self.handle_desktop_portal(action),
            PortalRequest::Mounts { action } => self.handle_mounts_portal(action),
            PortalRequest::Account { action } => self.handle_account_portal(action),
        };
        let _ = self.kernel.inject_input(InputEvent::PortalResult {
            request_id,
            surface_id,
            response,
        });
    }

    fn handle_desktop_portal(&mut self, action: DesktopPortalAction) -> PortalResponse {
        match action {
            DesktopPortalAction::GetPreferences {} => {
                if let Ok(Some(raw)) = self.kernel.read_user_settings(self.active_uid)
                    && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                {
                    if let Some(t) = val.get("theme").and_then(|v| v.as_str())
                        && matches!(t, "light" | "dark")
                    {
                        self.theme = t.to_string();
                    }
                    if let Some(ah) = val.get("dock_autohide").and_then(|v| v.as_bool()) {
                        self.dock_autohide = ah;
                    }
                }
                PortalResponse::Desktop {
                    outcome: DesktopPortalOutcome::Preferences {
                        theme: self.theme.clone(),
                        dock_autohide: self.dock_autohide,
                        fullscreen: self.fullscreen_active,
                    },
                }
            }
            DesktopPortalAction::ApplyPreferences {
                theme,
                dock_autohide,
            } => {
                if !matches!(theme.as_str(), "light" | "dark") {
                    return PortalResponse::Desktop {
                        outcome: DesktopPortalOutcome::Error {
                            errno: Errno::EINVAL,
                            detail: "Theme must be 'light' or 'dark'.".into(),
                        },
                    };
                }
                self.set_theme(&theme);
                self.dock_autohide = dock_autohide;
                if self.desktop_shell_attached() {
                    self.dispatch_desktop_shell_cmd(json!({
                        "kind": "dock-autohide",
                        "enabled": dock_autohide,
                    }));
                }
                if let Err(errno) =
                    self.kernel
                        .write_user_settings(self.active_uid, &theme, dock_autohide)
                {
                    return PortalResponse::Desktop {
                        outcome: DesktopPortalOutcome::Error {
                            errno,
                            detail: format!("Failed to persist settings.json: {errno:?}"),
                        },
                    };
                }
                PortalResponse::Desktop {
                    outcome: DesktopPortalOutcome::Preferences {
                        theme: self.theme.clone(),
                        dock_autohide: self.dock_autohide,
                        fullscreen: self.fullscreen_active,
                    },
                }
            }
            DesktopPortalAction::SetFullscreen { active } => {
                match self.apply_fullscreen(None, active) {
                    Ok(actual) => PortalResponse::Desktop {
                        outcome: DesktopPortalOutcome::Preferences {
                            theme: self.theme.clone(),
                            dock_autohide: self.dock_autohide,
                            fullscreen: actual,
                        },
                    },
                    Err(detail) => PortalResponse::Desktop {
                        outcome: DesktopPortalOutcome::Error {
                            errno: Errno::EACCES,
                            detail,
                        },
                    },
                }
            }
        }
    }

    fn handle_mounts_portal(&mut self, action: MountConsentAction) -> PortalResponse {
        let outcome = match action {
            MountConsentAction::Capabilities {} => MountConsentOutcome::Capabilities {
                host_picker: true,
                origin: "native://os-native-gui".into(),
                browser_label: "OS Native Desktop".into(),
                relay_ready: false,
                account_user: String::new(),
                signed_in: false,
            },
            MountConsentAction::PickHostFolder {
                writable,
                execute,
                cloud: _,
                save: _,
            } => match self.portal.pick_host_folder(writable) {
                Ok(Some(path)) => match self.kernel.register_host_folder(
                    path,
                    writable,
                    execute,
                    self.active_uid,
                ) {
                    Ok((source_id, label, granted_writable)) => MountConsentOutcome::Granted {
                        source_id,
                        label,
                        writable: granted_writable,
                    },
                    Err(errno) => MountConsentOutcome::Error {
                        errno,
                        detail: format!("Unable to register host folder ({errno:?})."),
                    },
                },
                Ok(None) => MountConsentOutcome::Canceled {
                    errno: Errno::ECANCELED,
                },
                Err(Errno::ENOSYS) => MountConsentOutcome::Unsupported {
                    origin: "native://os-native-gui".into(),
                    detail: "No native directory chooser (zenity or kdialog) is installed on this Linux host.".into(),
                },
                Err(errno) => MountConsentOutcome::Error {
                    errno,
                    detail: format!("Host folder picker failed ({errno:?})."),
                },
            },
            MountConsentAction::RenewHostFolder {
                source_id,
                writable,
            } => match self
                .kernel
                .renew_host_folder(&source_id, writable, self.active_uid)
            {
                Ok(()) => MountConsentOutcome::Renewed { source_id },
                Err(errno) => MountConsentOutcome::Error {
                    errno,
                    detail: format!("Unable to renew host folder ({errno:?})."),
                },
            },
            MountConsentAction::RegisterOpfs { .. } => MountConsentOutcome::Unsupported {
                origin: "native://os-native-gui".into(),
                detail: "OPFS is browser-only; os-native already persists directly on local CowFs."
                    .into(),
            },
            MountConsentAction::RegisterHelper { .. } => MountConsentOutcome::Unsupported {
                origin: "native://os-native-gui".into(),
                detail: "Use Host Folder directly on native Linux instead of the browser local helper."
                    .into(),
            },
            MountConsentAction::RegisterShare { .. } => MountConsentOutcome::Unsupported {
                origin: "native://os-native-gui".into(),
                detail: "WebRTC shared folders require an online Cloud relay session.".into(),
            },
        };
        PortalResponse::Mounts { outcome }
    }

    fn handle_account_portal(&mut self, action: AccountPortalAction) -> PortalResponse {
        let outcome = match action {
            AccountPortalAction::Status {} => match self.kernel.local_identity(self.active_uid) {
                Ok(local) => AccountPortalOutcome::State {
                    local,
                    cloud: CloudAccountSummary {
                        signed_in: false,
                        cloud_user: None,
                        vault_unlocked: false,
                        registration_mode: Some("closed".into()),
                        registration_enabled: false,
                        ..Default::default()
                    },
                    notice: None,
                },
                Err(errno) => AccountPortalOutcome::Error {
                    errno,
                    detail: format!("Failed to read local identity ({errno:?})."),
                },
            },
            AccountPortalAction::SwitchLocalUser {} => {
                self.trigger_lock_screen();
                AccountPortalOutcome::ActionDone { notice: None }
            }
            AccountPortalAction::OpenMounts { .. } => {
                if let Some(existing_sid) = self
                    .surfaces
                    .values()
                    .find(|s| s.app_id.as_deref() == Some("mounts"))
                    .map(|s| s.surface_id)
                {
                    let _ = self.kernel.inject_input(InputEvent::ShellInput {
                        action: ShellAction::Focus {
                            surface_id: existing_sid,
                        },
                    });
                    let _ = self.kernel.inject_input(InputEvent::FocusRequest {
                        surface_id: existing_sid,
                    });
                } else {
                    let _ = self
                        .kernel
                        .launch_builtin_app_as_uid(self.active_uid, vec!["/usr/bin/mounts".into()]);
                }
                AccountPortalOutcome::ActionDone { notice: None }
            }
            AccountPortalAction::CloudApi {
                request_id,
                method,
                path,
                body_json,
                expected_uid: _,
            } => {
                if !valid_cloud_api_method(&method) || !valid_cloud_api_path(&path) {
                    AccountPortalOutcome::CloudApiResult {
                        request_id,
                        http_status: 400,
                        body_json: r#"{"error":"invalid_request","detail":"Invalid Cloud API method or path."}"#.into(),
                    }
                } else if method == "GET" && body_json.is_some() {
                    AccountPortalOutcome::CloudApiResult {
                        request_id,
                        http_status: 400,
                        body_json: r#"{"error":"invalid_request","detail":"GET requests cannot carry a body."}"#.into(),
                    }
                } else if let Some(body) = body_json.as_deref()
                    && (body.contains('\0') || body.len() > MAX_CLOUD_API_REQ_BODY_BYTES)
                {
                    AccountPortalOutcome::CloudApiResult {
                        request_id,
                        http_status: 413,
                        body_json: r#"{"error":"payload_too_large","detail":"Cloud API request body exceeds portal limit."}"#.into(),
                    }
                } else {
                    AccountPortalOutcome::CloudApiResult {
                        request_id,
                        http_status: 503,
                        body_json: r#"{"error":"offline","detail":"Native desktop is running offline (no cloud session)."}"#.into(),
                    }
                }
            }
            AccountPortalAction::VerifyCatalog { request_id, .. } => {
                AccountPortalOutcome::CloudApiResult {
                    request_id,
                    http_status: 503,
                    body_json: r#"{"error":"offline","detail":"Catalog verification requires an online cloud session."}"#.into(),
                }
            }
            AccountPortalAction::CloudSignIn { .. }
            | AccountPortalAction::CloudRegister { .. }
            | AccountPortalAction::CloudSignOut {}
            | AccountPortalAction::CloudSudo { .. }
            | AccountPortalAction::CreateSaKey { .. }
            | AccountPortalAction::FinalizeSaKey { .. }
            | AccountPortalAction::GeneratePublisherKey { .. }
            | AccountPortalAction::RewrapPublisherKey { .. }
            | AccountPortalAction::PublishCatalogDdi { .. }
            | AccountPortalAction::ApproveDekRequest { .. }
            | AccountPortalAction::RotateVolumeDek { .. }
            | AccountPortalAction::VaultAction { .. } => AccountPortalOutcome::Error {
                errno: Errno::ENOTCONN,
                detail: "Offline native desktop mode: cloud and PQC vault custody actions require an online Cloud session.".into(),
            },
        };
        PortalResponse::Account { outcome }
    }

    fn handle_media_control_cmd(
        &mut self,
        surface_id: SurfaceId,
        request_id: u64,
        control: MediaControlOp,
    ) {
        match control {
            MediaControlOp::OpenSpeaker { path } => {
                let ok = if path.starts_with('/') && !path.contains('\0') {
                    self.kernel
                        .launch_builtin_app_as_uid(
                            self.active_uid,
                            vec!["/usr/bin/preview".into(), "--speaker".into(), path],
                        )
                        .is_ok()
                } else {
                    false
                };
                let _ = self.kernel.inject_input(InputEvent::MediaEvent {
                    surface_id: Some(surface_id),
                    payload: MediaEventPayload::SpeakerOpened { request_id, ok },
                });
            }
            MediaControlOp::BroadcastPresent { path, column, row } => {
                let _ = self.kernel.inject_input(InputEvent::MediaEvent {
                    surface_id: None,
                    payload: MediaEventPayload::PresentBroadcast { path, column, row },
                });
            }
            MediaControlOp::ListenSdp { stream_id, .. }
            | MediaControlOp::CaptureMicOffer { stream_id }
            | MediaControlOp::CaptureMicAnswer { stream_id, .. }
            | MediaControlOp::StopCapture { stream_id } => {
                let _ = self.kernel.inject_input(InputEvent::MediaEvent {
                    surface_id: Some(surface_id),
                    payload: MediaEventPayload::Error {
                        request_id,
                        stream_id: Some(stream_id),
                        detail: "Live WebRTC media streaming is unavailable in offline native mode."
                            .into(),
                    },
                });
            }
            MediaControlOp::StopListen { stream_id } => {
                let _ = self.kernel.inject_input(InputEvent::MediaEvent {
                    surface_id: Some(surface_id),
                    payload: MediaEventPayload::Error {
                        request_id,
                        stream_id,
                        detail: "Live WebRTC media streaming is unavailable in offline native mode."
                            .into(),
                    },
                });
            }
            MediaControlOp::GoLive { .. } => {
                let _ = self.kernel.inject_input(InputEvent::MediaEvent {
                    surface_id: Some(surface_id),
                    payload: MediaEventPayload::Error {
                        request_id,
                        stream_id: None,
                        detail: "Live audio broadcasting is unavailable in offline native mode."
                            .into(),
                    },
                });
            }
        }
    }

    fn handle_session_events_cmd(&mut self, surface_id: SurfaceId, control: SessionEventOp) {
        match control {
            SessionEventOp::Subscribe {} => {
                self.session_event_subscribers.insert(surface_id);
            }
            SessionEventOp::Unsubscribe {} => {
                self.session_event_subscribers.remove(&surface_id);
            }
            SessionEventOp::Send { payload_json } => {
                if payload_json.len() > 65_536 {
                    return;
                }
                let targets: Vec<SurfaceId> = self
                    .session_event_subscribers
                    .iter()
                    .copied()
                    .filter(|&sid| sid != surface_id)
                    .collect();
                for target in targets {
                    let _ = self.kernel.inject_input(InputEvent::SessionEvent {
                        surface_id: Some(target),
                        event_json: payload_json.clone(),
                    });
                }
            }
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
                record.last_scene = None;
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
                    Ok(()) | Err(PixelPresentError::Occluded) => {}
                    Err(PixelPresentError::DeviceLost(reason)) => {
                        record.lost = true;
                        record.last_scene = None;
                        record.pending_scenes.clear();
                        self.emit_display_event(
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
                generation,
                width,
                height,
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
                let w = width.max(1);
                let h = height.max(1);
                record.rect.width = w;
                record.rect.height = h;
                if record.in_desktop_shell {
                    if let Some(sw) = self.desktop_pixel_renderers.get_mut(&surface_id) {
                        sw.resize(w.min(1280), h.min(800));
                    }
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
                    record.last_scene = None;
                    record.pending_scenes.clear();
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
            NativePixelCmd::SubmitScene {
                surface_id,
                owner_pid,
                generation,
                frame_id,
                frame,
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
                if frame.frame_id != frame_id || frame.validate().is_err() {
                    self.emit_display_event(
                        owner_pid,
                        DisplayEvent::FrameDropped {
                            surface_id,
                            generation,
                            frame_id,
                            reason: "invalid_scene".into(),
                        },
                    );
                    return;
                }
                // Enforce bounded queue (max 2 frames in flight) and coalesce superseded frames.
                let mut dropped = Vec::new();
                while record.pending_scenes.len() >= MAX_PIXEL_SCENE_IN_FLIGHT {
                    if let Some(superseded) = record.pending_scenes.pop_front() {
                        dropped.push(superseded.frame_id);
                    }
                }
                record.pending_scenes.push_back(frame);
                for fid in dropped {
                    self.emit_display_event(
                        owner_pid,
                        DisplayEvent::FrameDropped {
                            surface_id,
                            generation,
                            frame_id: fid,
                            reason: "superseded".into(),
                        },
                    );
                }
                self.present_pending_pixel_scenes(surface_id);
            }
        }
    }

    /// Enqueue a `pixel-scene-v1` frame without immediately presenting (for testing bounded
    /// in-flight coalescing / `FrameDropped` backpressure).
    pub fn queue_pixel_scene_for_present(
        &mut self,
        surface_id: SurfaceId,
        owner_pid: u32,
        generation: u32,
        frame: PixelSceneFrame,
    ) -> bool {
        let Some(record) = self.surfaces.get_mut(&surface_id) else {
            return false;
        };
        if !record.is_pixel
            || record.lost
            || record.owner_pid != owner_pid
            || record.generation != generation
            || frame.validate().is_err()
        {
            return false;
        }
        let mut dropped = Vec::new();
        while record.pending_scenes.len() >= MAX_PIXEL_SCENE_IN_FLIGHT {
            if let Some(superseded) = record.pending_scenes.pop_front() {
                dropped.push(superseded.frame_id);
            }
        }
        record.pending_scenes.push_back(frame);
        for fid in dropped {
            self.emit_display_event(
                owner_pid,
                DisplayEvent::FrameDropped {
                    surface_id,
                    generation,
                    frame_id: fid,
                    reason: "superseded".into(),
                },
            );
        }
        true
    }

    /// Coalesce any superseded queued frames and present the newest pending `pixel-scene-v1` frame.
    pub fn present_pending_pixel_scenes(&mut self, surface_id: SurfaceId) {
        let (owner_pid, generation, in_desktop, handle, target_w, target_h, latest, dropped_ids) = {
            let Some(record) = self.surfaces.get_mut(&surface_id) else {
                return;
            };
            if !record.is_pixel || record.lost || record.pending_scenes.is_empty() {
                return;
            }
            let mut dropped_ids = Vec::new();
            while record.pending_scenes.len() > 1 {
                if let Some(old) = record.pending_scenes.pop_front() {
                    dropped_ids.push(old.frame_id);
                }
            }
            let Some(latest) = record.pending_scenes.pop_front() else {
                return;
            };
            (
                record.owner_pid,
                record.generation,
                record.in_desktop_shell,
                record.handle,
                record.rect.width.max(1),
                record.rect.height.max(1),
                latest,
                dropped_ids,
            )
        };

        for fid in dropped_ids {
            self.emit_display_event(
                owner_pid,
                DisplayEvent::FrameDropped {
                    surface_id,
                    generation,
                    frame_id: fid,
                    reason: "superseded".into(),
                },
            );
        }

        let frame_id = latest.frame_id;
        if in_desktop {
            // Bounded offscreen CPU Software2d composite inside the Desktop Shell canvas rect
            // without creating conflicting native swapchains on the shell window.
            let cw = target_w.min(1280);
            let ch = target_h.min(800);
            let renderer = self
                .desktop_pixel_renderers
                .entry(surface_id)
                .or_insert_with(|| SoftwareSceneRenderer::new(cw, ch));
            renderer.resize(cw, ch);
            renderer.render_scene(&latest);
            let pixels_b64 = base64_encode(renderer.rgba_bytes());
            if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                rec.last_scene = Some(latest);
            }
            self.dispatch_desktop_shell_cmd(json!({
                "kind": "present-pixel-rgba",
                "surface_id": surface_id,
                "generation": generation,
                "width": cw,
                "height": ch,
                "pixels_b64": pixels_b64,
            }));
            self.emit_display_event(
                owner_pid,
                DisplayEvent::FramePresented {
                    surface_id,
                    generation,
                    frame_id,
                },
            );
            return;
        }

        let Some(handle) = handle else {
            self.emit_display_event(
                owner_pid,
                DisplayEvent::FrameDropped {
                    surface_id,
                    generation,
                    frame_id,
                    reason: "no_surface_handle".into(),
                },
            );
            return;
        };

        match self.backend.present_pixel_scene(handle, &latest) {
            Ok(()) => {
                if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                    rec.last_scene = Some(latest);
                }
                self.emit_display_event(
                    owner_pid,
                    DisplayEvent::FramePresented {
                        surface_id,
                        generation,
                        frame_id,
                    },
                );
            }
            Err(PixelPresentError::Occluded) => {
                if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                    rec.last_scene = Some(latest);
                }
                self.emit_display_event(
                    owner_pid,
                    DisplayEvent::FrameDropped {
                        surface_id,
                        generation,
                        frame_id,
                        reason: "occluded".into(),
                    },
                );
            }
            Err(PixelPresentError::DeviceLost(reason)) => {
                if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                    rec.lost = true;
                    rec.last_scene = None;
                    rec.pending_scenes.clear();
                }
                let truncated = truncate_reason(&reason);
                self.emit_display_event(
                    owner_pid,
                    DisplayEvent::FrameDropped {
                        surface_id,
                        generation,
                        frame_id,
                        reason: truncated.clone(),
                    },
                );
                self.emit_display_event(
                    owner_pid,
                    DisplayEvent::SurfaceDeviceLost {
                        surface_id,
                        generation,
                        reason: truncated,
                        fallback: PixelBackend::Software2d,
                    },
                );
            }
            Err(PixelPresentError::PresentFailed(reason)) => {
                self.emit_display_event(
                    owner_pid,
                    DisplayEvent::FrameDropped {
                        surface_id,
                        generation,
                        frame_id,
                        reason: truncate_reason(&reason),
                    },
                );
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
                let accepted = match event {
                    DocumentControlEvent::Shortcut { ref key } if key == "lock" => {
                        self.trigger_lock_screen();
                        true
                    }
                    DocumentControlEvent::Paste { text } => {
                        let resolved = text.or_else(|| self.portal.clipboard_read_text());
                        self.kernel
                            .inject_input(InputEvent::Paste {
                                surface_id,
                                text: resolved,
                            })
                            .is_ok()
                    }
                    other => match other.into_input_event(surface_id) {
                        Some(input_ev) => {
                            if matches!(
                                input_ev,
                                InputEvent::FocusRequest { .. } | InputEvent::PointerDown { .. }
                            ) {
                                self.focused_surface = Some(surface_id);
                            }
                            let needs_paste =
                                matches!(&input_ev, InputEvent::Key { paste: true, .. });
                            let ok = self.kernel.inject_input(input_ev).is_ok();
                            if ok && needs_paste {
                                let text = self.portal.clipboard_read_text();
                                let _ = self
                                    .kernel
                                    .inject_input(InputEvent::Paste { surface_id, text });
                            }
                            ok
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
                let accepted = match event {
                    DocumentControlEvent::Shortcut { ref key } if key == "lock" => {
                        self.trigger_lock_screen();
                        true
                    }
                    DocumentControlEvent::Paste { text } => {
                        let resolved = text.or_else(|| self.portal.clipboard_read_text());
                        self.kernel
                            .inject_input(InputEvent::Paste {
                                surface_id,
                                text: resolved,
                            })
                            .is_ok()
                    }
                    other => match other.into_input_event(surface_id) {
                        Some(input_ev) => {
                            if matches!(
                                input_ev,
                                InputEvent::FocusRequest { .. } | InputEvent::PointerDown { .. }
                            ) {
                                self.focused_surface = Some(surface_id);
                            }
                            let needs_paste =
                                matches!(&input_ev, InputEvent::Key { paste: true, .. });
                            let ok = self.kernel.inject_input(input_ev).is_ok();
                            if ok && needs_paste {
                                let text = self.portal.clipboard_read_text();
                                let _ = self
                                    .kernel
                                    .inject_input(InputEvent::Paste { surface_id, text });
                            }
                            ok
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

    /// Repaint the last submitted scene or color on a Pixel window (e.g. `Event::RedrawRequested`).
    pub fn on_redraw_requested(&mut self, handle: PixelSurfaceHandle) {
        self.flush_pending_display_events();
        if let Some(surface_id) = self.resolve_target_surface(handle)
            && let Some(record) = self.surfaces.get(&surface_id)
            && record.is_pixel
            && !record.lost
            && let Some(surf_handle) = record.handle
        {
            let owner_pid = record.owner_pid;
            let generation = record.generation;
            let res = if let Some(scene) = record.last_scene.clone() {
                self.backend.present_pixel_scene(surf_handle, &scene)
            } else if let Some(color) = record.last_color {
                self.backend.paint_pixel(surf_handle, color)
            } else {
                return;
            };
            if let Err(PixelPresentError::DeviceLost(reason)) = res {
                if let Some(rec) = self.surfaces.get_mut(&surface_id) {
                    rec.lost = true;
                    rec.last_scene = None;
                    rec.pending_scenes.clear();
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
        unpinned_ids: Vec<u64>,
        staged_picks: Vec<(u64, u32, u32, Vec<u8>)>,
        cleaned_picks: Vec<u64>,
        registered_folders: Vec<(PathBuf, bool, bool, u32)>,
        saved_settings: Option<String>,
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

        fn unpin_asset(&mut self, pin_id: u64) {
            self.unpinned_ids.push(pin_id);
        }

        fn stage_picked_file(
            &mut self,
            request_id: u64,
            index: u32,
            total: u32,
            data: Vec<u8>,
        ) -> Result<(), Errno> {
            self.staged_picks.push((request_id, index, total, data));
            Ok(())
        }

        fn cleanup_picked_files(&mut self, request_id: u64) -> Result<(), Errno> {
            self.cleaned_picks.push(request_id);
            Ok(())
        }

        fn register_host_folder(
            &mut self,
            host_path: PathBuf,
            writable: bool,
            execute: bool,
            owner_uid: u32,
        ) -> Result<(String, String, bool), Errno> {
            let label = host_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("folder")
                .to_string();
            self.registered_folders
                .push((host_path, writable, execute, owner_uid));
            Ok((
                format!("src:host:{}", self.registered_folders.len()),
                label,
                writable,
            ))
        }

        fn renew_host_folder(
            &mut self,
            source_id: &str,
            _writable: bool,
            _owner_uid: u32,
        ) -> Result<(), Errno> {
            if source_id.starts_with("src:host:") {
                Ok(())
            } else {
                Err(Errno::ENOENT)
            }
        }

        fn read_user_settings(&mut self, _uid: u32) -> Result<Option<String>, Errno> {
            Ok(self.saved_settings.clone())
        }

        fn write_user_settings(
            &mut self,
            _uid: u32,
            theme: &str,
            dock_autohide: bool,
        ) -> Result<(), Errno> {
            self.saved_settings = Some(
                json!({
                    "version": 1,
                    "theme": theme,
                    "dock_autohide": dock_autohide,
                })
                .to_string(),
            );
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

    #[derive(Default)]
    struct MockPortalState {
        picked_files: Vec<crate::portal::PickedHostFile>,
        picked_folder: Option<Result<Option<PathBuf>, Errno>>,
        exported: Vec<(String, String, Vec<u8>)>,
        clipboard_writes: Vec<os_gui_proto::TransferItem>,
        clipboard_text: Option<String>,
        notifications: Vec<(u64, u32, String, String)>,
        dismissed_notifications: Vec<u64>,
    }

    struct MockPortal {
        state: Arc<std::sync::Mutex<MockPortalState>>,
    }

    impl PortalBackend for MockPortal {
        fn pick_files(
            &mut self,
            _multiple: bool,
        ) -> Result<Vec<crate::portal::PickedHostFile>, Errno> {
            Ok(self.state.lock().unwrap().picked_files.clone())
        }

        fn export_file(
            &mut self,
            suggested_name: &str,
            mime: &str,
            data: &[u8],
        ) -> Result<PathBuf, Errno> {
            self.state.lock().unwrap().exported.push((
                suggested_name.to_string(),
                mime.to_string(),
                data.to_vec(),
            ));
            Ok(PathBuf::from(format!("/tmp/{suggested_name}")))
        }

        fn pick_host_folder(&mut self, _writable: bool) -> Result<Option<PathBuf>, Errno> {
            self.state
                .lock()
                .unwrap()
                .picked_folder
                .clone()
                .unwrap_or(Ok(None))
        }

        fn clipboard_write(&mut self, item: &os_gui_proto::TransferItem) -> Result<(), Errno> {
            let mut st = self.state.lock().unwrap();
            if let Ok(s) = std::str::from_utf8(&item.data.0) {
                st.clipboard_text = Some(s.to_string());
            }
            st.clipboard_writes.push(item.clone());
            Ok(())
        }

        fn clipboard_read_text(&mut self) -> Option<String> {
            self.state.lock().unwrap().clipboard_text.clone()
        }

        fn notify(&mut self, id: u64, owner_pid: u32, title: &str, body: &str) {
            self.state.lock().unwrap().notifications.push((
                id,
                owner_pid,
                title.to_string(),
                body.to_string(),
            ));
        }

        fn dismiss_notification(&mut self, id: u64) {
            self.state
                .lock()
                .unwrap()
                .dismissed_notifications
                .push(id);
        }
    }

    fn minimal_test_pdf() -> Vec<u8> {
        let content = "0 0 0 rg 0 0 50 50 re f";
        let objects = [
            "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R >>".to_string(),
            format!(
                "<< /Length {} >>\nstream\n{content}\nendstream",
                content.len()
            ),
        ];
        let mut pdf = b"%PDF-1.4\n".to_vec();
        let mut offsets = Vec::new();
        for (i, object) in objects.iter().enumerate() {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{} 0 obj\n{object}\nendobj\n", i + 1).as_bytes());
        }
        let xref = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes(),
        );
        for offset in offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objects.len() + 1
            )
            .as_bytes(),
        );
        pdf
    }

    #[test]
    fn phase5_portals_picker_export_clipboard_notify_and_preview_jobs() {
        let portal_state = Arc::new(std::sync::Mutex::new(MockPortalState {
            picked_files: vec![
                crate::portal::PickedHostFile {
                    name: "a.txt".into(),
                    bytes: b"alpha".to_vec(),
                },
                crate::portal::PickedHostFile {
                    name: "b.txt".into(),
                    bytes: b"beta".to_vec(),
                },
            ],
            picked_folder: Some(Ok(Some(PathBuf::from("/home/demo/projects")))),
            ..Default::default()
        }));

        let mut wm = NativeWindowManager::new(
            WindowingMode::Desktop,
            PreferredPixelBackend::Software2d,
            Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            false,
            MockBackend::default(),
            MockKernel::default(),
        )
        .with_portal_backend(Box::new(MockPortal {
            state: Arc::clone(&portal_state),
        }));

        let shell_token = "p5-unit-token";
        wm.attach_desktop_shell(shell_token.into(), "__p5_hook".into());
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": {
                    "type": "shell_ready",
                    "desktop_width": 1280,
                    "desktop_height": 800,
                }
            })
            .to_string(),
        );

        let raw = serde_json::to_vec(&DocumentBundle {
            html: "<main>app</main>".into(),
            css: "body{margin:0}".into(),
            js: "window.gui.onmessage = () => {};".into(),
        })
        .unwrap();
        let verified = verify_document(
            &DocumentSource {
                bundle_path: "/usr/share/gui/preview.json".into(),
                expected_sha384: sha384_hex(&raw),
            },
            &raw,
        )
        .unwrap();
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id: 77,
            owner_pid: 42,
            role: SurfaceRole::Window,
            rect: Rect {
                x: 40,
                y: 40,
                width: 800,
                height: 600,
            },
            document: Some(verified),
            app_id: Some("preview".into()),
            generation: 1,
        }));
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": { "type": "document_ready", "surface_id": 77 }
            })
            .to_string(),
        );

        // 1. Multi-file PickFile -> stages 2 files + emits 2 PickerResult + cleanup on PickerDelivered.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::PickFile {
            surface_id: 77,
            request_id: 101,
            owner_pid: 42,
            multiple: true,
            cloud_dest: None,
        }));
        assert_eq!(wm.kernel.staged_picks.len(), 2);
        assert_eq!(wm.kernel.staged_picks[0], (101, 0, 2, b"alpha".to_vec()));
        assert_eq!(wm.kernel.staged_picks[1], (101, 1, 2, b"beta".to_vec()));
        assert_eq!(
            wm.kernel
                .inputs
                .iter()
                .filter(|e| matches!(
                    e,
                    InputEvent::PickerResult {
                        request_id: 101,
                        chosen: true,
                        total: 2,
                        ..
                    }
                ))
                .count(),
            2
        );
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::PickerDelivered {
            request_id: 101,
        }));
        assert_eq!(wm.kernel.cleaned_picks, vec![101]);

        // 2. ExportFile (inline + pinned + filename traversal sanitized + spoofed owner rejected).
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::ExportFile {
            request_id: 1,
            surface_id: 77,
            owner_pid: 999, // spoofed PID!
            filename: "spoof.txt".into(),
            mime: "text/plain".into(),
            data: Some(os_abi::Bytes(b"bad".to_vec())),
            pin_id: None,
            size: 3,
        }));
        assert!(portal_state.lock().unwrap().exported.is_empty());

        wm.kernel
            .pinned_assets
            .insert((55, 77), b"pinned-export-payload".to_vec());
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::ExportFile {
            request_id: 2,
            surface_id: 77,
            owner_pid: 42,
            filename: "../../etc/report.txt".into(),
            mime: "text/plain".into(),
            data: None,
            pin_id: Some(55),
            size: 21,
        }));
        assert_eq!(wm.kernel.unpinned_ids, vec![55]);
        assert_eq!(
            portal_state.lock().unwrap().exported,
            vec![(
                "report.txt".into(),
                "text/plain".into(),
                b"pinned-export-payload".to_vec()
            )]
        );

        // 3. ClipboardWrite + Paste enrichment + Notifications.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::ClipboardWrite {
            item: os_gui_proto::TransferItem {
                mime: "text/plain".into(),
                data: os_abi::Bytes(b"wayland-clip".to_vec()),
            },
        }));
        wm.on_desktop_shell_ipc(
            &json!({
                "token": shell_token,
                "payload": {
                    "type": "document_control",
                    "surface_id": 77,
                    "serial": 1,
                    "event": { "op": "paste" }
                }
            })
            .to_string(),
        );
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::Paste {
                surface_id: 77,
                text: Some(t)
            } if t == "wayland-clip"
        )));

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Notify {
            id: 9,
            owner_pid: 42,
            title: "Build Done".into(),
            body: "All green".into(),
        }));
        wm.handle_kernel_event(NativeGuiEvent::Display(
            DisplayCmd::DismissNotification { id: 9 },
        ));
        assert_eq!(
            portal_state.lock().unwrap().notifications,
            vec![(9, 42, "Build Done".into(), "All green".into())]
        );
        assert_eq!(
            portal_state.lock().unwrap().dismissed_notifications,
            vec![9]
        );

        // 4. Mounts Portal: Capabilities, PickHostFolder, RenewHostFolder, RegisterOpfs unsupported.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Portal {
            request_id: 201,
            surface_id: 77,
            owner_pid: 42,
            request: PortalRequest::Mounts {
                action: MountConsentAction::PickHostFolder {
                    writable: true,
                    execute: false,
                    cloud: false,
                    save: false,
                },
            },
        }));
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::PortalResult {
                request_id: 201,
                response: PortalResponse::Mounts {
                    outcome: MountConsentOutcome::Granted {
                        source_id,
                        label,
                        writable: true
                    }
                },
                ..
            } if source_id == "src:host:1" && label == "projects"
        )));
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Portal {
            request_id: 202,
            surface_id: 77,
            owner_pid: 42,
            request: PortalRequest::Mounts {
                action: MountConsentAction::RegisterOpfs {
                    writable: true,
                    execute: false,
                    cloud: false,
                },
            },
        }));
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::PortalResult {
                request_id: 202,
                response: PortalResponse::Mounts {
                    outcome: MountConsentOutcome::Unsupported { .. }
                },
                ..
            }
        )));

        // 5. Account Portal: honest offline Status, strict CloudApi validation (400 vs 503),
        //    SwitchLocalUser triggers greeter, VaultAction fails closed with ENOTCONN.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Portal {
            request_id: 301,
            surface_id: 77,
            owner_pid: 42,
            request: PortalRequest::Account {
                action: AccountPortalAction::Status {},
            },
        }));
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::PortalResult {
                request_id: 301,
                response: PortalResponse::Account {
                    outcome: AccountPortalOutcome::State { local, cloud, .. }
                },
                ..
            } if local.username == "root" && local.root_fstype == "cowfs" && !cloud.signed_in
        )));

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Portal {
            request_id: 302,
            surface_id: 77,
            owner_pid: 42,
            request: PortalRequest::Account {
                action: AccountPortalAction::CloudApi {
                    request_id: 7,
                    method: "GET".into(),
                    path: "/api/cloud/../../etc/passwd".into(),
                    body_json: None,
                    expected_uid: None,
                },
            },
        }));
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::PortalResult {
                request_id: 302,
                response: PortalResponse::Account {
                    outcome: AccountPortalOutcome::CloudApiResult {
                        request_id: 7,
                        http_status: 400,
                        ..
                    }
                },
                ..
            }
        )));

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Portal {
            request_id: 303,
            surface_id: 77,
            owner_pid: 42,
            request: PortalRequest::Account {
                action: AccountPortalAction::CloudApi {
                    request_id: 8,
                    method: "GET".into(),
                    path: "/api/cloud/context".into(),
                    body_json: None,
                    expected_uid: None,
                },
            },
        }));
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::PortalResult {
                request_id: 303,
                response: PortalResponse::Account {
                    outcome: AccountPortalOutcome::CloudApiResult {
                        request_id: 8,
                        http_status: 503,
                        ..
                    }
                },
                ..
            }
        )));

        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Portal {
            request_id: 304,
            surface_id: 77,
            owner_pid: 42,
            request: PortalRequest::Account {
                action: AccountPortalAction::VaultAction {
                    op: "unlock".into(),
                    enabled: None,
                    password: None,
                    new_password: None,
                    recovery_key: None,
                    username: None,
                    user_id: None,
                },
            },
        }));
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::PortalResult {
                request_id: 304,
                response: PortalResponse::Account {
                    outcome: AccountPortalOutcome::Error {
                        errno: Errno::ENOTCONN,
                        ..
                    }
                },
                ..
            }
        )));

        // 6. Desktop Portal: ApplyPreferences + GetPreferences + SetFullscreen.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Portal {
            request_id: 401,
            surface_id: 77,
            owner_pid: 42,
            request: PortalRequest::Desktop {
                action: DesktopPortalAction::ApplyPreferences {
                    theme: "dark".into(),
                    dock_autohide: true,
                },
            },
        }));
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::SetFullscreen {
            surface_id: 77,
            active: true,
        }));
        assert_eq!(wm.theme, "dark");
        assert!(wm.dock_autohide());
        assert!(wm.is_fullscreen());
        assert!(wm.kernel.saved_settings.as_deref().unwrap().contains("\"dark\""));

        // 7. PreviewJob: pinned PDF open + render delivers doc-pdf-frame & PreviewJobResult;
        //    Unmap releases PDF handles cleanly.
        let pdf = minimal_test_pdf();
        wm.kernel.pinned_assets.insert((88, 77), pdf.clone());
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::PreviewJob {
            surface_id: 77,
            owner_pid: 42,
            job_id: 501,
            kind: PreviewJobKind::PdfOpen {},
            pin_id: Some(88),
            size: pdf.len() as u64,
        }));
        assert_eq!(wm.open_preview_pdfs(), 1);
        assert!(wm.kernel.unpinned_ids.contains(&88));
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::PreviewJob {
            surface_id: 77,
            owner_pid: 42,
            job_id: 502,
            kind: PreviewJobKind::PdfRender {
                doc_id: 1,
                page: 0,
                width: 200,
            },
            pin_id: None,
            size: 0,
        }));
        assert!(wm
            .backend
            .desktop_scripts
            .iter()
            .any(|s| s.contains("\"kind\":\"doc-pdf-frame\"")));
        assert!(wm.kernel.inputs.iter().any(|e| matches!(
            e,
            InputEvent::PreviewJobResult {
                surface_id: 77,
                job_id: 502,
                output: PreviewJobOutput::PdfRendered {
                    doc_id: 1,
                    page: 0,
                    width: 200,
                    height: 100
                }
            }
        )));

        // Unmapping surface 77 releases its PDF handles and resets fullscreen.
        wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Unmap {
            surface_id: 77,
        }));
        assert_eq!(wm.open_preview_pdfs(), 0);
        assert!(!wm.is_fullscreen());
    }
}
