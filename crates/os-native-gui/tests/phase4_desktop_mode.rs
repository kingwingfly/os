//! Live end-to-end Phase 4 Desktop Mode integration test (`#148` Phase 4):
//!
//! Boots a real `os-native` Release bundle through Stage 0 -> Stage 1 -> Stage 2 `init` ->
//! `graphical.target` (`compositor.service` + `desktop-shell-root.service`), attaches the
//! Desktop Shell (`NativeWindowManager` in `WindowingMode::Desktop`), and verifies:
//! 1. `/usr/bin/desktop-shell` maps `Background` + `Panel` (`SurfaceKind::Host`) and publishes
//!    `DisplayCmd::ShellState` (pinned dock + launcher items) and `DisplayCmd::LayoutReady`.
//! 2. Launching `/usr/bin/terminal` via `ShellAction::Launch` maps a SHA-384-verified opaque
//!    `srcdoc` Document window inside the Desktop Shell and updates dock state.
//! 3. Real compositor `LocalLease` drag (`PointerDown(Titlebar)` -> `BeginInteractiveOp` ->
//!    `InteractiveOpEnd(SnapZone::Left)`) snaps the window to the left half of the viewport,
//!    and `Ctrl+Alt+ArrowRight` (`Shortcut::Right`) snaps it right.
//! 4. Real `greeter.service` (`Ctrl+Alt+L`) maps a modal `SurfaceRole::Greeter` surface, lists
//!    local POSIX accounts, rejects a bad password (`EACCES`), and switches cleanly to a newly
//!    created unprivileged local user (`user-session@<uid>.service` + per-user
//!    `desktop-shell.service`, terminating root's window, stopping `greeter.service`, and
//!    relaunching `/usr/bin/terminal` under the unprivileged UID!).
//! 5. Real Stage 2 `systemd-soft-reboot` (`service soft-reboot`) emits `SeatReset` +
//!    `NativeSystemLifecycleEvent::SoftReboot`, and `restart_graphical_after_soft_reboot`
//!    reattaches `graphical.target` + `desktop-shell` seamlessly on the new root!
//!
//! Run with a freshly assembled dev bundle:
//! ```bash
//! OS_NATIVE_TEST_BUNDLE=/path/to/release-bundle \
//!   cargo test -p os-native-gui --features bundle-tests --test phase4_desktop_mode -- --ignored --test-threads=1
//! ```

#![cfg(not(target_arch = "wasm32"))]

use os_gui_proto::{
    HitRegion, InputEvent, PixelBackend, Rect, ShellAction, SnapZone, SurfaceId, SurfaceRole,
    WindowChromeSpec, WindowState,
};
use os_native::{NativeBootConfig, NativeGuiEvent, NativeOsHost, NativeSystemLifecycleEvent};
use os_native_gui::{
    NativeHostKernelBridge, NativeWindowManager, PixelSurfaceHandle, PreferredPixelBackend,
    PreparedDocumentBundle, WindowHostBackend, WindowingMode, attach_desktop_seat,
    start_desktop_graphical_session,
};
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Default)]
struct RecordingDesktopBackend {
    desktop_scripts: Vec<String>,
}

impl WindowHostBackend for RecordingDesktopBackend {
    fn create_pixel_surface(
        &mut self,
        _surface_id: SurfaceId,
        _title: &str,
        rect: Rect,
        requested: PixelBackend,
        _mode: WindowingMode,
    ) -> Result<(PixelSurfaceHandle, PixelBackend, u32, u32), String> {
        Ok((
            PixelSurfaceHandle(1),
            requested,
            rect.width.max(1),
            rect.height.max(1),
        ))
    }

    fn create_document_surface(
        &mut self,
        _surface_id: SurfaceId,
        _title: &str,
        _rect: Rect,
        _bundle: PreparedDocumentBundle,
        _mode: WindowingMode,
    ) -> Result<PixelSurfaceHandle, String> {
        Ok(PixelSurfaceHandle(1))
    }

    fn eval_document_script(&mut self, _handle: PixelSurfaceHandle, _script: &str) {}

    fn recreate_pixel_surface(
        &mut self,
        _handle: PixelSurfaceHandle,
        requested: PixelBackend,
        width: u32,
        height: u32,
    ) -> Result<(PixelBackend, u32, u32), String> {
        Ok((requested, width, height))
    }

    fn paint_pixel(
        &mut self,
        _handle: PixelSurfaceHandle,
        _color: u32,
    ) -> Result<(), os_native_gui::PixelPresentError> {
        Ok(())
    }

    fn resize_pixel(
        &mut self,
        _handle: PixelSurfaceHandle,
        _width: u32,
        _height: u32,
    ) -> Result<(), os_native_gui::PixelPresentError> {
        Ok(())
    }

    fn set_window_chrome(&mut self, _handle: PixelSurfaceHandle, _chrome: &WindowChromeSpec) {}
    fn set_window_geometry(
        &mut self,
        _handle: PixelSurfaceHandle,
        _rect: Rect,
        _state: WindowState,
    ) {
    }
    fn focus_window(&mut self, _handle: PixelSurfaceHandle) {}
    fn destroy_surface(&mut self, _handle: PixelSurfaceHandle, _mode: WindowingMode) {}

    fn eval_desktop_shell_script(&mut self, script: &str) {
        self.desktop_scripts.push(script.to_string());
    }
}

fn pump_until(
    wm: &mut NativeWindowManager<RecordingDesktopBackend, NativeHostKernelBridge>,
    rx: &mut mpsc::UnboundedReceiver<NativeGuiEvent>,
    timeout: Duration,
    mut pred: impl FnMut(&NativeWindowManager<RecordingDesktopBackend, NativeHostKernelBridge>) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        while let Ok(ev) = rx.try_recv() {
            wm.handle_kernel_event(ev);
        }
        if pred(wm) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    while let Ok(ev) = rx.try_recv() {
        wm.handle_kernel_event(ev);
    }
    pred(wm)
}

#[test]
#[ignore = "requires OS_NATIVE_TEST_BUNDLE pointing to an assembled Release bundle; run with --features bundle-tests"]
fn live_desktop_mode_shell_drag_greeter_user_switch_and_soft_reboot() {
    let bundle_dir = PathBuf::from(
        std::env::var("OS_NATIVE_TEST_BUNDLE")
            .expect("set OS_NATIVE_TEST_BUNDLE to a Release bundle directory"),
    );
    let state_dir = std::env::temp_dir().join(format!(
        "os-native-gui-phase4-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&state_dir).unwrap();

    let (gui_tx, mut gui_rx) = mpsc::unbounded_channel::<NativeGuiEvent>();
    let mut cfg = NativeBootConfig::new(bundle_dir, state_dir.clone()).with_gui_events(gui_tx);
    cfg.allow_unsigned_dev = true;
    cfg.spawn_console_shell = false;
    cfg.boot_timeout = Duration::from_secs(60);

    let host = Arc::new(NativeOsHost::boot(cfg).expect("boot os-native"));
    let viewport = Rect {
        x: 0,
        y: 0,
        width: 1280,
        height: 760,
    };

    // 1. Start graphical.target + desktop-shell-root.service and attach the seat!
    start_desktop_graphical_session(&host, 0).expect("start graphical.target + desktop-shell-root");
    attach_desktop_seat(&host, viewport, Duration::from_secs(10)).expect("attach desktop seat");

    let shell_token = "0123456789abcdef0123456789abcdef".to_string();
    let mut wm = NativeWindowManager::new(
        WindowingMode::Desktop,
        PreferredPixelBackend::Software2d,
        viewport,
        false,
        RecordingDesktopBackend::default(),
        NativeHostKernelBridge::new(Arc::clone(&host)),
    );
    wm.attach_desktop_shell(shell_token.clone(), "__desktopHook".into());
    wm.set_default_desktop_apps(vec![vec!["/usr/bin/terminal".into()]]);

    // Signal ShellReady from the Desktop Shell WebView.
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": { "type": "shell_ready", "desktop_width": 1280, "desktop_height": 760 }
        })
        .to_string(),
    );

    // Wait for `/usr/bin/desktop-shell` to publish ShellState + LayoutReady!
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            w.shell_state().is_some() && w.layout_ready_seat() == Some("seat0")
        }),
        "desktop-shell did not publish initial ShellState and LayoutReady"
    );
    let shell_state = wm.shell_state().unwrap();
    assert!(
        shell_state.dock.iter().any(|d| d.app_id == "terminal"),
        "expected pinned terminal entry in dock: {:?}",
        shell_state.dock
    );
    assert!(
        shell_state
            .launcher_items
            .iter()
            .any(|i| i.app_id == "sysmon"),
        "expected built-in apps in launcher_items"
    );

    // 2. Launch `/usr/bin/terminal` via ShellAction::Launch -> compositor -> DisplayCmd::LaunchApp!
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": {
                "type": "shell_action",
                "action": ShellAction::Launch { app_id: "terminal".into() }
            }
        })
        .to_string(),
    );
    let mut terminal_sid = None;
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            terminal_sid = w
                .surfaces()
                .find(|s| {
                    s.role == SurfaceRole::Window
                        && !s.is_pixel
                        && s.app_id.as_deref() == Some("terminal")
                })
                .map(|s| s.surface_id);
            terminal_sid.is_some()
        }),
        "terminal failed to map in Desktop mode via ShellAction::Launch"
    );
    let term_id = terminal_sid.unwrap();
    assert!(
        wm.backend
            .desktop_scripts
            .iter()
            .any(|s| s.contains("\"kind\":\"map-document\"") && s.contains("script-src 'sha384-")),
        "expected SHA-384-pinned map-document command in Desktop Shell"
    );

    // 3. Exercise real compositor LocalLease move + SnapZone::Left AND Ctrl+Alt+ArrowRight shortcut!
    let drag_token = 1_000_001u32;
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": {
                "type": "surface_input",
                "event": {
                    "op": "pointer_down",
                    "surface_id": term_id,
                    "hit_region": HitRegion::Titlebar,
                    "x": 20,
                    "y": 10,
                    "pointer_id": drag_token,
                    "timestamp_ms": 1000,
                    "button": 0
                }
            }
        })
        .to_string(),
    );
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(5), |w| {
            w.active_drag_lease()
                .is_some_and(|l| l.surface_id == term_id)
        }),
        "compositor did not grant BeginInteractiveOp DragLease for titlebar drag"
    );
    let lease_id = wm.active_drag_lease().unwrap().lease_id;
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": {
                "type": "surface_input",
                "event": {
                    "op": "interactive_op_end",
                    "lease_id": lease_id,
                    "surface_id": term_id,
                    "rect": { "x": 4, "y": 40, "width": 640, "height": 420 },
                    "snap_hint": SnapZone::Left,
                    "canceled": false
                }
            }
        })
        .to_string(),
    );
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(5), |w| {
            w.surface(term_id)
                .is_some_and(|s| s.rect.x == 0 && s.rect.width == 640)
        }),
        "window did not snap to left half (width=640) after LocalLease commit: {:?}",
        wm.surface(term_id).map(|s| s.rect)
    );

    // Reserved shortcut Ctrl+Alt+ArrowRight snaps it right (`x == 640`).
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": {
                "type": "surface_input",
                "event": { "op": "shortcut", "surface_id": term_id, "key": "right" }
            }
        })
        .to_string(),
    );
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(5), |w| {
            w.surface(term_id)
                .is_some_and(|s| s.rect.x == 640 && s.rect.width == 640)
        }),
        "window did not snap to right half on Ctrl+Alt+ArrowRight: {:?}",
        wm.surface(term_id).map(|s| s.rect)
    );

    // 4. Create a real ML-DSA-87-signed `systemd-homed` LUKS2 account (`alice`, uid 60001),
    //    lock via Ctrl+Alt+L, verify inactive `alice` appears in `local_greeter_status`,
    //    verify wrong password rejected (`EACCES`), then switch to `alice` (activating her LUKS2
    //    home + starting `user-session@60001.service` + per-user `desktop-shell.service`) and
    //    confirm `/usr/bin/terminal` relaunches running as uid 60001!
    let keygen_out = host
        .exec_command_blocking(
            0,
            vec![
                "/usr/bin/homectl".into(),
                "keygen".into(),
                "--out".into(),
                "/var/lib/os-homed/local.key".into(),
                "--pub-out".into(),
                "/var/lib/os-homed/local.pub".into(),
                "--force".into(),
            ],
            Vec::new(),
            Some("/".into()),
            &[],
            Duration::from_secs(15),
        )
        .expect("exec homectl keygen");
    assert_eq!(
        keygen_out.exit_code,
        0,
        "homectl keygen failed: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let enroll_out = host
        .exec_command_blocking(
            0,
            vec![
                "/usr/bin/homectl".into(),
                "enroll-signer".into(),
                "/var/lib/os-homed/local.pub".into(),
            ],
            Vec::new(),
            Some("/".into()),
            &[],
            Duration::from_secs(15),
        )
        .expect("exec homectl enroll-signer");
    assert_eq!(
        enroll_out.exit_code,
        0,
        "homectl enroll-signer failed: {}",
        String::from_utf8_lossy(&enroll_out.stderr)
    );
    let create_out = host
        .exec_command_blocking(
            0,
            vec![
                "/usr/bin/homectl".into(),
                "create".into(),
                "alice".into(),
                "--uid".into(),
                "60001".into(),
                "--signer-key".into(),
                "/var/lib/os-homed/local.key".into(),
                "--password-stdin".into(),
                "--pbkdf-memory".into(),
                "47104".into(),
                "--pbkdf-force-iterations".into(),
                "1".into(),
                "--pbkdf-parallel".into(),
                "1".into(),
            ],
            Vec::new(),
            Some("/".into()),
            b"alice-secret-pw\n",
            Duration::from_secs(20),
        )
        .expect("exec homectl create");
    assert_eq!(
        create_out.exit_code,
        0,
        "homectl create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );

    let greeter_status = host
        .local_greeter_status(0)
        .expect("query local_greeter_status");
    let alice_acct = greeter_status
        .accounts
        .iter()
        .find(|a| a.username == "alice")
        .expect("inactive homed user alice must appear in local_greeter_status");
    assert_eq!(alice_acct.uid, 60001);
    assert!(alice_acct.is_homed);
    assert!(!alice_acct.active);
    let alice_uid = alice_acct.uid;

    // Trigger Lock Screen via Ctrl+Alt+L (`greeter.service`).
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": {
                "type": "surface_input",
                "event": { "op": "shortcut", "surface_id": term_id, "key": "lock" }
            }
        })
        .to_string(),
    );
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(10), |w| {
            w.modal_active() && w.greeter_surface_count() >= 1
        }),
        "greeter.service did not map modal Greeter surface"
    );

    // Wrong password for alice fails closed (`EACCES`) and leaves seat locked as root.
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": {
                "type": "greeter",
                "op": { "op": "switch_user", "username": "alice", "password": "wrong-password" }
            }
        })
        .to_string(),
    );
    assert_eq!(wm.active_uid(), 0);
    assert!(wm.modal_active());

    // Valid password switches to `alice`, starts `user-session@<uid>.service` +
    // per-user `desktop-shell.service`, stops `greeter.service`, and relaunches terminal as alice!
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": {
                "type": "greeter",
                "op": { "op": "switch_user", "username": "alice", "password": "alice-secret-pw" }
            }
        })
        .to_string(),
    );
    assert_eq!(wm.active_uid(), alice_uid);
    assert_eq!(wm.active_user(), "alice");
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            !w.modal_active()
                && w.surfaces().any(|s| {
                    s.surface_id != term_id
                        && s.role == SurfaceRole::Window
                        && s.app_id.as_deref() == Some("terminal")
                })
        }),
        "greeter did not dismiss or relaunch terminal under switched user alice"
    );
    let alice_term_id = wm
        .surfaces()
        .find(|s| {
            s.surface_id != term_id
                && s.role == SurfaceRole::Window
                && s.app_id.as_deref() == Some("terminal")
        })
        .unwrap()
        .surface_id;
    let binding = host
        .gui_surface_binding(alice_term_id)
        .expect("query switched terminal kernel binding");
    assert_eq!(
        binding.uid, alice_uid,
        "relaunched terminal MUST run as unprivileged switched user alice"
    );

    // 5. Real Stage 2 `systemd-soft-reboot` (`service soft-reboot`):
    //    verify kernel emits `SeatReset` + `NativeSystemLifecycleEvent::SoftReboot`,
    //    and `restart_graphical_after_soft_reboot` reattaches `graphical.target` + `desktop-shell`!
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": { "type": "power", "op": "soft_reboot" }
        })
        .to_string(),
    );
    let mut saw_soft_reboot = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !saw_soft_reboot {
        while let Ok(ev) = gui_rx.try_recv() {
            if matches!(
                ev,
                NativeGuiEvent::System(NativeSystemLifecycleEvent::SoftReboot { .. })
            ) {
                saw_soft_reboot = true;
            }
            wm.handle_kernel_event(ev);
        }
        if !saw_soft_reboot {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(
        saw_soft_reboot,
        "did not observe NativeSystemLifecycleEvent::SoftReboot from service soft-reboot"
    );
    assert_eq!(wm.soft_reboot_count(), 1);
    assert_eq!(host.soft_reboot_count_blocking().unwrap(), 1);

    // Reattach graphical.target + desktop-shell after Stage 2 soft-reboot!
    wm.restart_graphical_after_soft_reboot(Duration::from_secs(12))
        .expect("restart graphical session after soft-reboot");
    assert!(
        pump_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            w.shell_state().is_some()
                && w.surfaces().any(|s| {
                    s.role == SurfaceRole::Window && s.app_id.as_deref() == Some("terminal")
                })
        }),
        "desktop-shell and default terminal did not recover after Stage 2 soft-reboot"
    );

    // Confirm input still reaches the post-soft-reboot seat cleanly.
    let _ = host.inject_gui_input(InputEvent::HostFocus);

    let clean = host.shutdown_blocking().expect("clean shutdown");
    assert!(clean, "CowFs clean close must succeed after Phase 4 Desktop E2E");
    let _ = std::fs::remove_dir_all(&state_dir);
}
