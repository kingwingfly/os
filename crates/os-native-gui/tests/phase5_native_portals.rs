//! Live end-to-end Phase 5 Native Linux Portals & Preview Engine integration test (`#148` Phase 5):
//!
//! Boots a real `os-native` Release bundle through Stage 0 -> Stage 1 -> Stage 2 `init` ->
//! `graphical.target` (`compositor.service` + `desktop-shell-root.service`) + `mountd.service`,
//! attaches `NativeWindowManager` in `WindowingMode::Desktop` with a deterministic mock
//! `PortalBackend`, and verifies REAL built-in WASI apps end-to-end:
//! 1. `/usr/bin/mounts` -> `PortalRequest::Mounts::{Capabilities, PickHostFolder}` -> registers
//!    a real host Linux directory on `MountHostServer` -> `mountd` attaches `HostFs::directory` at
//!    `/mnt/local/linuxbox` -> OS shell reads host file & writes back to Linux host directory.
//! 2. `/usr/bin/files` -> `DisplayCmd::PickFile` -> stages `/run/gui/pick-<id>` (`0600`) ->
//!    `compositor` opens, unlinks, `ARM_PICK`s, and transfers FD over `SCM_RIGHTS` -> `/usr/bin/files`
//!    writes `/tmp/picked-upload.txt` inside OS VFS.
//! 3. `/usr/bin/editor` -> `DisplayCmd::ExportFile` + `DisplayCmd::ClipboardWrite` -> sanitized
//!    host export + clipboard write captured by `PortalBackend`.
//! 4. `/usr/bin/settings` -> `PortalRequest::Account::Status` (honest offline local identity) +
//!    `PortalRequest::Desktop::{ApplyPreferences, SetFullscreen}` -> theme `"dark"`,
//!    `dock_autohide: true`, native fullscreen toggled, and `/root/.config/os/settings.json`
//!    persisted (`0600`).
//! 5. `/usr/bin/preview` -> `DisplayCmd::PreviewJob` (`PdfOpen` via `PIN_FD`, `PdfRender` with
//!    `doc-pdf-frame` RGBA bitmap delivery, `Diagram` Mermaid SVG, `Highlight` Rust HTML) backed
//!    100% offline by `os-preview`.
//!
//! Run with a freshly assembled dev bundle:
//! ```bash
//! OS_NATIVE_TEST_BUNDLE=/path/to/release-bundle \
//!   cargo test -p os-native-gui --features bundle-tests --test phase5_native_portals -- --ignored --test-threads=1
//! ```

#![cfg(not(target_arch = "wasm32"))]

use os_abi::Errno;
use os_gui_proto::{
    HitRegion, InputEvent, PixelBackend, Rect, ShellAction, SurfaceId, SurfaceRole, TransferItem,
    WindowChromeSpec, WindowState,
};
use os_native::{NativeBootConfig, NativeGuiEvent, NativeOsHost};
use os_native_gui::{
    KernelGuiBridge, NativeHostKernelBridge, NativeWindowManager, PickedHostFile,
    PixelSurfaceHandle, PortalBackend, PreferredPixelBackend, PreparedDocumentBundle,
    WindowHostBackend, WindowingMode, attach_desktop_seat, start_desktop_graphical_session,
};
use serde_json::json;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Default)]
struct RecordingDesktopBackend {
    desktop_scripts: Vec<String>,
    fullscreen_calls: Vec<bool>,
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

    fn set_window_fullscreen(
        &mut self,
        _handle: Option<PixelSurfaceHandle>,
        active: bool,
    ) -> Result<bool, String> {
        self.fullscreen_calls.push(active);
        Ok(active)
    }
}

#[derive(Default)]
struct SharedPortalState {
    host_folder: Option<PathBuf>,
    picked_files: Vec<PickedHostFile>,
    exported: Vec<(String, String, Vec<u8>)>,
    clipboard: Vec<TransferItem>,
    notifications: Vec<(u64, String, String)>,
}

struct RecordingPortalBackend {
    state: Arc<Mutex<SharedPortalState>>,
}

impl PortalBackend for RecordingPortalBackend {
    fn pick_files(&mut self, _multiple: bool) -> Result<Vec<PickedHostFile>, Errno> {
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
        Ok(PathBuf::from(format!("/tmp/exported-{suggested_name}")))
    }

    fn pick_host_folder(&mut self, _writable: bool) -> Result<Option<PathBuf>, Errno> {
        Ok(self.state.lock().unwrap().host_folder.clone())
    }

    fn clipboard_write(&mut self, item: &TransferItem) -> Result<(), Errno> {
        self.state.lock().unwrap().clipboard.push(item.clone());
        Ok(())
    }

    fn clipboard_read_text(&mut self) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .clipboard
            .last()
            .and_then(|i| String::from_utf8(i.data.0.clone()).ok())
    }

    fn notify(&mut self, id: u64, _owner_pid: u32, title: &str, body: &str) {
        self.state
            .lock()
            .unwrap()
            .notifications
            .push((id, title.to_string(), body.to_string()));
    }
}

fn minimal_pdf_bytes() -> Vec<u8> {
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

fn wait_until<B: WindowHostBackend, K: os_native_gui::KernelGuiBridge>(
    wm: &mut NativeWindowManager<B, K>,
    rx: &mut mpsc::UnboundedReceiver<NativeGuiEvent>,
    timeout: Duration,
    mut pred: impl FnMut(&NativeWindowManager<B, K>) -> bool,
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

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
}

fn send_trusted_doc_msg(
    wm: &mut NativeWindowManager<RecordingDesktopBackend, NativeHostKernelBridge>,
    surface_id: SurfaceId,
    msg: serde_json::Value,
) {
    let _ = wm.kernel.inject_input(InputEvent::FocusRequest { surface_id });
    let _ = wm.kernel.inject_input(InputEvent::PointerDown {
        surface_id,
        hit_region: HitRegion::Content,
        x: 16,
        y: 16,
        pointer_id: 1,
        button: 0,
        timestamp_ms: now_ms(),
    });
    let _ = wm.kernel.inject_input(InputEvent::PointerUp {
        surface_id,
        pointer_id: 1,
        button: 0,
        x: 16,
        y: 16,
        canceled: false,
    });
    let _ = wm.kernel.inject_input(InputEvent::DocumentMessage {
        surface_id,
        text: msg.to_string(),
    });
}

fn find_window_surface(
    wm: &NativeWindowManager<RecordingDesktopBackend, NativeHostKernelBridge>,
    app_id: &str,
) -> Option<SurfaceId> {
    wm.surfaces()
        .find(|s| {
            s.role == SurfaceRole::Window
                && !s.is_host_shell
                && s.app_id.as_deref() == Some(app_id)
        })
        .map(|s| s.surface_id)
}

#[test]
#[ignore = "requires OS_NATIVE_TEST_BUNDLE pointing to an assembled Release bundle; run with --features bundle-tests"]
fn phase5_native_portals_mounts_picker_export_settings_and_preview_e2e() {
    let bundle_dir = std::env::var("OS_NATIVE_TEST_BUNDLE")
        .map(PathBuf::from)
        .expect("set OS_NATIVE_TEST_BUNDLE=/path/to/release-bundle");
    assert!(
        bundle_dir.join("release.json").is_file(),
        "missing release.json in {}",
        bundle_dir.display()
    );

    let state_dir = std::env::temp_dir().join(format!(
        "os-native-gui-phase5-e2e-{}",
        std::process::id()
    ));
    let linux_host_folder = std::env::temp_dir().join(format!(
        "os-native-gui-phase5-hostdir-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&linux_host_folder);
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&linux_host_folder).unwrap();
    std::fs::write(
        linux_host_folder.join("from-host.txt"),
        b"hello-from-real-linux-host",
    )
    .unwrap();

    let (gui_tx, mut gui_rx) = mpsc::unbounded_channel::<NativeGuiEvent>();
    let mut cfg = NativeBootConfig::new(bundle_dir, state_dir.clone()).with_gui_events(gui_tx);
    cfg.allow_unsigned_dev = true;
    cfg.boot_timeout = Duration::from_secs(60);
    let host = Arc::new(NativeOsHost::boot(cfg).expect("os-native boot"));

    // Start graphical.target + desktop-shell-root.service and ensure mountd.service is active.
    start_desktop_graphical_session(&host, 0).expect("start_desktop_graphical_session");
    let _ = host.exec_command_blocking(
        0,
        vec![
            "/usr/bin/service".into(),
            "start".into(),
            "mountd.service".into(),
        ],
        Vec::new(),
        Some("/".into()),
        &[],
        Duration::from_secs(10),
    );

    let viewport = Rect {
        x: 0,
        y: 0,
        width: 1280,
        height: 800,
    };
    attach_desktop_seat(&host, viewport, Duration::from_secs(15)).expect("attach_desktop_seat");

    let portal_state = Arc::new(Mutex::new(SharedPortalState {
        host_folder: Some(linux_host_folder.clone()),
        picked_files: vec![PickedHostFile {
            name: "picked-upload.txt".into(),
            bytes: b"uploaded-via-scm-rights".to_vec(),
        }],
        ..Default::default()
    }));

    let mut wm = NativeWindowManager::new(
        WindowingMode::Desktop,
        PreferredPixelBackend::Software2d,
        viewport,
        false,
        RecordingDesktopBackend::default(),
        NativeHostKernelBridge::new(Arc::clone(&host)),
    )
    .with_portal_backend(Box::new(RecordingPortalBackend {
        state: Arc::clone(&portal_state),
    }));

    let shell_token = "phase5-shell-token";
    wm.attach_desktop_shell(shell_token.into(), "__phase5_hook".into());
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

    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            w.shell_state().is_some()
        }),
        "desktop-shell did not publish initial ShellState"
    );

    // 1. Mounts app: PickHostFolder -> register_host_folder -> mountd attaches HostFs -> read & write host dir!
    let _ = wm.kernel.inject_input(InputEvent::ShellInput {
        action: ShellAction::Launch {
            app_id: "mounts".into(),
        },
    });
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            find_window_surface(w, "mounts").is_some()
        }),
        "mounts window did not map"
    );
    let mounts_sid = find_window_surface(&wm, "mounts").unwrap();
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": { "type": "document_ready", "surface_id": mounts_sid }
        })
        .to_string(),
    );
    send_trusted_doc_msg(&mut wm, mounts_sid, json!({ "t": "ready" }));
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(10), |w| {
            w.backend
                .desktop_scripts
                .iter()
                .any(|s| s.contains("native://os-native-gui"))
        }),
        "mounts did not receive native MountConsentOutcome::Capabilities"
    );

    send_trusted_doc_msg(
        &mut wm,
        mounts_sid,
        json!({
            "t": "pick_host_folder",
            "name": "linuxbox",
            "writable": true,
            "execute": false,
            "cloud": false,
            "save": false,
        }),
    );
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            w.backend
                .desktop_scripts
                .iter()
                .any(|s| s.contains("/mnt/local/linuxbox"))
        }),
        "mounts did not attach /mnt/local/linuxbox via native HostFs portal"
    );

    let mount_io = host
        .exec_command_blocking(
            0,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "cat /mnt/local/linuxbox/from-host.txt && printf written-by-os > /mnt/local/linuxbox/from-os.txt".into(),
            ],
            Vec::new(),
            Some("/".into()),
            &[],
            Duration::from_secs(10),
        )
        .expect("read/write mounted hostfs");
    assert_eq!(
        mount_io.exit_code,
        0,
        "hostfs read/write failed: {}",
        String::from_utf8_lossy(&mount_io.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&mount_io.stdout),
        "hello-from-real-linux-host"
    );
    assert_eq!(
        std::fs::read(linux_host_folder.join("from-os.txt")).unwrap(),
        b"written-by-os"
    );

    // 2. Files app: Upload -> PickFile -> /run/gui/pick-* -> ARM_PICK + SCM_RIGHTS -> /tmp/picked-upload.txt!
    let _ = wm.kernel.inject_input(InputEvent::ShellInput {
        action: ShellAction::Launch {
            app_id: "files".into(),
        },
    });
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            find_window_surface(w, "files").is_some()
        }),
        "files window did not map"
    );
    let files_sid = find_window_surface(&wm, "files").unwrap();
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": { "type": "document_ready", "surface_id": files_sid }
        })
        .to_string(),
    );
    send_trusted_doc_msg(&mut wm, files_sid, json!({ "t": "ready" }));
    send_trusted_doc_msg(&mut wm, files_sid, json!({ "t": "nav", "path": "/tmp" }));
    std::thread::sleep(Duration::from_millis(150));
    send_trusted_doc_msg(&mut wm, files_sid, json!({ "t": "upload" }));

    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |_| {
            host.exec_command_blocking(
                0,
                vec!["/bin/cat".into(), "/tmp/picked-upload.txt".into()],
                Vec::new(),
                Some("/".into()),
                &[],
                Duration::from_secs(5),
            )
            .is_ok_and(|o| o.exit_code == 0 && o.stdout == b"uploaded-via-scm-rights")
        }),
        "files upload via PickFile + ARM_PICK + SCM_RIGHTS did not write /tmp/picked-upload.txt"
    );

    // 3. Editor app: ExportFile + ClipboardWrite!
    host.spawn_detached_command(
        0,
        vec!["/usr/bin/editor".into(), "/tmp/picked-upload.txt".into()],
        Vec::new(),
        Some("/".into()),
    )
    .expect("spawn editor");
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            find_window_surface(w, "editor").is_some()
        }),
        "editor window did not map"
    );
    let editor_sid = find_window_surface(&wm, "editor").unwrap();
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": { "type": "document_ready", "surface_id": editor_sid }
        })
        .to_string(),
    );
    send_trusted_doc_msg(&mut wm, editor_sid, json!({ "t": "ready" }));
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(10), |w| {
            w.backend
                .desktop_scripts
                .iter()
                .any(|s| s.contains("uploaded-via-scm-rights"))
        }),
        "editor did not send initial Init for /tmp/picked-upload.txt"
    );
    send_trusted_doc_msg(
        &mut wm,
        editor_sid,
        json!({ "t": "download", "content": "exported-native-content" }),
    );
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |_| {
            portal_state
                .lock()
                .unwrap()
                .exported
                .iter()
                .any(|(name, _, data)| {
                    name == "picked-upload.txt" && data == b"exported-native-content"
                })
        }),
        "editor ExportFile did not reach PortalBackend"
    );
    send_trusted_doc_msg(
        &mut wm,
        editor_sid,
        json!({ "t": "copy_text", "text": "copied-to-wayland" }),
    );
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |_| {
            portal_state
                .lock()
                .unwrap()
                .clipboard
                .iter()
                .any(|item| item.data.0 == b"copied-to-wayland")
        }),
        "editor ClipboardWrite did not reach PortalBackend"
    );

    // 4. Settings app: AccountPortal::Status + DesktopPortal::{ApplyPreferences, SetFullscreen}!
    let _ = wm.kernel.inject_input(InputEvent::ShellInput {
        action: ShellAction::Launch {
            app_id: "settings".into(),
        },
    });
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            find_window_surface(w, "settings").is_some()
        }),
        "settings window did not map"
    );
    let settings_sid = find_window_surface(&wm, "settings").unwrap();
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": { "type": "document_ready", "surface_id": settings_sid }
        })
        .to_string(),
    );
    send_trusted_doc_msg(&mut wm, settings_sid, json!({ "t": "ready" }));
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(10), |w| {
            w.backend
                .desktop_scripts
                .iter()
                .any(|s| s.contains("root_fstype"))
        }),
        "settings did not receive AccountPortalAction::Status local identity"
    );
    send_trusted_doc_msg(
        &mut wm,
        settings_sid,
        json!({ "t": "set_preferences", "theme": "dark", "dock_autohide": true }),
    );
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            w.theme == "dark" && w.dock_autohide()
        }),
        "settings DesktopPortal ApplyPreferences did not update theme + dock_autohide"
    );
    send_trusted_doc_msg(
        &mut wm,
        settings_sid,
        json!({ "t": "set_fullscreen", "active": true }),
    );
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            w.is_fullscreen()
        }),
        "settings DesktopPortal SetFullscreen did not toggle native fullscreen"
    );
    let saved_settings = host
        .read_user_gui_settings(0)
        .expect("read_user_gui_settings")
        .expect("settings.json should be persisted");
    assert!(saved_settings.contains("\"dark\""));
    assert!(saved_settings.contains("\"dock_autohide\": true"));

    // 5. Preview app: real pinned PDF open/render (doc-pdf-frame RGBA), Diagram SVG, Highlight HTML!
    let pdf_bytes = minimal_pdf_bytes();
    let write_pdf = host
        .exec_command_blocking(
            0,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "cat > /tmp/sample.pdf".into(),
            ],
            Vec::new(),
            Some("/".into()),
            &pdf_bytes,
            Duration::from_secs(10),
        )
        .expect("write /tmp/sample.pdf");
    assert_eq!(write_pdf.exit_code, 0);

    host.spawn_detached_command(
        0,
        vec!["/usr/bin/preview".into(), "/tmp/sample.pdf".into()],
        Vec::new(),
        Some("/".into()),
    )
    .expect("spawn preview");
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            find_window_surface(w, "preview").is_some()
        }),
        "preview window did not map"
    );
    let preview_sid = find_window_surface(&wm, "preview").unwrap();
    wm.on_desktop_shell_ipc(
        &json!({
            "token": shell_token,
            "payload": { "type": "document_ready", "surface_id": preview_sid }
        })
        .to_string(),
    );
    send_trusted_doc_msg(&mut wm, preview_sid, json!({ "t": "ready" }));

    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            w.open_preview_pdfs() >= 1
        }),
        "preview did not open /tmp/sample.pdf via PIN_FD + NativePreviewEngine"
    );

    send_trusted_doc_msg(
        &mut wm,
        preview_sid,
        json!({ "t": "request_pdf_render", "req_id": 1, "doc_id": 1, "page": 0, "width": 200 }),
    );
    send_trusted_doc_msg(
        &mut wm,
        preview_sid,
        json!({ "t": "request_diagram", "req_id": 2, "source": "flowchart LR\n  N[Native] --> P[Preview]" }),
    );
    send_trusted_doc_msg(
        &mut wm,
        preview_sid,
        json!({ "t": "request_highlight", "req_id": 3, "info": "rust", "text": "fn native_portal() -> bool { true }" }),
    );
    assert!(
        wait_until(&mut wm, &mut gui_rx, Duration::from_secs(15), |w| {
            let has_pdf = w
                .backend
                .desktop_scripts
                .iter()
                .any(|s| s.contains("\"doc-pdf-frame\""));
            let has_svg = w
                .backend
                .desktop_scripts
                .iter()
                .any(|s| s.contains("diagram_result") && s.contains("<svg"));
            let has_hl = w
                .backend
                .desktop_scripts
                .iter()
                .any(|s| s.contains("highlight_result") && s.contains("hl-"));
            has_pdf && has_svg && has_hl
        }),
        "preview did not receive doc-pdf-frame + diagram SVG + highlighted Rust HTML"
    );

    drop(wm);
    drop(host);
    let _ = std::fs::remove_dir_all(&state_dir);
    let _ = std::fs::remove_dir_all(&linux_host_folder);
}
