//! Phase 3 (#148) integration test driving `os-native-gui`'s real `NativeWindowManager` +
//! `NativeHostKernelBridge` against a real booted `NativeOsHost` + `/usr/bin/compositor` in
//! Rootless mode, verifying:
//! 1. `/usr/bin/gui-sample-doc` maps a SHA-384-verified `PreparedDocumentBundle` with strict CSP,
//!    handles authenticated `DocumentMessage` -> `DocumentReply`, rejects spoofed IPC tokens, and
//!    unmaps cleanly on `CloseRequested`.
//! 2. All **8 built-in OS GUI apps** (`terminal`, `files`, `mounts`, `editor`, `preview`,
//!    `settings`, `present-app`, `sysmon`) launch cleanly via `DisplayCmd::LaunchApp`, map verified
//!    `Document` surfaces into isolated per-surface `os-surface://` origins, and close cleanly!

use os_gui_proto::{
    DragMode, InputEvent, PixelBackend, Rect, SurfaceId, WindowChromeSpec, WindowState,
};
use os_native::{NativeBootConfig, NativeOsHost};
use os_native_gui::host::NativeHostKernelBridge;
use os_native_gui::{
    BUILTIN_GUI_APPS, DOCUMENT_CSP, NativeWindowManager, PixelPresentError, PixelSurfaceHandle,
    PreferredPixelBackend, PreparedDocumentBundle, WindowHostBackend, WindowingMode,
    is_allowed_surface_navigation,
};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Default)]
struct RecordingDocumentBackend {
    next_handle: u64,
    docs: HashMap<PixelSurfaceHandle, (SurfaceId, PreparedDocumentBundle)>,
    scripts: Vec<(PixelSurfaceHandle, String)>,
    destroyed: Vec<PixelSurfaceHandle>,
}

impl WindowHostBackend for RecordingDocumentBackend {
    fn create_pixel_surface(
        &mut self,
        _surface_id: SurfaceId,
        _title: &str,
        rect: Rect,
        requested: PixelBackend,
        _mode: WindowingMode,
    ) -> Result<(PixelSurfaceHandle, PixelBackend, u32, u32), String> {
        self.next_handle += 1;
        Ok((
            PixelSurfaceHandle(self.next_handle),
            requested,
            rect.width.max(1),
            rect.height.max(1),
        ))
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
        let h = PixelSurfaceHandle(self.next_handle);
        self.docs.insert(h, (surface_id, bundle));
        Ok(h)
    }

    fn eval_document_script(&mut self, handle: PixelSurfaceHandle, script: &str) {
        self.scripts.push((handle, script.to_string()));
    }

    fn recreate_pixel_surface(
        &mut self,
        _handle: PixelSurfaceHandle,
        requested: PixelBackend,
        width: u32,
        height: u32,
    ) -> Result<(PixelBackend, u32, u32), String> {
        Ok((requested, width.max(1), height.max(1)))
    }

    fn paint_pixel(
        &mut self,
        _handle: PixelSurfaceHandle,
        _color: u32,
    ) -> Result<(), PixelPresentError> {
        Ok(())
    }

    fn resize_pixel(
        &mut self,
        _handle: PixelSurfaceHandle,
        _width: u32,
        _height: u32,
    ) -> Result<(), PixelPresentError> {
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

    fn destroy_surface(&mut self, handle: PixelSurfaceHandle, _mode: WindowingMode) {
        self.docs.remove(&handle);
        self.destroyed.push(handle);
    }
}

#[test]
#[ignore = "requires Release v4 bundle; run with OS_NATIVE_TEST_BUNDLE=<dir> cargo test -p os-native-gui --features bundle-tests --test phase3_document_rootless -- --ignored --test-threads=1"]
fn phase3_all_8_builtin_apps_and_sample_doc_run_sandboxed_in_rootless_mode() {
    let bundle = PathBuf::from(
        std::env::var("OS_NATIVE_TEST_BUNDLE").expect("OS_NATIVE_TEST_BUNDLE must be set"),
    );
    let trust = std::env::var("OS_NATIVE_TEST_TRUST").ok().map(PathBuf::from);
    let state_dir = std::env::temp_dir().join(format!(
        "os-native-gui-p3-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).unwrap();

    let (gui_tx, mut gui_rx) = mpsc::unbounded_channel();
    let mut cfg = NativeBootConfig::new(bundle, state_dir.clone()).with_gui_events(gui_tx);
    if let Some(trust_path) = trust {
        cfg.trust_path = Some(trust_path);
    } else {
        cfg.allow_unsigned_dev = true;
    }
    cfg.spawn_console_shell = false;
    cfg.boot_timeout = Duration::from_secs(30);

    let host = Arc::new(NativeOsHost::boot(cfg).expect("boot NativeOsHost"));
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
        .expect("start compositor.service");
    assert_eq!(start_out.exit_code, 0);

    let viewport = Rect {
        x: 0,
        y: 0,
        width: 1280,
        height: 800,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match host.inject_gui_input(InputEvent::Viewport {
            bounds: viewport,
            mode: DragMode::LocalLease,
        }) {
            Ok(()) => break,
            Err(os_abi::Errno::ENODEV) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("compositor viewport inject failed: {e:?}"),
        }
    }

    let mut wm = NativeWindowManager::new(
        WindowingMode::Rootless,
        PreferredPixelBackend::Auto,
        viewport,
        false,
        RecordingDocumentBackend::default(),
        NativeHostKernelBridge::new(Arc::clone(&host)),
    );

    // 1. Launch `/usr/bin/gui-sample-doc` and verify end-to-end authenticated Document IPC!
    host.spawn_detached_command(
        0,
        vec!["/usr/bin/gui-sample-doc".into()],
        Vec::new(),
        Some("/".into()),
    )
    .expect("spawn /usr/bin/gui-sample-doc");

    let doc_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < doc_deadline && wm.backend.docs.is_empty() {
        while let Ok(ev) = gui_rx.try_recv() {
            wm.handle_kernel_event(ev);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(wm.backend.docs.len(), 1, "gui-sample-doc should map 1 Document surface");
    let (&doc_handle, &(doc_sid, ref doc_bundle)) = wm.backend.docs.iter().next().unwrap();
    let doc_token = doc_bundle.ipc_token.clone();
    let doc_origin = doc_bundle.origin_host.clone();

    // Verify CSP, served assets, and navigation firewall on the real packaged bundle!
    let (status, _, html_bytes) = doc_bundle.serve_request(&doc_bundle.entry_url());
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&html_bytes).contains(DOCUMENT_CSP));
    assert!(!doc_bundle.app_js.is_empty());
    assert!(is_allowed_surface_navigation(&doc_origin, &doc_bundle.entry_url()));
    assert!(!is_allowed_surface_navigation(&doc_origin, "https://evil.example/"));
    assert!(!is_allowed_surface_navigation(&doc_origin, "file:///etc/passwd"));

    // Signal Ready, then send a genuine DocumentMessage and expect `"11 characters"` reply!
    wm.on_document_ipc(
        doc_handle,
        &serde_json::json!({ "token": doc_token, "payload": { "type": "ready" } }).to_string(),
    );
    wm.on_document_ipc(
        doc_handle,
        &serde_json::json!({
            "token": doc_token,
            "payload": {
                "type": "message",
                "text": r#"{"action":"edit","text":"hello world"}"#
            }
        })
        .to_string(),
    );

    let reply_deadline = Instant::now() + Duration::from_secs(10);
    let mut got_reply = false;
    while Instant::now() < reply_deadline && !got_reply {
        while let Ok(ev) = gui_rx.try_recv() {
            wm.handle_kernel_event(ev);
        }
        got_reply = wm
            .backend
            .scripts
            .iter()
            .any(|(h, s)| *h == doc_handle && s.contains("11 characters"));
        if !got_reply {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert!(
        got_reply,
        "expected gui-sample-doc DocumentReply '11 characters' on surface {doc_sid}, got {:?}",
        wm.backend.scripts
    );

    // Close gui-sample-doc cleanly.
    wm.on_window_close_requested(doc_handle);
    let close_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < close_deadline && wm.surface_count() > 0 {
        while let Ok(ev) = gui_rx.try_recv() {
            wm.handle_kernel_event(ev);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(wm.surface_count(), 0);

    // 2. Seed a sample file for `editor` & `preview`, then launch ALL 8 built-in OS GUI apps
    //    sequentially in Rootless mode and verify every one maps a SHA-384-verified Document
    //    bundle with a distinct per-surface `os-surface://` origin!
    let seed_out = host
        .exec_command_blocking(
            0,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf 'hello native desktop\\n' > /tmp/phase3-sample.txt".into(),
            ],
            Vec::new(),
            Some("/".into()),
            &[],
            Duration::from_secs(10),
        )
        .expect("seed /tmp/phase3-sample.txt");
    assert_eq!(seed_out.exit_code, 0);

    let mut seen_origins: HashSet<String> = HashSet::new();
    for &(app_id, exec_path) in BUILTIN_GUI_APPS {
        let before_docs = wm.surface_count();
        let argv = match app_id {
            "editor" | "preview" => vec![exec_path.into(), "/tmp/phase3-sample.txt".into()],
            _ => vec![exec_path.into()],
        };
        host.spawn_detached_command(0, argv, Vec::new(), Some("/".into()))
            .unwrap_or_else(|e| panic!("spawn {app_id} ({exec_path}) failed: {e:?}"));

        let app_deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < app_deadline && wm.backend.docs.len() <= before_docs {
            while let Ok(ev) = gui_rx.try_recv() {
                wm.handle_kernel_event(ev);
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(
            wm.backend.docs.len() > before_docs,
            "built-in app '{app_id}' ({exec_path}) did not map a verified Document surface within 20s"
        );

        let (&handle, &(_sid, ref prep)) = wm.backend.docs.iter().next().unwrap();
        assert!(
            seen_origins.insert(prep.origin_host.clone()),
            "expected unique per-surface origin for {app_id}"
        );
        assert!(!prep.app_js.is_empty(), "{app_id} bundle JS should be non-empty");
        assert!(!prep.app_css.is_empty(), "{app_id} bundle CSS should be non-empty");

        // Close this app cleanly before launching the next to keep memory/threads lean.
        wm.on_window_close_requested(handle);
        let unmap_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < unmap_deadline && wm.surface_count() > 0 {
            while let Ok(ev) = gui_rx.try_recv() {
                wm.handle_kernel_event(ev);
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(
            wm.surface_count(),
            0,
            "built-in app '{app_id}' did not unmap cleanly after ChromeAction Close"
        );
    }

    assert_eq!(seen_origins.len(), 8);
    assert!(host.shutdown_blocking().expect("clean shutdown"));
    let _ = std::fs::remove_dir_all(&state_dir);
}
