//! Phase 2 (#148) integration test driving `os-native-gui`'s real `NativeWindowManager` +
//! `NativeHostKernelBridge` against a real booted `NativeOsHost`, `/usr/bin/compositor`, and
//! `/usr/bin/gui-sample-pixel --simulate-loss` with a deterministic headless `WindowHostBackend`.

use os_gui_proto::{
    DragMode, InputEvent, KeyInput, PixelBackend, PixelSceneFrame, Rect, SurfaceId,
    WindowChromeSpec, WindowState,
};
use os_native::{NativeBootConfig, NativeOsHost};
use os_native_gui::host::NativeHostKernelBridge;
use os_native_gui::{
    NativeWindowManager, PixelPresentError, PixelSurfaceHandle, PreferredPixelBackend,
    WindowHostBackend, WindowingMode,
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

#[derive(Default)]
struct RecordingPixelBackend {
    next_handle: u64,
    created: Vec<(PixelSurfaceHandle, SurfaceId, PixelBackend, u32, u32)>,
    recreated: Vec<(PixelSurfaceHandle, PixelBackend, u32, u32)>,
    paints: Vec<(PixelSurfaceHandle, u32)>,
    scenes: Vec<(PixelSurfaceHandle, u32)>,
    resizes: Vec<(PixelSurfaceHandle, u32, u32)>,
    destroyed: Vec<PixelSurfaceHandle>,
}

impl WindowHostBackend for RecordingPixelBackend {
    fn create_pixel_surface(
        &mut self,
        surface_id: SurfaceId,
        _title: &str,
        rect: Rect,
        requested: PixelBackend,
        _mode: WindowingMode,
    ) -> Result<(PixelSurfaceHandle, PixelBackend, u32, u32), String> {
        self.next_handle += 1;
        let h = PixelSurfaceHandle(self.next_handle);
        let w = rect.width.max(1);
        let h_px = rect.height.max(1);
        self.created.push((h, surface_id, requested, w, h_px));
        Ok((h, requested, w, h_px))
    }

    fn create_document_surface(
        &mut self,
        _surface_id: SurfaceId,
        _title: &str,
        _rect: Rect,
        _bundle: os_native_gui::PreparedDocumentBundle,
        _mode: WindowingMode,
    ) -> Result<PixelSurfaceHandle, String> {
        self.next_handle += 1;
        Ok(PixelSurfaceHandle(self.next_handle))
    }

    fn eval_document_script(&mut self, _handle: PixelSurfaceHandle, _script: &str) {}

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
        self.paints.push((handle, color));
        Ok(())
    }

    fn present_pixel_scene(
        &mut self,
        handle: PixelSurfaceHandle,
        scene: &PixelSceneFrame,
    ) -> Result<(), PixelPresentError> {
        self.scenes.push((handle, scene.frame_id));
        Ok(())
    }

    fn resize_pixel(
        &mut self,
        handle: PixelSurfaceHandle,
        width: u32,
        height: u32,
    ) -> Result<(), PixelPresentError> {
        self.resizes.push((handle, width, height));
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
        self.destroyed.push(handle);
    }
}

#[test]
#[ignore = "requires signed Release v4 bundle; run with OS_NATIVE_TEST_BUNDLE=<dir> OS_NATIVE_TEST_TRUST=<file> cargo test -p os-native-gui --features bundle-tests --test phase2_pixel_bridge -- --ignored --test-threads=1"]
fn phase2_window_manager_drives_real_gui_sample_pixel_through_loss_and_close() {
    let bundle = PathBuf::from(
        std::env::var("OS_NATIVE_TEST_BUNDLE").expect("OS_NATIVE_TEST_BUNDLE must be set"),
    );
    let trust = std::env::var("OS_NATIVE_TEST_TRUST").ok().map(PathBuf::from);
    let state_dir = std::env::temp_dir().join(format!(
        "os-native-gui-p2-{}",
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
        true,
        RecordingPixelBackend::default(),
        NativeHostKernelBridge::new(Arc::clone(&host)),
    );

    host.spawn_detached_command(
        0,
        vec!["/usr/bin/gui-sample-pixel".into(), "--simulate-loss".into()],
        Vec::new(),
        Some("/".into()),
    )
    .expect("spawn /usr/bin/gui-sample-pixel --simulate-loss");

    // Pump events until gen 1 paints, `--simulate-loss` triggers Software2d gen 2 recreation,
    // AND gen 2 paints!
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < wait_deadline {
        while let Ok(ev) = gui_rx.try_recv() {
            wm.handle_kernel_event(ev);
        }
        if wm.backend.created.len() == 1
            && wm.backend.recreated.len() == 1
            && wm.backend.paints.len() >= 2
            && wm.backend.scenes.len() >= 2
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(wm.backend.created.len(), 1);
    assert_eq!(wm.backend.recreated.len(), 1);
    assert_eq!(wm.backend.recreated[0].1, PixelBackend::Software2d);
    assert!(
        wm.backend.paints.len() >= 2,
        "expected paints for both gen 1 and gen 2, got {:?}",
        wm.backend.paints
    );
    assert!(wm.backend.paints.iter().all(|(_, c)| *c == 0x297268));
    assert!(
        wm.backend.scenes.len() >= 2,
        "expected pixel-scene-v1 frames for both gen 1 and gen 2, got {:?}",
        wm.backend.scenes
    );

    // Send a pointer click + Delete key (which makes gui-sample-pixel destroy its own surface)
    // and verify the rootless NativeWindowManager receives Unmap and requests clean exit!
    let handle = wm.backend.created[0].0;
    wm.on_pointer_down(handle, 40, 50, 0, 1000);
    wm.on_key_down(
        handle,
        KeyInput {
            key: "Delete".into(),
            code: "Delete".into(),
            ..Default::default()
        },
    );

    let close_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < close_deadline && !wm.should_exit() {
        while let Ok(ev) = gui_rx.try_recv() {
            wm.handle_kernel_event(ev);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        wm.should_exit(),
        "expected gui-sample-pixel to destroy its surface on Delete and trigger rootless exit"
    );
    assert_eq!(wm.backend.destroyed, vec![handle]);

    assert!(host.shutdown_blocking().expect("clean shutdown"));
    let _ = std::fs::remove_dir_all(&state_dir);
}
