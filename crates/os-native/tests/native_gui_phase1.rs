//! Native Desktop Windowing — Phase 1 (#148) end-to-end integration tests:
//! boots a real signed Release v4 bundle inside `NativeOsHost` with a plugged-in
//! `NativeGuiEvent` channel, starts `/usr/bin/compositor`, and drives real packaged
//! `/usr/bin/gui-sample-doc` and `/usr/bin/gui-sample-pixel` WASI processes across
//! `/dev/display`, `/dev/input`, `/run/gui/seat0.sock`, and Wasmtime `os.gui_{dispatch,paint,resize}`.

mod common;

use common::{TempDir, test_bundle_dir, test_trust_path};
use os_gui_proto::{DisplayCmd, DisplayEvent, DragMode, InputEvent, PixelBackend, Rect};
use os_native::{NativeBootConfig, NativeGuiEvent, NativeOsHost, NativePixelCmd};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

fn wait_for_event<T>(
    rx: &mut mpsc::UnboundedReceiver<NativeGuiEvent>,
    timeout: Duration,
    mut pred: impl FnMut(&NativeGuiEvent) -> Option<T>,
) -> Option<T> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        while let Ok(ev) = rx.try_recv() {
            if let Some(found) = pred(&ev) {
                return Some(found);
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

#[test]
#[ignore = "requires signed Release v4 bundle; run with OS_NATIVE_TEST_BUNDLE=<dir> cargo test -p os-native --test native_gui_phase1 -- --ignored --test-threads=1"]
fn phase1_real_compositor_document_and_pixel_clients_over_native_gui_bridge() {
    let state = TempDir::new("native-gui-p1");
    let (gui_tx, mut gui_rx) = mpsc::unbounded_channel();
    let mut cfg = NativeBootConfig::new(test_bundle_dir(), state.path().to_path_buf())
        .with_gui_events(gui_tx);
    cfg.trust_path = Some(test_trust_path());
    cfg.spawn_console_shell = false;
    cfg.boot_timeout = Duration::from_secs(30);

    let host = NativeOsHost::boot(cfg).expect("boot NativeOsHost with GUI bridge");

    // Start the supervised userspace compositor via PID 1 (`service start compositor.service`).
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
    assert_eq!(
        start_out.exit_code,
        0,
        "compositor.service failed to start: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr)
    );

    // Wait for compositor to claim `/dev/display` + `/dev/input` so `inject_gui_input` succeeds.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match host.inject_gui_input(InputEvent::Viewport {
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            mode: DragMode::LocalLease,
        }) {
            Ok(()) => break,
            Err(abi::Errno::ENODEV) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("failed to inject initial viewport into compositor: {e:?}"),
        }
    }

    // Spawn packaged `/usr/bin/gui-sample-doc`.
    let doc_spawn_pid = host
        .spawn_detached_command(
            0,
            vec!["/usr/bin/gui-sample-doc".into()],
            Vec::new(),
            Some("/".into()),
        )
        .expect("spawn /usr/bin/gui-sample-doc");

    // 1. Verify `gui-sample-doc` maps a verified Document surface via CHECK_BUNDLE/READ_BUNDLE/BIND_SURFACE.
    let (doc_sid, doc_pid) = wait_for_event(&mut gui_rx, Duration::from_secs(15), |ev| match ev {
        NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id,
            owner_pid,
            document: Some(doc),
            ..
        }) if !doc.bundle.js.is_empty() => Some((*surface_id, *owner_pid)),
        _ => None,
    })
    .expect("timed out waiting for DisplayCmd::Map from /usr/bin/gui-sample-doc");
    assert_eq!(doc_pid, doc_spawn_pid);

    let doc_binding = host
        .gui_surface_binding(doc_sid)
        .expect("query document surface binding");
    assert_eq!(doc_binding.pid, doc_pid);
    assert!(!doc_binding.pixel);

    // Send a DocumentMessage and confirm the WASI client replies over AF_UNIX -> compositor -> bridge.
    host.inject_gui_input(InputEvent::DocumentMessage {
        surface_id: doc_sid,
        text: r#"{"action":"edit","text":"hello world"}"#.into(),
    })
    .expect("inject DocumentMessage");
    let reply_text = wait_for_event(&mut gui_rx, Duration::from_secs(10), |ev| match ev {
        NativeGuiEvent::Display(DisplayCmd::DocumentReply { surface_id, text })
            if *surface_id == doc_sid =>
        {
            Some(text.clone())
        }
        _ => None,
    })
    .expect("timed out waiting for DisplayCmd::DocumentReply");
    assert_eq!(reply_text, "11 characters");

    // 2. Spawn `/usr/bin/gui-sample-pixel --simulate-loss` and verify Pixel surface + os.gui_paint + loss fallback!
    let px_spawn_pid = host
        .spawn_detached_command(
            0,
            vec!["/usr/bin/gui-sample-pixel".into(), "--simulate-loss".into()],
            Vec::new(),
            Some("/".into()),
        )
        .expect("spawn /usr/bin/gui-sample-pixel");

    let (px_sid, px_pid) = wait_for_event(&mut gui_rx, Duration::from_secs(15), |ev| match ev {
        NativeGuiEvent::Display(DisplayCmd::Map {
            surface_id,
            owner_pid,
            document: None,
            generation: 1,
            ..
        }) => Some((*surface_id, *owner_pid)),
        _ => None,
    })
    .expect("timed out waiting for DisplayCmd::Map from /usr/bin/gui-sample-pixel");
    assert_eq!(px_pid, px_spawn_pid);

    let px_binding = host
        .gui_surface_binding(px_sid)
        .expect("query pixel surface binding");
    assert_eq!(px_binding.pid, px_pid);
    assert!(px_binding.pixel);
    assert_eq!(px_binding.generation, 1);

    // Wrong owner PID MUST be rejected with EACCES.
    assert_eq!(
        host.inject_gui_display(
            px_pid + 999,
            DisplayEvent::SurfaceReady {
                surface_id: px_sid,
                generation: 1,
                backend: PixelBackend::WebGpu,
                width: 320,
                height: 250,
            },
        ),
        Err(abi::Errno::EACCES)
    );

    // Genuine owner SurfaceReady -> triggers Wasmtime `os.gui_paint` + `--simulate-loss` -> RecreatePixelCanvas gen 2!
    host.inject_gui_display(
        px_pid,
        DisplayEvent::SurfaceReady {
            surface_id: px_sid,
            generation: 1,
            backend: PixelBackend::WebGpu,
            width: 320,
            height: 250,
        },
    )
    .expect("inject SurfaceReady gen 1");

    let mut saw_paint_gen1 = false;
    let mut saw_recreate_gen2 = false;
    let wait_deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < wait_deadline && !(saw_paint_gen1 && saw_recreate_gen2) {
        while let Ok(ev) = gui_rx.try_recv() {
            match ev {
                NativeGuiEvent::Pixel(NativePixelCmd::Paint {
                    surface_id,
                    owner_pid,
                    generation: 1,
                    color: 0x297268,
                }) if surface_id == px_sid && owner_pid == px_pid => {
                    saw_paint_gen1 = true;
                }
                NativeGuiEvent::Display(DisplayCmd::RecreatePixelCanvas {
                    surface_id,
                    generation: 2,
                    backend: PixelBackend::Software2d,
                    ..
                }) if surface_id == px_sid => {
                    saw_recreate_gen2 = true;
                }
                _ => {}
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_paint_gen1, "expected NativePixelCmd::Paint gen 1 from os.gui_paint");
    assert!(
        saw_recreate_gen2,
        "expected RecreatePixelCanvas gen 2 Software2d fallback after --simulate-loss"
    );

    // Close both clients cleanly via ChromeAction Close (`state: None`).
    host.inject_gui_input(InputEvent::ChromeAction {
        surface_id: doc_sid,
        state: None,
    })
    .unwrap();
    host.inject_gui_input(InputEvent::ChromeAction {
        surface_id: px_sid,
        state: None,
    })
    .unwrap();

    let _ = wait_for_event(&mut gui_rx, Duration::from_secs(5), |ev| {
        matches!(ev, NativeGuiEvent::Display(DisplayCmd::Unmap { surface_id }) if *surface_id == doc_sid)
            .then_some(())
    });
    assert!(host.shutdown_blocking().expect("clean shutdown"));
}
