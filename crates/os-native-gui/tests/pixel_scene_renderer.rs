//! Comprehensive headless tests for:
//! - Deterministic `SoftwareSceneRenderer` 3D Z-buffer + 2D HUD rasterization & PPM export
//! - Headless offscreen `WgpuOffscreenRenderer` GPU render & readback (gracefully skipping only
//!   if no Vulkan/GLES/lavapipe adapter exists on the host) + GPU/CPU similarity check
//! - `NativeWindowManager` `pixel-scene-v1` submission, generation-pinned `Resize`, bounded
//!   max-2 in-flight coalescing (`FramePresented` / `FrameDropped`), `DeviceLost` -> `Software2d`
//!   recovery, and Desktop Mode bounded offscreen RGBA compositing
//! - Standalone `os-shader-demo` CLI & headless PPM/RGBA verification (`winit-demo` feature)

use os_abi::Errno;
use os_gui_proto::{
    DisplayCmd, DisplayEvent, InputEvent, PixelBackend, PixelMaterialMode, PixelMeshId,
    PixelSceneBuilder, PixelSceneFrame, PixelSceneVertex, Rect, SurfaceId, SurfaceRole,
    WindowChromeSpec, WindowState, mat4_identity, orbit_view_proj, rgb24_to_rgba_f32,
};
use os_native::{NativeGuiEvent, NativePixelCmd};
use os_native_gui::{
    DemoSceneState, KernelGuiBridge, NativeWindowManager, PixelPresentError, PixelSurfaceHandle,
    PreferredPixelBackend, PreparedDocumentBundle, SoftwareSceneRenderer, WgpuOffscreenRenderer,
    WindowHostBackend, WindowingMode,
};

fn build_depth_occlusion_scene(draw_far_first: bool) -> PixelSceneFrame {
    // Two overlapping clip-space triangles at z = 0.25 (red, near) and z = 0.75 (blue, far).
    let near_red = [
        PixelSceneVertex {
            position: [-0.6, -0.6, 0.25],
            normal: [0.0, 0.0, 1.0],
            color: [0.95, 0.12, 0.12, 1.0],
        },
        PixelSceneVertex {
            position: [0.6, -0.6, 0.25],
            normal: [0.0, 0.0, 1.0],
            color: [0.95, 0.12, 0.12, 1.0],
        },
        PixelSceneVertex {
            position: [0.0, 0.6, 0.25],
            normal: [0.0, 0.0, 1.0],
            color: [0.95, 0.12, 0.12, 1.0],
        },
    ];
    let far_blue = [
        PixelSceneVertex {
            position: [-0.8, -0.8, 0.75],
            normal: [0.0, 0.0, 1.0],
            color: [0.12, 0.22, 0.95, 1.0],
        },
        PixelSceneVertex {
            position: [0.8, -0.8, 0.75],
            normal: [0.0, 0.0, 1.0],
            color: [0.12, 0.22, 0.95, 1.0],
        },
        PixelSceneVertex {
            position: [0.0, 0.8, 0.75],
            normal: [0.0, 0.0, 1.0],
            color: [0.12, 0.22, 0.95, 1.0],
        },
    ];

    let mut b = PixelSceneBuilder::new(1, 128, 128, [0.0, 0.0, 0.0, 1.0]);
    b.set_camera(mat4_identity(), [0.0, 0.0, 1.0])
        .set_transform(mat4_identity());
    if draw_far_first {
        b.draw_triangles(&far_blue, PixelMaterialMode::Lit)
            .draw_triangles(&near_red, PixelMaterialMode::Lit);
    } else {
        b.draw_triangles(&near_red, PixelMaterialMode::Lit)
            .draw_triangles(&far_blue, PixelMaterialMode::Lit);
    }
    b.finish()
}

#[test]
fn software2d_zbuffer_depth_occlusion_is_order_independent() {
    let scene_far_first = build_depth_occlusion_scene(true);
    let scene_near_first = build_depth_occlusion_scene(false);

    let mut r1 = SoftwareSceneRenderer::new(128, 128);
    r1.render_scene(&scene_far_first);

    let mut r2 = SoftwareSceneRenderer::new(128, 128);
    r2.render_scene(&scene_near_first);

    // Center pixel (64, 64) lies inside BOTH triangles: near red MUST win over far blue in BOTH orders!
    let center = (64 * 128 + 64) * 4;
    for rgba in [r1.rgba_bytes(), r2.rgba_bytes()] {
        let (r, g, b, a) = (rgba[center], rgba[center + 1], rgba[center + 2], rgba[center + 3]);
        assert!(
            r > 150 && r > b + 80 && a == 255,
            "expected near red triangle to occlude far blue at center, got ({r},{g},{b},{a})"
        );
        // Outer pixel (64, 114) lies ONLY in far blue triangle: blue MUST be visible!
        let outer = (114 * 128 + 64) * 4;
        let (or, og, ob) = (rgba[outer], rgba[outer + 1], rgba[outer + 2]);
        assert!(
            ob > 140 && ob > or + 60,
            "expected far blue triangle outside near triangle, got ({or},{og},{ob})"
        );
    }
    assert_eq!(
        r1.frame_sha384_hex(),
        r2.frame_sha384_hex(),
        "Z-buffer output must be bit-identical regardless of draw order"
    );
}

#[test]
fn software2d_scene_determinism_modes_camera_hud_resize_and_dos_clipping() {
    let mut demo_a = DemoSceneState::new("Software2d");
    demo_a.advance(1.0 / 60.0);
    let frame_torus_lit = demo_a.build_frame(200, 150);

    let mut demo_b = DemoSceneState::new("Software2d");
    demo_b.advance(1.0 / 60.0);
    let frame_torus_lit_2 = demo_b.build_frame(200, 150);

    let mut sw1 = SoftwareSceneRenderer::new(200, 150);
    sw1.render_scene(&frame_torus_lit);
    let h_torus_lit = sw1.frame_sha384_hex();

    let mut sw2 = SoftwareSceneRenderer::new(200, 150);
    sw2.render_scene(&frame_torus_lit_2);
    assert_eq!(h_torus_lit, sw2.frame_sha384_hex(), "must be deterministic");

    // HUD top-left panel at (14, 14) must differ from clear background `#101b24` (16, 27, 36).
    let hud_px = (14 * 200 + 14) * 4;
    let rgba = sw1.rgba_bytes();
    assert_ne!(
        &rgba[hud_px..hud_px + 3],
        &[16u8, 27, 36],
        "expected HUD accent stripe/card at (14,14)"
    );

    // Switching material mode -> distinct frame hash
    demo_a.cycle_material();
    let frame_normals = demo_a.build_frame(200, 150);
    sw1.render_scene(&frame_normals);
    let h_normals = sw1.frame_sha384_hex();
    assert_ne!(h_normals, h_torus_lit);

    demo_a.cycle_material();
    let frame_wire = demo_a.build_frame(200, 150);
    sw1.render_scene(&frame_wire);
    let h_wire = sw1.frame_sha384_hex();
    assert_ne!(h_wire, h_normals);

    // Switching mesh (Torus -> Cube) -> distinct frame hash
    demo_a.toggle_mesh();
    let frame_cube = demo_a.build_frame(200, 150);
    sw1.render_scene(&frame_cube);
    let h_cube = sw1.frame_sha384_hex();
    assert_ne!(h_cube, h_wire);

    // Camera orbit -> distinct frame hash; pause freezes spin_angle
    demo_a.orbit_delta(45.0, -20.0);
    let frame_orbited = demo_a.build_frame(200, 150);
    sw1.render_scene(&frame_orbited);
    assert_ne!(sw1.frame_sha384_hex(), h_cube);

    let spin_before = demo_a.spin_angle;
    demo_a.toggle_pause();
    demo_a.advance(0.05);
    assert_eq!(demo_a.spin_angle, spin_before);

    // PPM export header & exact payload size
    let ppm = sw1.encode_ppm();
    let prefix = b"P6\n200 150\n255\n";
    assert!(ppm.starts_with(prefix));
    assert_eq!(ppm.len(), prefix.len() + 200 * 150 * 3);

    // Resize updates dimensions and framebuffer length cleanly
    sw1.resize(160, 120);
    assert_eq!(sw1.size(), (160, 120));
    assert_eq!(sw1.rgba_bytes().len(), 160 * 120 * 4);

    // DoS / bounds hardening: giant coordinates in DrawRect & DrawLine clip instantaneously without panic!
    let mut hostile = PixelSceneBuilder::new(9, 160, 120, rgb24_to_rgba_f32(0x297268));
    hostile
        .draw_rect(-1e9, -1e9, 2e9, 2e9, [0.2, 0.3, 0.4, 0.5])
        .draw_line(-1e12, -1e12, 1e12, 1e12, [1.0, 1.0, 1.0, 1.0])
        .draw_line(1e12, -1e12, -1e12, 1e12, [0.9, 0.8, 0.2, 1.0]);
    let hostile_frame = hostile.finish();
    assert!(hostile_frame.validate().is_ok());
    sw1.render_scene(&hostile_frame);
}

#[test]
fn headless_wgpu_offscreen_render_and_software2d_similarity() {
    let mut gpu = match WgpuOffscreenRenderer::new(160, 120) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("skipping headless wgpu offscreen test (no adapter available): {err}");
            return;
        }
    };

    // 1. Render identical 3D Torus + HUD frame on both GPU (`wgpu`) and CPU (`Software2d`).
    let mut demo = DemoSceneState::new(gpu.backend_label());
    demo.advance(0.016);
    demo.advance(0.016);
    let frame = demo.build_frame(160, 120);

    let gpu_rgba = gpu
        .render_scene_rgba(&frame)
        .expect("wgpu offscreen render_scene_rgba");
    assert_eq!(gpu_rgba.len(), 160 * 120 * 4);

    let mut sw = SoftwareSceneRenderer::new(160, 120);
    sw.render_scene(&frame);
    let sw_rgba = sw.rgba_bytes();
    assert_eq!(sw_rgba.len(), gpu_rgba.len());

    // Top-right corner (158, 2) must match the clear color `#101b24` (16, 27, 36) within +/- 2.
    let corner = (2 * 160 + 158) * 4;
    for (c, expected) in [16i32, 27, 36].into_iter().enumerate() {
        let diff = (gpu_rgba[corner + c] as i32 - expected).abs();
        assert!(
            diff <= 2,
            "wgpu clear pixel channel {c} mismatch: got {} expected {expected}",
            gpu_rgba[corner + c]
        );
    }

    // Verify rendered geometry is present (many pixels differ from clear color).
    let non_bg = gpu_rgba
        .chunks_exact(4)
        .filter(|px| {
            (px[0] as i32 - 16).abs() > 8
                || (px[1] as i32 - 27).abs() > 8
                || (px[2] as i32 - 36).abs() > 8
        })
        .count();
    assert!(
        non_bg > 1500,
        "expected substantial 3D torus + HUD coverage in wgpu readback, got only {non_bg} pixels"
    );

    // Compute mean absolute channel difference between GPU and CPU rasterizer across all pixels.
    let mut total_abs_diff = 0u64;
    for (g, s) in gpu_rgba.chunks_exact(4).zip(sw_rgba.chunks_exact(4)) {
        total_abs_diff += (g[0] as i32 - s[0] as i32).unsigned_abs() as u64;
        total_abs_diff += (g[1] as i32 - s[1] as i32).unsigned_abs() as u64;
        total_abs_diff += (g[2] as i32 - s[2] as i32).unsigned_abs() as u64;
    }
    let mad = (total_abs_diff as f64) / ((160 * 120 * 3) as f64);
    assert!(
        mad < 12.0,
        "wgpu and Software2d diverged unexpectedly (MAD={mad:.2} / 255)"
    );

    // 2. Depth occlusion test on real wgpu offscreen target (near red over far blue).
    gpu.resize(128, 128).expect("wgpu offscreen resize");
    let occ_rgba = gpu
        .render_scene_rgba(&build_depth_occlusion_scene(false))
        .expect("wgpu depth occlusion render");
    let center = (64 * 128 + 64) * 4;
    assert!(
        occ_rgba[center] > 150 && occ_rgba[center] > occ_rgba[center + 2] + 80,
        "wgpu depth buffer failed to occlude far blue behind near red: {:?}",
        &occ_rgba[center..center + 4]
    );
}

#[derive(Default)]
struct SceneMockKernel {
    displays: Vec<(u32, DisplayEvent)>,
    fail_next_display_eagain: u32,
}

impl KernelGuiBridge for SceneMockKernel {
    fn inject_input(&mut self, _event: InputEvent) -> Result<(), Errno> {
        Ok(())
    }
    fn inject_display(&mut self, pid: u32, event: DisplayEvent) -> Result<(), Errno> {
        if self.fail_next_display_eagain > 0 {
            self.fail_next_display_eagain -= 1;
            return Err(Errno::EAGAIN);
        }
        self.displays.push((pid, event));
        Ok(())
    }
    fn read_pinned_asset(&mut self, _: u64, _: SurfaceId, _: u64, _: u32) -> Result<Vec<u8>, Errno> {
        Err(Errno::ENOENT)
    }
    fn launch_builtin_app(&mut self, _: Vec<String>) -> Result<u32, Errno> {
        Ok(1)
    }
}

#[derive(Default)]
struct SceneMockBackend {
    next_handle: u64,
    presented_frames: Vec<(PixelSurfaceHandle, u32)>,
    resizes: Vec<(PixelSurfaceHandle, u32, u32)>,
    desktop_scripts: Vec<String>,
    fail_next_scene_with_loss: bool,
    fail_next_scene_occluded: bool,
}

impl WindowHostBackend for SceneMockBackend {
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
        _: SurfaceId,
        _: &str,
        _: Rect,
        _: PreparedDocumentBundle,
        _: WindowingMode,
    ) -> Result<PixelSurfaceHandle, String> {
        self.next_handle += 1;
        Ok(PixelSurfaceHandle(self.next_handle))
    }
    fn eval_document_script(&mut self, _: PixelSurfaceHandle, _: &str) {}
    fn recreate_pixel_surface(
        &mut self,
        _: PixelSurfaceHandle,
        requested: PixelBackend,
        w: u32,
        h: u32,
    ) -> Result<(PixelBackend, u32, u32), String> {
        Ok((requested, w.max(1), h.max(1)))
    }
    fn paint_pixel(&mut self, _: PixelSurfaceHandle, _: u32) -> Result<(), PixelPresentError> {
        Ok(())
    }
    fn present_pixel_scene(
        &mut self,
        handle: PixelSurfaceHandle,
        scene: &PixelSceneFrame,
    ) -> Result<(), PixelPresentError> {
        if self.fail_next_scene_with_loss {
            self.fail_next_scene_with_loss = false;
            return Err(PixelPresentError::DeviceLost("simulated vulkan loss".into()));
        }
        if self.fail_next_scene_occluded {
            self.fail_next_scene_occluded = false;
            return Err(PixelPresentError::Occluded);
        }
        self.presented_frames.push((handle, scene.frame_id));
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
    fn set_window_chrome(&mut self, _: PixelSurfaceHandle, _: &WindowChromeSpec) {}
    fn set_window_geometry(&mut self, _: PixelSurfaceHandle, _: Rect, _: WindowState) {}
    fn focus_window(&mut self, _: PixelSurfaceHandle) {}
    fn destroy_surface(&mut self, _: PixelSurfaceHandle, _: WindowingMode) {}
    fn eval_desktop_shell_script(&mut self, script: &str) {
        self.desktop_scripts.push(script.to_string());
    }
}

fn sample_scene(frame_id: u32, w: u32, h: u32) -> PixelSceneFrame {
    let mut b = PixelSceneBuilder::new(frame_id, w, h, rgb24_to_rgba_f32(0x297268));
    b.set_camera(orbit_view_proj(w, h, 0.5, 0.3, 3.5), [0.5, 0.8, 0.6])
        .set_transform(mat4_identity())
        .draw_mesh(PixelMeshId::Cube, PixelMaterialMode::Lit, 0.0);
    b.finish()
}

#[test]
fn window_manager_enforces_generation_pinned_resize_in_flight_cap_and_device_loss_recovery() {
    let vp = Rect {
        x: 0,
        y: 0,
        width: 800,
        height: 600,
    };
    let mut wm = NativeWindowManager::new(
        WindowingMode::Rootless,
        PreferredPixelBackend::Auto,
        vp,
        true,
        SceneMockBackend::default(),
        SceneMockKernel::default(),
    );

    wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
        surface_id: 50,
        owner_pid: 7,
        role: SurfaceRole::Window,
        rect: Rect {
            x: 10,
            y: 10,
            width: 320,
            height: 240,
        },
        document: None,
        app_id: None,
        generation: 1,
    }));
    let handle = wm.surface(50).unwrap().handle.unwrap();
    wm.kernel.displays.clear();

    // 1. Stale generation Resize and forged PID SubmitScene MUST be ignored!
    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Resize {
        surface_id: 50,
        owner_pid: 7,
        generation: 2,
        width: 999,
        height: 999,
    }));
    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::SubmitScene {
        surface_id: 50,
        owner_pid: 99,
        generation: 1,
        frame_id: 1,
        frame: sample_scene(1, 320, 240),
    }));
    assert!(wm.backend.resizes.is_empty());
    assert!(wm.backend.presented_frames.is_empty());

    // 2. Valid generation Resize + SubmitScene succeed and emit FramePresented!
    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::Resize {
        surface_id: 50,
        owner_pid: 7,
        generation: 1,
        width: 400,
        height: 300,
    }));
    assert_eq!(wm.backend.resizes, vec![(handle, 400, 300)]);

    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::SubmitScene {
        surface_id: 50,
        owner_pid: 7,
        generation: 1,
        frame_id: 10,
        frame: sample_scene(10, 400, 300),
    }));
    assert_eq!(wm.backend.presented_frames, vec![(handle, 10)]);
    assert_eq!(
        wm.kernel.displays.last(),
        Some(&(
            7,
            DisplayEvent::FramePresented {
                surface_id: 50,
                generation: 1,
                frame_id: 10,
            }
        ))
    );

    // 3. Max 2 frames in flight coalescing: enqueue 3 frames -> frame 1 dropped on enqueue,
    //    frame 2 dropped as superseded on present, frame 3 presented!
    wm.kernel.displays.clear();
    assert!(wm.queue_pixel_scene_for_present(50, 7, 1, sample_scene(11, 400, 300)));
    assert!(wm.queue_pixel_scene_for_present(50, 7, 1, sample_scene(12, 400, 300)));
    assert!(wm.queue_pixel_scene_for_present(50, 7, 1, sample_scene(13, 400, 300)));
    wm.present_pending_pixel_scenes(50);
    assert_eq!(
        wm.kernel.displays,
        vec![
            (
                7,
                DisplayEvent::FrameDropped {
                    surface_id: 50,
                    generation: 1,
                    frame_id: 11,
                    reason: "superseded".into(),
                }
            ),
            (
                7,
                DisplayEvent::FrameDropped {
                    surface_id: 50,
                    generation: 1,
                    frame_id: 12,
                    reason: "superseded".into(),
                }
            ),
            (
                7,
                DisplayEvent::FramePresented {
                    surface_id: 50,
                    generation: 1,
                    frame_id: 13,
                }
            ),
        ]
    );

    // 4. DeviceLost during SubmitScene emits FrameDropped + SurfaceDeviceLost(Software2d)
    //    and drops cached scene; RecreatePixelCanvas gen 2 recovers cleanly!
    wm.kernel.displays.clear();
    wm.backend.fail_next_scene_with_loss = true;
    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::SubmitScene {
        surface_id: 50,
        owner_pid: 7,
        generation: 1,
        frame_id: 14,
        frame: sample_scene(14, 400, 300),
    }));
    assert!(wm.surface(50).unwrap().lost);
    assert!(wm.surface(50).unwrap().last_scene.is_none());
    assert!(matches!(
        wm.kernel.displays.as_slice(),
        [
            (7, DisplayEvent::FrameDropped { frame_id: 14, .. }),
            (
                7,
                DisplayEvent::SurfaceDeviceLost {
                    generation: 1,
                    fallback: PixelBackend::Software2d,
                    ..
                }
            )
        ]
    ));

    wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::RecreatePixelCanvas {
        surface_id: 50,
        generation: 2,
        width: 400,
        height: 300,
        backend: PixelBackend::Software2d,
    }));
    assert!(!wm.surface(50).unwrap().lost);
    assert_eq!(wm.surface(50).unwrap().generation, 2);

    // Frame on recovered generation 2 succeeds; occluded frame emits FrameDropped("occluded")
    // (never FramePresented), and transient EAGAIN on inject_display retries cleanly!
    wm.kernel.displays.clear();
    wm.backend.fail_next_scene_occluded = true;
    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::SubmitScene {
        surface_id: 50,
        owner_pid: 7,
        generation: 2,
        frame_id: 15,
        frame: sample_scene(15, 400, 300),
    }));
    assert_eq!(
        wm.kernel.displays,
        vec![(
            7,
            DisplayEvent::FrameDropped {
                surface_id: 50,
                generation: 2,
                frame_id: 15,
                reason: "occluded".into(),
            }
        )]
    );

    wm.kernel.displays.clear();
    wm.kernel.fail_next_display_eagain = 1;
    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::SubmitScene {
        surface_id: 50,
        owner_pid: 7,
        generation: 2,
        frame_id: 16,
        frame: sample_scene(16, 400, 300),
    }));
    assert!(wm.kernel.displays.is_empty(), "buffered on transient EAGAIN");
    wm.flush_pending_display_events();
    assert_eq!(
        wm.kernel.displays,
        vec![(
            7,
            DisplayEvent::FramePresented {
                surface_id: 50,
                generation: 2,
                frame_id: 16,
            }
        )]
    );
}

#[test]
fn desktop_mode_pixel_scene_renders_bounded_offscreen_rgba_without_swapchain() {
    let vp = Rect {
        x: 0,
        y: 0,
        width: 1280,
        height: 800,
    };
    let mut wm = NativeWindowManager::new(
        WindowingMode::Desktop,
        PreferredPixelBackend::Auto,
        vp,
        true,
        SceneMockBackend::default(),
        SceneMockKernel::default(),
    );
    wm.attach_desktop_shell("tok".into(), "__dispatch".into());
    wm.on_desktop_shell_ipc(
        r#"{"token":"tok","payload":{"type":"shell_ready","desktop_width":1280,"desktop_height":800}}"#,
    );

    wm.handle_kernel_event(NativeGuiEvent::Display(DisplayCmd::Map {
        surface_id: 77,
        owner_pid: 9,
        role: SurfaceRole::Window,
        rect: Rect {
            x: 40,
            y: 40,
            width: 160,
            height: 120,
        },
        document: None,
        app_id: None,
        generation: 1,
    }));
    wm.backend.desktop_scripts.clear();
    wm.kernel.displays.clear();

    wm.handle_kernel_event(NativeGuiEvent::Pixel(NativePixelCmd::SubmitScene {
        surface_id: 77,
        owner_pid: 9,
        generation: 1,
        frame_id: 3,
        frame: sample_scene(3, 160, 120),
    }));

    assert!(
        wm.backend
            .desktop_scripts
            .iter()
            .any(|s| s.contains("present-pixel-rgba") && s.contains("pixels_b64")),
        "expected Desktop Mode shell to receive present-pixel-rgba RGBA composite"
    );
    assert_eq!(
        wm.kernel.displays,
        vec![(
            9,
            DisplayEvent::FramePresented {
                surface_id: 77,
                generation: 1,
                frame_id: 3,
            }
        )]
    );
    assert!(
        wm.backend.presented_frames.is_empty(),
        "Desktop Mode must not open conflicting rootless swapchains"
    );
}

#[cfg(feature = "winit-demo")]
#[test]
fn os_shader_demo_headless_cli_and_ppm_rgba_output() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_os-shader-demo");

    let help = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run os-shader-demo --help");
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--headless-frames"));
    assert!(help_text.contains("--out-ppm"));

    let base = std::env::temp_dir().join(format!(
        "os-shader-demo-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let ppm_path = base.with_extension("ppm");
    let rgba_path = base.with_extension("rgba");

    let sw_run = Command::new(bin)
        .args([
            "--headless-frames",
            "2",
            "--size",
            "160x120",
            "--backend",
            "software",
            "--mesh",
            "torus",
            "--mode",
            "lit",
            "--out-ppm",
        ])
        .arg(&ppm_path)
        .arg("--out-rgba")
        .arg(&rgba_path)
        .output()
        .expect("run os-shader-demo headless software");
    assert!(
        sw_run.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&sw_run.stderr)
    );
    let stdout = String::from_utf8_lossy(&sw_run.stdout);
    assert!(stdout.contains("os-shader-demo headless ok:"));
    assert!(stdout.contains("backend=Software2d"));

    let ppm_bytes = std::fs::read(&ppm_path).expect("read PPM output");
    let ppm_header = b"P6\n160 120\n255\n";
    assert!(ppm_bytes.starts_with(ppm_header));
    assert_eq!(ppm_bytes.len(), ppm_header.len() + 160 * 120 * 3);

    let rgba_bytes = std::fs::read(&rgba_path).expect("read RGBA output");
    assert_eq!(rgba_bytes.len(), 160 * 120 * 4);

    let _ = std::fs::remove_file(&ppm_path);
    let _ = std::fs::remove_file(&rgba_path);

    let auto_run = Command::new(bin)
        .args(["--headless-frames", "2", "--size", "160x120", "--backend", "auto"])
        .output()
        .expect("run os-shader-demo headless auto");
    assert!(
        auto_run.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&auto_run.stderr)
    );
    assert!(String::from_utf8_lossy(&auto_run.stdout).contains("os-shader-demo headless ok:"));

    // High-resolution 2560x1440 (>2048px WebGL2 downlevel default) MUST NOT panic!
    let hires_run = Command::new(bin)
        .args(["--headless-frames", "1", "--size", "2560x1440", "--backend", "auto"])
        .output()
        .expect("run os-shader-demo headless 2560x1440");
    assert!(
        hires_run.status.success(),
        "2560x1440 headless auto failed: stderr={}",
        String::from_utf8_lossy(&hires_run.stderr)
    );
    assert!(String::from_utf8_lossy(&hires_run.stdout).contains("os-shader-demo headless ok:"));
}
