//! Standalone native `winit` + `wgpu` 3D WGSL shader demo (`os-shader-demo`) with automatic
//! deterministic CPU `Software2d` (`softbuffer`) fallback and headless CI verification mode.
//!
//! Strictly native-only (gated behind optional feature `winit-demo` in `crates/os-native-gui`).

#[cfg(target_arch = "wasm32")]
compile_error!(
    "os-shader-demo is strictly native-only and MUST NEVER be compiled for wasm32 targets"
);

#[cfg(not(target_arch = "wasm32"))]
mod app {
    use os_gui_proto::{PixelBackend, PixelMaterialMode, PixelMeshId, sha384_hex};
    use os_native_gui::config::PreferredPixelBackend;
    use os_native_gui::pixel::PixelPresentError;
    use os_native_gui::renderer::{
        DemoSceneState, SoftwareSceneRenderer, WgpuOffscreenRenderer, WindowSceneRenderer,
    };
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use winit::application::ApplicationHandler;
    use winit::dpi::LogicalSize;
    use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
    use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
    use winit::keyboard::{Key, NamedKey};
    use winit::window::{Window, WindowAttributes, WindowId};

    #[derive(Clone, Debug)]
    pub struct DemoCliConfig {
        pub backend: PreferredPixelBackend,
        pub width: u32,
        pub height: u32,
        pub mesh: PixelMeshId,
        pub material: PixelMaterialMode,
        pub paused: bool,
        pub headless_frames: Option<u32>,
        pub out_ppm: Option<PathBuf>,
        pub out_rgba: Option<PathBuf>,
    }

    impl DemoCliConfig {
        pub fn usage() -> &'static str {
            "os-shader-demo — Native winit + wgpu 3D WGSL shader & HUD demo (with Software2d fallback)\n\n\
             USAGE:\n\
               os-shader-demo [OPTIONS]\n\n\
             OPTIONS:\n\
               --backend <auto|wgpu|software>  Renderer preference (default: auto)\n\
               --size <WxH>                    Initial viewport size (default: 960x640)\n\
               --mesh <torus|cube>             Initial 3D geometry (default: torus)\n\
               --mode <lit|normals|wireframe>  Initial shading mode (default: lit)\n\
               --paused                        Start with rotation paused\n\
               --headless-frames <N>           Render N deterministic frames headless (no display) & exit 0\n\
               --out-ppm <PATH>                Write final headless frame as binary P6 PPM\n\
               --out-rgba <PATH>               Write final headless frame as raw RGBA8 bytes\n\
               -h, --help                      Print this help message\n\n\
             INTERACTIVE CONTROLS:\n\
               Left-drag                       Orbit camera\n\
               Scroll wheel                    Zoom camera\n\
               Space                           Pause / resume rotation\n\
               1 / G                           Toggle geometry (Torus <-> Cube)\n\
               2 / M                           Cycle shading mode (Lit -> Normals -> Wireframe)\n\
               B / F                           Toggle live wgpu <-> Software2d backend\n\
               H                               Toggle 2D HUD overlay\n\
               R                               Reset camera\n\
               Esc / Q                         Quit cleanly\n"
        }

        pub fn parse(args: &[String]) -> Result<Option<Self>, String> {
            let mut backend = PreferredPixelBackend::Auto;
            let mut width = 960u32;
            let mut height = 640u32;
            let mut mesh = PixelMeshId::Torus;
            let mut material = PixelMaterialMode::Lit;
            let mut paused = false;
            let mut headless_frames = None;
            let mut out_ppm = None;
            let mut out_rgba = None;

            let next = |args: &[String], idx: &mut usize, flag: &str| -> Result<String, String> {
                *idx += 1;
                args.get(*idx)
                    .cloned()
                    .ok_or_else(|| format!("missing value for {flag}"))
            };

            let mut i = 0usize;
            while i < args.len() {
                match args[i].as_str() {
                    "-h" | "--help" | "help" => return Ok(None),
                    "--backend" => {
                        backend = PreferredPixelBackend::parse(&next(args, &mut i, "--backend")?)?;
                    }
                    "--size" => {
                        let raw = next(args, &mut i, "--size")?;
                        let (w_s, h_s) = raw
                            .split_once('x')
                            .or_else(|| raw.split_once('X'))
                            .ok_or_else(|| format!("invalid --size '{raw}' (expected WxH)"))?;
                        let w = w_s
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| format!("invalid width '{w_s}'"))?;
                        let h = h_s
                            .trim()
                            .parse::<u32>()
                            .map_err(|_| format!("invalid height '{h_s}'"))?;
                        if !(64..=4096).contains(&w) || !(64..=4096).contains(&h) {
                            return Err(format!(
                                "size {w}x{h} out of bounds (expected 64..=4096)"
                            ));
                        }
                        width = w;
                        height = h;
                    }
                    "--mesh" => {
                        let raw = next(args, &mut i, "--mesh")?;
                        mesh = match raw.to_ascii_lowercase().as_str() {
                            "torus" => PixelMeshId::Torus,
                            "cube" => PixelMeshId::Cube,
                            other => {
                                return Err(format!(
                                    "invalid --mesh '{other}' (expected torus|cube)"
                                ));
                            }
                        };
                    }
                    "--mode" => {
                        let raw = next(args, &mut i, "--mode")?;
                        material = match raw.to_ascii_lowercase().as_str() {
                            "lit" => PixelMaterialMode::Lit,
                            "normals" => PixelMaterialMode::Normals,
                            "wireframe" | "wire" => PixelMaterialMode::Wireframe,
                            other => {
                                return Err(format!(
                                    "invalid --mode '{other}' (expected lit|normals|wireframe)"
                                ));
                            }
                        };
                    }
                    "--paused" => paused = true,
                    "--headless-frames" => {
                        let raw = next(args, &mut i, "--headless-frames")?;
                        let n = raw
                            .parse::<u32>()
                            .map_err(|_| format!("invalid --headless-frames '{raw}'"))?;
                        if n == 0 || n > 10_000 {
                            return Err(format!(
                                "--headless-frames {n} out of range (expected 1..=10000)"
                            ));
                        }
                        headless_frames = Some(n);
                    }
                    "--out-ppm" => out_ppm = Some(PathBuf::from(next(args, &mut i, "--out-ppm")?)),
                    "--out-rgba" => {
                        out_rgba = Some(PathBuf::from(next(args, &mut i, "--out-rgba")?))
                    }
                    other => return Err(format!("unknown option '{other}'")),
                }
                i += 1;
            }

            Ok(Some(Self {
                backend,
                width,
                height,
                mesh,
                material,
                paused,
                headless_frames,
                out_ppm,
                out_rgba,
            }))
        }
    }

    pub fn run_headless(cfg: &DemoCliConfig, frames: u32) -> Result<(), String> {
        let mut scene = DemoSceneState::new("Software2d");
        scene.mesh = cfg.mesh;
        scene.material = cfg.material;
        scene.paused = cfg.paused;

        // Try offscreen wgpu unless software was explicitly requested; fall back deterministically
        // to Software2d when no Vulkan/GLES/lavapipe adapter is available.
        let mut gpu = if cfg.backend == PreferredPixelBackend::Software2d {
            None
        } else {
            match WgpuOffscreenRenderer::new(cfg.width, cfg.height) {
                Ok(r) => {
                    scene.set_backend_label(r.backend_label());
                    Some(r)
                }
                Err(err) => {
                    if cfg.backend == PreferredPixelBackend::WebGpu {
                        eprintln!(
                            "os-shader-demo: wgpu offscreen unavailable ({err}); falling back to Software2d"
                        );
                    }
                    None
                }
            }
        };

        let mut sw = SoftwareSceneRenderer::new(cfg.width, cfg.height);
        let mut final_rgba = Vec::new();
        let dt = 1.0_f32 / 60.0;

        for _ in 0..frames {
            scene.advance(dt);
            let frame = scene.build_frame(cfg.width, cfg.height);
            if let Some(gpu_renderer) = gpu.as_mut() {
                match gpu_renderer.render_scene_rgba(&frame) {
                    Ok(rgba) => {
                        final_rgba = rgba;
                    }
                    Err(err) => {
                        eprintln!(
                            "os-shader-demo: wgpu offscreen frame failed ({err}); falling back to Software2d"
                        );
                        gpu = None;
                        scene.set_backend_label("Software2d");
                        sw.render_scene(&frame);
                        final_rgba = sw.rgba_bytes().to_vec();
                    }
                }
            } else {
                sw.render_scene(&frame);
                final_rgba = sw.rgba_bytes().to_vec();
            }
        }

        if let Some(ppm_path) = &cfg.out_ppm {
            let header = format!("P6\n{} {}\n255\n", cfg.width, cfg.height);
            let mut ppm =
                Vec::with_capacity(header.len() + (cfg.width * cfg.height * 3) as usize);
            ppm.extend_from_slice(header.as_bytes());
            for px in final_rgba.chunks_exact(4) {
                ppm.push(px[0]);
                ppm.push(px[1]);
                ppm.push(px[2]);
            }
            std::fs::write(ppm_path, &ppm)
                .map_err(|e| format!("write PPM {}: {e}", ppm_path.display()))?;
        }
        if let Some(rgba_path) = &cfg.out_rgba {
            std::fs::write(rgba_path, &final_rgba)
                .map_err(|e| format!("write RGBA {}: {e}", rgba_path.display()))?;
        }

        let digest = sha384_hex(&final_rgba);
        println!(
            "os-shader-demo headless ok: backend={} size={}x{} frames={} mesh={} mode={} sha384={}",
            scene.backend_label,
            cfg.width,
            cfg.height,
            frames,
            scene.mesh.label(),
            scene.material.label(),
            &digest[..16]
        );
        Ok(())
    }

    struct ShaderDemoApp {
        cfg: DemoCliConfig,
        window: Option<Arc<Window>>,
        renderer: Option<WindowSceneRenderer<Window>>,
        scene: DemoSceneState,
        last_tick: Instant,
        dragging: bool,
        last_cursor: Option<(f64, f64)>,
        occluded: bool,
        gpu_recovery_attempted: bool,
    }

    impl ShaderDemoApp {
        fn new(cfg: DemoCliConfig) -> Self {
            let mut scene = DemoSceneState::new("Initializing");
            scene.mesh = cfg.mesh;
            scene.material = cfg.material;
            scene.paused = cfg.paused;
            Self {
                cfg,
                window: None,
                renderer: None,
                scene,
                last_tick: Instant::now(),
                dragging: false,
                last_cursor: None,
                occluded: false,
                gpu_recovery_attempted: false,
            }
        }

        fn update_title(&self) {
            if let Some(win) = &self.window {
                let state = if self.scene.paused { "PAUSED" } else { "LIVE" };
                win.set_title(&format!(
                    "OS Shader Demo [{}] {} / {} ({}) — 1:Mesh 2:Mode B:Backend Space:Pause Esc:Quit",
                    self.scene.backend_label,
                    self.scene.mesh.label(),
                    self.scene.material.label(),
                    state
                ));
            }
        }

        fn switch_backend(&mut self, requested: PixelBackend) -> bool {
            let Some(win) = self.window.as_ref().map(Arc::clone) else {
                return false;
            };
            let size = win.inner_size();
            if size.width == 0 || size.height == 0 {
                return self.renderer.is_some();
            }
            let prev = self.renderer.as_ref().map(|r| r.backend());
            // Drop old swapchain / softbuffer surface BEFORE creating the replacement on `win`.
            self.renderer = None;
            match WindowSceneRenderer::open(Arc::clone(&win), requested, size.width, size.height) {
                Ok((renderer, _actual)) => {
                    self.scene.set_backend_label(renderer.backend_label());
                    self.renderer = Some(renderer);
                    self.update_title();
                    true
                }
                Err(err) => {
                    eprintln!("os-shader-demo: failed to open {requested:?} backend: {err}");
                    let fallback = prev
                        .filter(|&p| p != requested)
                        .unwrap_or(PixelBackend::Software2d);
                    if fallback != requested
                        && let Ok((renderer, _actual)) =
                            WindowSceneRenderer::open(win, fallback, size.width, size.height)
                    {
                        eprintln!("os-shader-demo: restored {fallback:?} backend after switch failure");
                        self.scene.set_backend_label(renderer.backend_label());
                        self.renderer = Some(renderer);
                        self.update_title();
                        return true;
                    }
                    eprintln!("os-shader-demo: unable to recover any rendering backend; exiting");
                    false
                }
            }
        }

        fn handle_device_lost(&mut self, event_loop: &ActiveEventLoop, reason: &str) {
            eprintln!("os-shader-demo: GPU device/swapchain lost ({reason})");
            if !self.gpu_recovery_attempted {
                self.gpu_recovery_attempted = true;
                eprintln!("os-shader-demo: attempting one wgpu device recovery...");
                if self.switch_backend(PixelBackend::WebGpu) {
                    return;
                }
            }
            eprintln!("os-shader-demo: falling back to Software2d");
            if !self.switch_backend(PixelBackend::Software2d) {
                event_loop.exit();
            }
        }
    }

    impl ApplicationHandler for ShaderDemoApp {
        fn resumed(&mut self, event_loop: &ActiveEventLoop) {
            if self.window.is_some() {
                return;
            }
            let attrs = WindowAttributes::default()
                .with_title("OS Shader Demo (winit + wgpu)")
                .with_inner_size(LogicalSize::new(self.cfg.width, self.cfg.height));
            let win = match event_loop.create_window(attrs) {
                Ok(w) => Arc::new(w),
                Err(err) => {
                    eprintln!("os-shader-demo: failed to create window: {err}");
                    event_loop.exit();
                    return;
                }
            };
            let size = win.inner_size();
            let w = size.width.max(self.cfg.width).max(1);
            let h = size.height.max(self.cfg.height).max(1);
            let requested = self.cfg.backend.initial_request();
            match WindowSceneRenderer::open(Arc::clone(&win), requested, w, h) {
                Ok((renderer, _actual)) => {
                    self.scene.set_backend_label(renderer.backend_label());
                    self.renderer = Some(renderer);
                    self.window = Some(win);
                    self.last_tick = Instant::now();
                    self.update_title();
                }
                Err(err) => {
                    eprintln!("os-shader-demo: renderer initialization failed: {err}");
                    event_loop.exit();
                }
            }
        }

        fn window_event(
            &mut self,
            event_loop: &ActiveEventLoop,
            _window_id: WindowId,
            event: WindowEvent,
        ) {
            match event {
                WindowEvent::CloseRequested => event_loop.exit(),
                WindowEvent::Occluded(occluded) => {
                    self.occluded = occluded;
                }
                WindowEvent::Resized(size) => {
                    if size.width == 0 || size.height == 0 {
                        return;
                    }
                    if let Some(renderer) = self.renderer.as_mut()
                        && let Err(PixelPresentError::DeviceLost(reason)) =
                            renderer.resize(size.width, size.height)
                    {
                        self.handle_device_lost(event_loop, &reason);
                    }
                }
                WindowEvent::ScaleFactorChanged { .. } => {
                    if let Some(win) = &self.window {
                        let size = win.inner_size();
                        if size.width > 0
                            && size.height > 0
                            && let Some(renderer) = self.renderer.as_mut()
                            && let Err(PixelPresentError::DeviceLost(reason)) =
                                renderer.resize(size.width, size.height)
                        {
                            self.handle_device_lost(event_loop, &reason);
                        }
                    }
                }
                WindowEvent::MouseInput { state, button, .. } => {
                    if button == MouseButton::Left {
                        self.dragging = state == ElementState::Pressed;
                        if !self.dragging {
                            self.last_cursor = None;
                        }
                    }
                }
                WindowEvent::CursorMoved { position, .. } => {
                    let cur = (position.x, position.y);
                    if self.dragging
                        && let Some((px, py)) = self.last_cursor
                    {
                        self.scene.orbit_delta((cur.0 - px) as f32, (cur.1 - py) as f32);
                    }
                    self.last_cursor = Some(cur);
                }
                WindowEvent::MouseWheel { delta, .. } => {
                    let lines = match delta {
                        MouseScrollDelta::LineDelta(_, y) => y,
                        MouseScrollDelta::PixelDelta(pos) => (pos.y / 32.0) as f32,
                    };
                    self.scene.zoom_delta(lines);
                }
                WindowEvent::KeyboardInput { event, .. } => {
                    if event.state != ElementState::Pressed {
                        return;
                    }
                    match event.logical_key {
                        Key::Named(NamedKey::Escape) => event_loop.exit(),
                        Key::Named(NamedKey::Space) => {
                            self.scene.toggle_pause();
                            self.update_title();
                        }
                        Key::Character(ref s) => match s.to_ascii_lowercase().as_str() {
                            "q" => event_loop.exit(),
                            "1" | "g" => {
                                self.scene.toggle_mesh();
                                self.update_title();
                            }
                            "2" | "m" => {
                                self.scene.cycle_material();
                                self.update_title();
                            }
                            "b" | "f" => {
                                let next = match self.renderer.as_ref().map(|r| r.backend()) {
                                    Some(PixelBackend::WebGpu) => PixelBackend::Software2d,
                                    _ => PixelBackend::WebGpu,
                                };
                                if !self.switch_backend(next) {
                                    event_loop.exit();
                                }
                            }
                            "h" => {
                                self.scene.show_hud = !self.scene.show_hud;
                            }
                            "r" => {
                                self.scene.reset_camera();
                            }
                            _ => {}
                        },
                        _ => {}
                    }
                }
                WindowEvent::RedrawRequested => {
                    if self.occluded {
                        return;
                    }
                    let Some(win) = &self.window else {
                        return;
                    };
                    let size = win.inner_size();
                    if size.width == 0 || size.height == 0 {
                        return;
                    }
                    let now = Instant::now();
                    let dt = now.saturating_duration_since(self.last_tick).as_secs_f32();
                    self.last_tick = now;
                    self.scene.advance(dt);
                    let frame = self.scene.build_frame(size.width, size.height);
                    if let Some(renderer) = self.renderer.as_mut() {
                        match renderer.render_scene(&frame) {
                            Ok(()) | Err(PixelPresentError::Occluded) => {}
                            Err(PixelPresentError::DeviceLost(reason)) => {
                                self.handle_device_lost(event_loop, &reason);
                            }
                            Err(PixelPresentError::PresentFailed(err)) => {
                                eprintln!("os-shader-demo: frame present failed: {err}");
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
            if self.occluded {
                event_loop.set_control_flow(ControlFlow::Wait);
                return;
            }
            if let Some(win) = &self.window {
                win.request_redraw();
            }
            event_loop.set_control_flow(ControlFlow::WaitUntil(
                Instant::now() + Duration::from_millis(16),
            ));
        }
    }

    pub fn run(args: &[String]) -> Result<(), String> {
        let Some(cfg) = DemoCliConfig::parse(args)? else {
            print!("{}", DemoCliConfig::usage());
            return Ok(());
        };
        if let Some(frames) = cfg.headless_frames {
            return run_headless(&cfg, frames);
        }
        let event_loop = EventLoop::new().map_err(|e| {
            format!(
                "failed to open native Wayland/X11 event loop ({e}); run with --headless-frames <N> for headless rendering"
            )
        })?;
        let mut app = ShaderDemoApp::new(cfg);
        event_loop
            .run_app(&mut app)
            .map_err(|e| format!("winit event loop failed: {e}"))
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = app::run(&args) {
        eprintln!("os-shader-demo: {err}");
        std::process::exit(1);
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {}
