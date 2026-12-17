//! Native `SurfaceKind::Pixel` renderers: `wgpu` (Vulkan/GLES) with automatic CPU
//! `Software2d` (`softbuffer`) fallback and device-loss detection (#148 Phase 2).
//!
//! Visual output matches `web/gui/pixel-surface.js`:
//! - `WebGpu` (`wgpu`): clears the swapchain texture to the requested `0xRRGGBB` color;
//! - `Software2d` (`softbuffer`): renders the geometric color study (`0xRRGGBB` background,
//!   `#e3bd72` circle at `(0.47w, 0.46h)` radius `0.27*min(w,h)`, `#284940` bar at
//!   `(0.24w, 0.62h, 0.52w, 0.10h)`).

use os_gui_proto::PixelBackend;
use std::num::NonZeroU32;
use std::sync::Arc;
use tao::window::Window;

/// Errors returned while creating, resizing, or presenting a native pixel surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PixelPresentError {
    /// GPU device or swapchain was lost; caller should report
    /// `DisplayEvent::SurfaceDeviceLost { fallback: PixelBackend::Software2d }`.
    DeviceLost(String),
    /// Transient or fatal presentation failure that does not represent GPU device loss.
    PresentFailed(String),
}

/// Pure CPU rasterizer matching `web/gui/pixel-surface.js` (`Software2d` geometric color study).
/// Writes `0x00RRGGBB` pixels (the format expected by `softbuffer`) into `buf`.
pub fn rasterize_software2d_frame(buf: &mut [u32], width: u32, height: u32, color: u32) {
    let w = width as usize;
    let h = height as usize;
    let expected = w.saturating_mul(h);
    if w == 0 || h == 0 || buf.len() < expected {
        return;
    }

    let bg = color & 0x00ff_ffff;
    buf[..expected].fill(bg);

    let wf = width as f64;
    let hf = height as f64;

    // 1. Warm gold circle `#e3bd72` centered at `(0.47w, 0.46h)` with radius `0.27 * min(w, h)`.
    const CIRCLE_COLOR: u32 = 0x00e3_bd72;
    let cx = wf * 0.47;
    let cy = hf * 0.46;
    let r = wf.min(hf) * 0.27;
    let r2 = r * r;
    let min_x = ((cx - r).floor().max(0.0) as usize).min(w);
    let max_x = ((cx + r).ceil().max(0.0) as usize).min(w);
    let min_y = ((cy - r).floor().max(0.0) as usize).min(h);
    let max_y = ((cy + r).ceil().max(0.0) as usize).min(h);

    for y in min_y..max_y {
        let dy = (y as f64 + 0.5) - cy;
        let dy2 = dy * dy;
        let row = y * w;
        for x in min_x..max_x {
            let dx = (x as f64 + 0.5) - cx;
            if dx * dx + dy2 <= r2 {
                buf[row + x] = CIRCLE_COLOR;
            }
        }
    }

    // 2. Deep teal horizontal bar `#284940` at `(0.24w, 0.62h, 0.52w, 0.10h)`.
    const BAR_COLOR: u32 = 0x0028_4940;
    let bx0 = ((wf * 0.24).floor().max(0.0) as usize).min(w);
    let bx1 = ((wf * (0.24 + 0.52)).ceil().max(0.0) as usize).min(w);
    let by0 = ((hf * 0.62).floor().max(0.0) as usize).min(h);
    let by1 = ((hf * (0.62 + 0.10)).ceil().max(0.0) as usize).min(h);

    for y in by0..by1 {
        let row = y * w;
        buf[row + bx0..row + bx1].fill(BAR_COLOR);
    }
}

/// Native GPU (`wgpu` Vulkan/GLES) pixel surface bound to a `tao::window::Window`.
pub struct WgpuPixelSurface {
    surface: wgpu::Surface<'static>,
    device: wgpu::Device,
    queue: wgpu::Queue,
    config: wgpu::SurfaceConfiguration,
    last_color: Option<u32>,
}

impl WgpuPixelSurface {
    pub fn new(window: Arc<Window>, width: u32, height: u32) -> Result<Self, String> {
        let width = width.max(1);
        let height = height.max(1);
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
        let surface = instance
            .create_surface(window)
            .map_err(|e| format!("wgpu create_surface: {e}"))?;

        let (adapter, device, queue) = poll_wgpu_init(&instance, &surface)?;
        let caps = surface.get_capabilities(&adapter);
        let format = caps
            .formats
            .iter()
            .copied()
            .find(|f| {
                matches!(
                    f,
                    wgpu::TextureFormat::Bgra8UnormSrgb | wgpu::TextureFormat::Rgba8UnormSrgb
                )
            })
            .or_else(|| caps.formats.first().copied())
            .ok_or_else(|| "wgpu surface reports no supported texture formats".to_string())?;
        let present_mode = if caps.present_modes.contains(&wgpu::PresentMode::Fifo) {
            wgpu::PresentMode::Fifo
        } else {
            caps.present_modes
                .first()
                .copied()
                .unwrap_or(wgpu::PresentMode::Fifo)
        };
        let alpha_mode = caps
            .alpha_modes
            .first()
            .copied()
            .unwrap_or(wgpu::CompositeAlphaMode::Opaque);

        let config = wgpu::SurfaceConfiguration {
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            format,
            color_space: wgpu::SurfaceColorSpace::Auto,
            width,
            height,
            present_mode,
            alpha_mode,
            view_formats: Vec::new(),
            desired_maximum_frame_latency: 2,
        };
        surface.configure(&device, &config);

        Ok(Self {
            surface,
            device,
            queue,
            config,
            last_color: None,
        })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.config.width, self.config.height)
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), PixelPresentError> {
        let width = width.max(1);
        let height = height.max(1);
        if self.config.width == width && self.config.height == height {
            return Ok(());
        }
        self.config.width = width;
        self.config.height = height;
        self.surface.configure(&self.device, &self.config);
        if let Some(color) = self.last_color {
            self.paint(color)?;
        }
        Ok(())
    }

    pub fn paint(&mut self, color: u32) -> Result<(), PixelPresentError> {
        self.last_color = Some(color);
        let frame = match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(tex)
            | wgpu::CurrentSurfaceTexture::Suboptimal(tex) => tex,
            wgpu::CurrentSurfaceTexture::Outdated => {
                self.surface.configure(&self.device, &self.config);
                match self.surface.get_current_texture() {
                    wgpu::CurrentSurfaceTexture::Success(tex)
                    | wgpu::CurrentSurfaceTexture::Suboptimal(tex) => tex,
                    other => {
                        return Err(PixelPresentError::DeviceLost(format!(
                            "wgpu surface outdated after reconfigure: {other:?}"
                        )));
                    }
                }
            }
            wgpu::CurrentSurfaceTexture::Lost => {
                return Err(PixelPresentError::DeviceLost(
                    "wgpu swapchain lost".to_string(),
                ));
            }
            wgpu::CurrentSurfaceTexture::Timeout => {
                return Err(PixelPresentError::PresentFailed(
                    "wgpu acquire timeout".to_string(),
                ));
            }
            wgpu::CurrentSurfaceTexture::Occluded => return Ok(()),
            wgpu::CurrentSurfaceTexture::Validation => {
                return Err(PixelPresentError::DeviceLost(
                    "wgpu validation error acquiring surface".to_string(),
                ));
            }
        };

        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        let r = ((color >> 16) & 0xff) as f64 / 255.0;
        let g = ((color >> 8) & 0xff) as f64 / 255.0;
        let b = (color & 0xff) as f64 / 255.0;

        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("os-native-gui-pixel-clear"),
            });
        {
            let _pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("os-native-gui-pixel-pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: &view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(wgpu::Color { r, g, b, a: 1.0 }),
                        store: wgpu::StoreOp::Store,
                    },
                    depth_slice: None,
                })],
                depth_stencil_attachment: None,
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
        }
        self.queue.submit(Some(encoder.finish()));
        self.queue.present(frame);
        Ok(())
    }
}

fn poll_wgpu_init(
    instance: &wgpu::Instance,
    surface: &wgpu::Surface<'static>,
) -> Result<(wgpu::Adapter, wgpu::Device, wgpu::Queue), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| format!("wgpu init runtime: {e}"))?;
    rt.block_on(async {
        let adapter = instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::default(),
                compatible_surface: Some(surface),
                force_fallback_adapter: false,
                ..Default::default()
            })
            .await
            .map_err(|e| format!("wgpu request_adapter: {e}"))?;
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("os-native-gui-pixel-device"),
                required_features: wgpu::Features::empty(),
                required_limits: wgpu::Limits::downlevel_webgl2_defaults(),
                memory_hints: wgpu::MemoryHints::MemoryUsage,
                experimental_features: wgpu::ExperimentalFeatures::disabled(),
                trace: wgpu::Trace::Off,
                ..Default::default()
            })
            .await
            .map_err(|e| format!("wgpu request_device: {e}"))?;
        Ok((adapter, device, queue))
    })
}

/// CPU `Software2d` pixel surface backed by `softbuffer` (Wayland/X11 shm, zero GPU required).
pub struct Software2dPixelSurface {
    _context: softbuffer::Context<Arc<Window>>,
    surface: softbuffer::Surface<Arc<Window>, Arc<Window>>,
    width: u32,
    height: u32,
    last_color: Option<u32>,
}

impl Software2dPixelSurface {
    pub fn new(window: Arc<Window>, width: u32, height: u32) -> Result<Self, String> {
        let width = width.max(1);
        let height = height.max(1);
        let context = softbuffer::Context::new(Arc::clone(&window))
            .map_err(|e| format!("softbuffer Context::new: {e}"))?;
        let mut surface = softbuffer::Surface::new(&context, window)
            .map_err(|e| format!("softbuffer Surface::new: {e}"))?;
        surface
            .resize(
                NonZeroU32::new(width).unwrap(),
                NonZeroU32::new(height).unwrap(),
            )
            .map_err(|e| format!("softbuffer resize: {e}"))?;
        Ok(Self {
            _context: context,
            surface,
            width,
            height,
            last_color: None,
        })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), PixelPresentError> {
        let width = width.max(1);
        let height = height.max(1);
        if self.width == width && self.height == height {
            return Ok(());
        }
        self.surface
            .resize(
                NonZeroU32::new(width).unwrap(),
                NonZeroU32::new(height).unwrap(),
            )
            .map_err(|e| PixelPresentError::PresentFailed(format!("softbuffer resize: {e}")))?;
        self.width = width;
        self.height = height;
        if let Some(color) = self.last_color {
            self.paint(color)?;
        }
        Ok(())
    }

    pub fn paint(&mut self, color: u32) -> Result<(), PixelPresentError> {
        self.last_color = Some(color);
        let mut buffer = self.surface.buffer_mut().map_err(|e| {
            PixelPresentError::PresentFailed(format!("softbuffer buffer_mut: {e}"))
        })?;
        rasterize_software2d_frame(&mut buffer, self.width, self.height, color);
        buffer
            .present()
            .map_err(|e| PixelPresentError::PresentFailed(format!("softbuffer present: {e}")))?;
        Ok(())
    }
}

/// Active native pixel renderer supporting `WebGpu` (`wgpu`) and `Software2d` (`softbuffer`).
pub enum NativePixelSurface {
    WebGpu(WgpuPixelSurface),
    Software2d(Software2dPixelSurface),
}

impl NativePixelSurface {
    /// Open a native pixel surface, trying `wgpu` when `requested == PixelBackend::WebGpu` and
    /// falling back to `Software2d` automatically if GPU init fails.
    pub fn open(
        window: Arc<Window>,
        requested: PixelBackend,
        width: u32,
        height: u32,
    ) -> Result<(Self, PixelBackend), String> {
        if requested == PixelBackend::WebGpu {
            match WgpuPixelSurface::new(Arc::clone(&window), width, height) {
                Ok(gpu) => return Ok((Self::WebGpu(gpu), PixelBackend::WebGpu)),
                Err(err) => {
                    eprintln!(
                        "os-native-gui: wgpu surface unavailable ({err}); falling back to Software2d"
                    );
                }
            }
        }
        let sw = Software2dPixelSurface::new(window, width, height)?;
        Ok((Self::Software2d(sw), PixelBackend::Software2d))
    }

    pub fn backend(&self) -> PixelBackend {
        match self {
            Self::WebGpu(_) => PixelBackend::WebGpu,
            Self::Software2d(_) => PixelBackend::Software2d,
        }
    }

    pub fn size(&self) -> (u32, u32) {
        match self {
            Self::WebGpu(g) => g.size(),
            Self::Software2d(s) => s.size(),
        }
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), PixelPresentError> {
        match self {
            Self::WebGpu(g) => g.resize(width, height),
            Self::Software2d(s) => s.resize(width, height),
        }
    }

    pub fn paint(&mut self, color: u32) -> Result<(), PixelPresentError> {
        match self {
            Self::WebGpu(g) => g.paint(color),
            Self::Software2d(s) => s.paint(color),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software2d_rasterizer_matches_geometric_color_study() {
        let (w, h) = (200u32, 160u32);
        let mut buf = vec![0u32; (w * h) as usize];
        rasterize_software2d_frame(&mut buf, w, h, 0x297268);

        // Top-left corner stays background `0x297268`.
        assert_eq!(buf[0], 0x0029_7268);
        // Circle center `(0.47w, 0.46h)` is `#e3bd72`.
        let cx = (w as f64 * 0.47) as usize;
        let cy = (h as f64 * 0.46) as usize;
        assert_eq!(buf[cy * w as usize + cx], 0x00e3_bd72);
        // Horizontal bar `(0.50w, 0.66h)` is `#284940`.
        let bx = (w as f64 * 0.50) as usize;
        let by = (h as f64 * 0.66) as usize;
        assert_eq!(buf[by * w as usize + bx], 0x0028_4940);
    }

    #[test]
    fn software2d_rasterizer_handles_zero_or_short_buffers_safely() {
        let mut empty = [];
        rasterize_software2d_frame(&mut empty, 0, 0, 0x112233);
        let mut short = [0u32; 4];
        rasterize_software2d_frame(&mut short, 10, 10, 0x112233);
        assert_eq!(short, [0u32; 4]);
    }
}
