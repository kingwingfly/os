//! Window-agnostic shared 3D/2D scene renderer (`raw-window-handle` 0.6):
//! - [`gpu::WgpuWindowRenderer`]: native `wgpu 31` Vulkan/GLES swapchain + depth + WGSL pipelines
//! - [`gpu::WgpuOffscreenRenderer`]: headless offscreen `wgpu::Texture` + RGBA readback
//! - [`software::SoftwareSceneRenderer`]: deterministic CPU Z-buffer 3D + 2D HUD rasterizer
//! - [`WindowSceneRenderer`]: unified native window renderer supporting both `tao::window::Window`
//!   and `winit::window::Window` with automatic `Software2d` (`softbuffer`) fallback!

pub mod gpu;
pub mod scene;
pub mod software;

pub use gpu::{WgpuOffscreenRenderer, WgpuWindowRenderer};
pub use scene::{DemoSceneState, MeshVertex, ProceduralMesh, build_cube, build_torus};
pub use software::SoftwareSceneRenderer;

use crate::pixel::{PixelPresentError, rasterize_software2d_frame};
use os_gui_proto::{MAX_PIXEL_SCENE_DIM, PixelBackend, PixelSceneFrame};
use raw_window_handle::{HasDisplayHandle, HasWindowHandle};
use std::num::NonZeroU32;
use std::sync::Arc;

/// Generic CPU `Software2d` (`softbuffer`) window renderer compatible with both `tao` and `winit`.
pub struct SoftwareWindowRenderer<W>
where
    W: HasWindowHandle + HasDisplayHandle,
{
    _context: softbuffer::Context<Arc<W>>,
    surface: softbuffer::Surface<Arc<W>, Arc<W>>,
    rasterizer: SoftwareSceneRenderer,
    last_color: Option<u32>,
    last_scene: Option<PixelSceneFrame>,
}

impl<W> SoftwareWindowRenderer<W>
where
    W: HasWindowHandle + HasDisplayHandle,
{
    pub fn new(window: Arc<W>, width: u32, height: u32) -> Result<Self, String> {
        let width = width.clamp(1, MAX_PIXEL_SCENE_DIM);
        let height = height.clamp(1, MAX_PIXEL_SCENE_DIM);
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
            rasterizer: SoftwareSceneRenderer::new(width, height),
            last_color: None,
            last_scene: None,
        })
    }

    pub fn size(&self) -> (u32, u32) {
        self.rasterizer.size()
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), PixelPresentError> {
        if width == 0 || height == 0 {
            return Ok(());
        }
        let width = width.clamp(1, MAX_PIXEL_SCENE_DIM);
        let height = height.clamp(1, MAX_PIXEL_SCENE_DIM);
        if self.rasterizer.size() == (width, height) {
            return Ok(());
        }
        self.surface
            .resize(
                NonZeroU32::new(width).unwrap(),
                NonZeroU32::new(height).unwrap(),
            )
            .map_err(|e| PixelPresentError::PresentFailed(format!("softbuffer resize: {e}")))?;
        self.rasterizer.resize(width, height);
        if let Some(scene) = self.last_scene.clone() {
            self.render_scene(&scene)?;
        } else if let Some(color) = self.last_color {
            self.paint_solid(color)?;
        }
        Ok(())
    }

    pub fn paint_solid(&mut self, color: u32) -> Result<(), PixelPresentError> {
        self.last_color = Some(color);
        self.last_scene = None;
        let (w, h) = self.rasterizer.size();
        let mut buffer = self.surface.buffer_mut().map_err(|e| {
            PixelPresentError::PresentFailed(format!("softbuffer buffer_mut: {e}"))
        })?;
        rasterize_software2d_frame(&mut buffer, w, h, color);
        buffer
            .present()
            .map_err(|e| PixelPresentError::PresentFailed(format!("softbuffer present: {e}")))?;
        Ok(())
    }

    pub fn render_scene(&mut self, scene: &PixelSceneFrame) -> Result<(), PixelPresentError> {
        self.last_scene = Some(scene.clone());
        self.rasterizer.render_scene(scene);
        let mut buffer = self.surface.buffer_mut().map_err(|e| {
            PixelPresentError::PresentFailed(format!("softbuffer buffer_mut: {e}"))
        })?;
        self.rasterizer.write_softbuffer_xrgb(&mut buffer);
        buffer
            .present()
            .map_err(|e| PixelPresentError::PresentFailed(format!("softbuffer present: {e}")))?;
        Ok(())
    }
}

/// Active native window renderer supporting `WebGpu` (`wgpu 31`) and `Software2d` (`softbuffer`),
/// generic over ANY `raw-window-handle` 0.6 window (`tao` or `winit`).
pub enum WindowSceneRenderer<W>
where
    W: HasWindowHandle + HasDisplayHandle + Send + Sync + 'static,
{
    WebGpu(WgpuWindowRenderer),
    Software2d(SoftwareWindowRenderer<W>),
}

impl<W> WindowSceneRenderer<W>
where
    W: HasWindowHandle + HasDisplayHandle + Send + Sync + 'static,
{
    /// Open a native window renderer, trying `wgpu` when `requested == PixelBackend::WebGpu`
    /// and falling back automatically to `Software2d` if GPU initialization fails.
    pub fn open(
        window: Arc<W>,
        requested: PixelBackend,
        width: u32,
        height: u32,
    ) -> Result<(Self, PixelBackend), String> {
        if requested == PixelBackend::WebGpu {
            match WgpuWindowRenderer::new(Arc::clone(&window), width, height) {
                Ok(gpu) => return Ok((Self::WebGpu(gpu), PixelBackend::WebGpu)),
                Err(err) => {
                    eprintln!(
                        "os-native-gui: wgpu surface unavailable ({err}); falling back to Software2d"
                    );
                }
            }
        }
        let sw = SoftwareWindowRenderer::new(window, width, height)?;
        Ok((Self::Software2d(sw), PixelBackend::Software2d))
    }

    pub fn backend(&self) -> PixelBackend {
        match self {
            Self::WebGpu(_) => PixelBackend::WebGpu,
            Self::Software2d(_) => PixelBackend::Software2d,
        }
    }

    pub fn backend_label(&self) -> String {
        match self {
            Self::WebGpu(g) => g.backend_label(),
            Self::Software2d(_) => "Software2d".to_string(),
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
            Self::WebGpu(g) => g.paint_solid(color),
            Self::Software2d(s) => s.paint_solid(color),
        }
    }

    pub fn render_scene(&mut self, scene: &PixelSceneFrame) -> Result<(), PixelPresentError> {
        match self {
            Self::WebGpu(g) => g.render_scene(scene),
            Self::Software2d(s) => s.render_scene(scene),
        }
    }
}
