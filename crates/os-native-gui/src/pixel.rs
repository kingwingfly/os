//! Native `SurfaceKind::Pixel` renderers: delegates to the shared `raw-window-handle`
//! [`crate::renderer::WindowSceneRenderer`] (`wgpu 31` Vulkan/GLES + CPU `Software2d`
//! `softbuffer` fallback) while preserving the legacy geometric color study rasterizer
//! matching `web/gui/pixel-surface.js` (#148 Phase 2 & Phase 2 Priority 4).

use crate::renderer::WindowSceneRenderer;
use os_gui_proto::{PixelBackend, PixelSceneFrame};
use std::sync::Arc;
use tao::window::Window;

/// Errors returned while creating, resizing, or presenting a native pixel surface.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PixelPresentError {
    /// Window surface is currently occluded/minimized and no frame was presented.
    Occluded,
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

/// Active native pixel renderer bound to a `tao::window::Window`, backed by the shared
/// `WindowSceneRenderer<Window>` (`wgpu` Vulkan/GLES + `Software2d` fallback).
pub struct NativePixelSurface(WindowSceneRenderer<Window>);

impl NativePixelSurface {
    /// Open a native pixel surface, trying `wgpu` when `requested == PixelBackend::WebGpu` and
    /// falling back to `Software2d` automatically if GPU init fails.
    pub fn open(
        window: Arc<Window>,
        requested: PixelBackend,
        width: u32,
        height: u32,
    ) -> Result<(Self, PixelBackend), String> {
        let (inner, actual) = WindowSceneRenderer::open(window, requested, width, height)?;
        Ok((Self(inner), actual))
    }

    pub fn backend(&self) -> PixelBackend {
        self.0.backend()
    }

    pub fn size(&self) -> (u32, u32) {
        self.0.size()
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), PixelPresentError> {
        self.0.resize(width, height)
    }

    pub fn paint(&mut self, color: u32) -> Result<(), PixelPresentError> {
        self.0.paint(color)
    }

    pub fn render_scene(&mut self, scene: &PixelSceneFrame) -> Result<(), PixelPresentError> {
        self.0.render_scene(scene)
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
