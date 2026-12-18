//! Procedural 3D meshes (torus & cube), interactive camera/scene controller, and crisp
//! vector-HUD / sparkline generator producing validated `pixel-scene-v1` frames.

use os_gui_proto::{
    PixelMaterialMode, PixelMeshId, PixelSceneBuilder, PixelSceneFrame, mat4_mul, mat4_rotation_x,
    mat4_rotation_y, orbit_view_proj,
};
use std::collections::VecDeque;
use std::f32::consts::TAU;

/// Interleaved 3D mesh vertex layout (`48` bytes: `pos[3] + normal[3] + color[4] + uv[2]`).
#[derive(Clone, Copy, Debug)]
pub struct MeshVertex {
    pub position: [f32; 3],
    pub normal: [f32; 3],
    pub color: [f32; 4],
    pub uv: [f32; 2],
}

impl MeshVertex {
    pub const BYTE_STRIDE: usize = 48;

    pub fn write_le_bytes(&self, out: &mut Vec<u8>) {
        for v in self.position {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in self.normal {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in self.color {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in self.uv {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

/// Indexed procedural 3D triangle mesh shared identically by `wgpu` and `Software2d`.
#[derive(Clone, Debug)]
pub struct ProceduralMesh {
    pub vertices: Vec<MeshVertex>,
    pub indices: Vec<u32>,
}

impl ProceduralMesh {
    pub fn for_id(mesh_id: PixelMeshId) -> Self {
        match mesh_id {
            PixelMeshId::Torus => build_torus(0.85, 0.34, 48, 24),
            PixelMeshId::Cube => build_cube(0.78),
        }
    }

    pub fn vertex_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.vertices.len() * MeshVertex::BYTE_STRIDE);
        for v in &self.vertices {
            v.write_le_bytes(&mut out);
        }
        out
    }

    pub fn index_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.indices.len() * 4);
        for &idx in &self.indices {
            out.extend_from_slice(&idx.to_le_bytes());
        }
        out
    }
}

/// Generate an indexed procedural 3D torus with smooth outward normals and warm teal-gold palette.
pub fn build_torus(major_r: f32, minor_r: f32, major_segs: u32, minor_segs: u32) -> ProceduralMesh {
    let major_segs = major_segs.max(8);
    let minor_segs = minor_segs.max(6);
    let mut vertices = Vec::with_capacity(((major_segs + 1) * (minor_segs + 1)) as usize);
    let mut indices = Vec::with_capacity((major_segs * minor_segs * 6) as usize);

    for i in 0..=major_segs {
        let u = i as f32 / major_segs as f32;
        let theta = u * TAU;
        let (sin_t, cos_t) = theta.sin_cos();

        for j in 0..=minor_segs {
            let v = j as f32 / minor_segs as f32;
            let phi = v * TAU;
            let (sin_p, cos_p) = phi.sin_cos();

            let radial = major_r + minor_r * cos_p;
            let pos = [radial * cos_t, minor_r * sin_p, radial * sin_t];
            let normal = [cos_p * cos_t, sin_p, cos_p * sin_t];

            // Rich teal -> warm amber-gold gradient across the torus rings.
            let mix = 0.5 + 0.5 * (theta + phi * 0.5).sin();
            let r = 0.17 + 0.72 * mix;
            let g = 0.58 + 0.24 * (0.5 + 0.5 * phi.cos());
            let b = 0.62 - 0.26 * mix;

            vertices.push(MeshVertex {
                position: pos,
                normal,
                color: [r.clamp(0.0, 1.0), g.clamp(0.0, 1.0), b.clamp(0.0, 1.0), 1.0],
                uv: [u, v],
            });
        }
    }

    let stride = minor_segs + 1;
    for i in 0..major_segs {
        for j in 0..minor_segs {
            let a = i * stride + j;
            let b = (i + 1) * stride + j;
            let c = (i + 1) * stride + (j + 1);
            let d = i * stride + (j + 1);
            indices.extend_from_slice(&[a, b, c, a, c, d]);
        }
    }

    ProceduralMesh { vertices, indices }
}

/// Generate an indexed procedural 3D cube with crisp per-face normals and distinct face colors.
pub fn build_cube(half_extent: f32) -> ProceduralMesh {
    let h = half_extent;
    #[allow(clippy::type_complexity)]
    let faces: [([f32; 3], [[f32; 3]; 4], [f32; 4]); 6] = [
        // +Z front (teal)
        (
            [0.0, 0.0, 1.0],
            [[-h, -h, h], [h, -h, h], [h, h, h], [-h, h, h]],
            [0.20, 0.68, 0.64, 1.0],
        ),
        // -Z back (warm gold)
        (
            [0.0, 0.0, -1.0],
            [[h, -h, -h], [-h, -h, -h], [-h, h, -h], [h, h, -h]],
            [0.89, 0.74, 0.45, 1.0],
        ),
        // +X right (coral)
        (
            [1.0, 0.0, 0.0],
            [[h, -h, h], [h, -h, -h], [h, h, -h], [h, h, h]],
            [0.88, 0.45, 0.36, 1.0],
        ),
        // -X left (sky blue)
        (
            [-1.0, 0.0, 0.0],
            [[-h, -h, -h], [-h, -h, h], [-h, h, h], [-h, h, -h]],
            [0.34, 0.62, 0.88, 1.0],
        ),
        // +Y top (mint)
        (
            [0.0, 1.0, 0.0],
            [[-h, h, h], [h, h, h], [h, h, -h], [-h, h, -h]],
            [0.45, 0.84, 0.66, 1.0],
        ),
        // -Y bottom (slate)
        (
            [0.0, -1.0, 0.0],
            [[-h, -h, -h], [h, -h, -h], [h, -h, h], [-h, -h, h]],
            [0.36, 0.44, 0.56, 1.0],
        ),
    ];
    let uvs = [[0.0, 1.0], [1.0, 1.0], [1.0, 0.0], [0.0, 0.0]];

    let mut vertices = Vec::with_capacity(24);
    let mut indices = Vec::with_capacity(36);
    for (normal, corners, color) in faces {
        let base = vertices.len() as u32;
        for (pos, uv) in corners.into_iter().zip(uvs) {
            vertices.push(MeshVertex {
                position: pos,
                normal,
                color,
                uv,
            });
        }
        indices.extend_from_slice(&[base, base + 1, base + 2, base, base + 2, base + 3]);
    }
    ProceduralMesh { vertices, indices }
}

/// Interactive state for the standalone `os-shader-demo` and headless verification tests.
#[derive(Clone, Debug)]
pub struct DemoSceneState {
    pub yaw: f32,
    pub pitch: f32,
    pub distance: f32,
    pub spin_angle: f32,
    pub time_sec: f32,
    pub paused: bool,
    pub mesh: PixelMeshId,
    pub material: PixelMaterialMode,
    pub show_hud: bool,
    pub backend_label: String,
    pub frame_times_ms: VecDeque<f32>,
    pub frame_counter: u32,
}

impl Default for DemoSceneState {
    fn default() -> Self {
        Self::new("Software2d")
    }
}

impl DemoSceneState {
    pub fn new(backend_label: impl Into<String>) -> Self {
        Self {
            yaw: 0.52,
            pitch: 0.38,
            distance: 3.35,
            spin_angle: 0.35,
            time_sec: 0.0,
            paused: false,
            mesh: PixelMeshId::Torus,
            material: PixelMaterialMode::Lit,
            show_hud: true,
            backend_label: backend_label.into(),
            frame_times_ms: VecDeque::with_capacity(64),
            frame_counter: 0,
        }
    }

    /// Advance animation clock, clamping `dt_sec` to `0.0..=0.1` so suspend/resume never jumps.
    pub fn advance(&mut self, dt_sec: f32) {
        let dt = if dt_sec.is_finite() {
            dt_sec.clamp(0.0, 0.1)
        } else {
            0.0
        };
        if !self.paused {
            self.spin_angle = (self.spin_angle + dt * 0.85) % TAU;
            self.time_sec += dt;
        }
        let ms = (dt * 1000.0).clamp(0.0, 100.0);
        if self.frame_times_ms.len() >= 48 {
            self.frame_times_ms.pop_front();
        }
        self.frame_times_ms.push_back(ms);
    }

    pub fn orbit_delta(&mut self, dx: f32, dy: f32) {
        if dx.is_finite() {
            self.yaw = (self.yaw - dx * 0.008) % TAU;
        }
        if dy.is_finite() {
            self.pitch = (self.pitch + dy * 0.008).clamp(-1.35, 1.35);
        }
    }

    pub fn zoom_delta(&mut self, scroll_lines: f32) {
        if scroll_lines.is_finite() {
            self.distance = (self.distance - scroll_lines * 0.25).clamp(1.6, 10.0);
        }
    }

    pub fn toggle_pause(&mut self) {
        self.paused = !self.paused;
    }

    pub fn toggle_mesh(&mut self) {
        self.mesh = match self.mesh {
            PixelMeshId::Torus => PixelMeshId::Cube,
            PixelMeshId::Cube => PixelMeshId::Torus,
        };
    }

    pub fn cycle_material(&mut self) {
        self.material = self.material.next();
    }

    pub fn reset_camera(&mut self) {
        self.yaw = 0.52;
        self.pitch = 0.38;
        self.distance = 3.35;
    }

    pub fn set_backend_label(&mut self, label: impl Into<String>) {
        self.backend_label = label.into();
    }

    /// Build a complete validated `pixel-scene-v1` frame representing the current 3D scene & HUD.
    pub fn build_frame(&mut self, width: u32, height: u32) -> PixelSceneFrame {
        let w = width.max(1);
        let h = height.max(1);
        self.frame_counter = self.frame_counter.wrapping_add(1).max(1);

        let clear_rgba = [0.063, 0.106, 0.141, 1.0]; // Deep slate-teal `#101b24`
        let vp = orbit_view_proj(w, h, self.yaw, self.pitch, self.distance);
        let model = mat4_mul(
            mat4_rotation_y(self.spin_angle),
            mat4_rotation_x(self.spin_angle * 0.45 + 0.25),
        );

        let mut b = PixelSceneBuilder::new(self.frame_counter, w, h, clear_rgba);
        b.set_camera(vp, [0.55, 0.85, 0.65])
            .set_transform(model)
            .draw_mesh(self.mesh, self.material, self.time_sec);

        if self.show_hud && w >= 120 && h >= 80 {
            self.append_hud(&mut b, w, h);
        }

        b.finish()
    }

    fn append_hud(&self, b: &mut PixelSceneBuilder, w: u32, h: u32) {
        let wf = w as f32;
        let hf = h as f32;
        let panel_w = (wf - 24.0).min(308.0);
        let panel_h = 66.0_f32.min(hf - 24.0);
        let x0 = 12.0;
        let y0 = 12.0;

        // Translucent dark HUD card + teal accent stripe + crisp border.
        b.draw_rect(x0, y0, panel_w, panel_h, [0.04, 0.08, 0.12, 0.78]);
        b.draw_rect(x0, y0, 4.0, panel_h, [0.28, 0.84, 0.75, 0.95]);
        b.draw_line(x0, y0, x0 + panel_w, y0, [0.35, 0.65, 0.68, 0.55]);
        b.draw_line(
            x0,
            y0 + panel_h,
            x0 + panel_w,
            y0 + panel_h,
            [0.35, 0.65, 0.68, 0.45],
        );

        // Status indicator badges (mesh, material, pause state)
        let state_col = if self.paused {
            [0.95, 0.72, 0.28, 0.95]
        } else {
            [0.25, 0.88, 0.65, 0.95]
        };
        b.draw_rect(x0 + 12.0, y0 + 10.0, 8.0, 8.0, state_col);

        // Minimal crisp vector label: "OS GPU <MESH> <MODE>"
        let header = format!("OS {} {}", self.mesh.label(), self.material.label());
        draw_vector_text(b, x0 + 26.0, y0 + 10.0, 6.0, 8.0, &header, [0.92, 0.96, 0.98, 0.95]);

        // Second line: backend tag + viewport size
        let short_backend: String = self
            .backend_label
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '/'))
            .take(14)
            .collect();
        let line2 = format!("{} {}X{}", short_backend.to_ascii_uppercase(), w, h);
        draw_vector_text(b, x0 + 12.0, y0 + 26.0, 5.0, 7.0, &line2, [0.68, 0.86, 0.84, 0.90]);

        // Third line: controls hint
        draw_vector_text(
            b,
            x0 + 12.0,
            y0 + 44.0,
            4.5,
            6.5,
            "1 MESH 2 MODE B BACKEND SPC",
            [0.58, 0.70, 0.76, 0.82],
        );

        // Frame-time sparkline panel in bottom-left corner when viewport allows.
        if w >= 220 && h >= 140 {
            let gw = 164.0_f32.min(wf - 24.0);
            let gh = 38.0;
            let gx = 12.0;
            let gy = hf - gh - 12.0;
            b.draw_rect(gx, gy, gw, gh, [0.04, 0.08, 0.12, 0.72]);
            // 16.6ms target baseline
            let y16 = gy + gh - (16.67 / 40.0) * (gh - 8.0) - 4.0;
            b.draw_line(gx + 4.0, y16, gx + gw - 4.0, y16, [0.89, 0.74, 0.45, 0.45]);

            let samples = self.frame_times_ms.len();
            if samples >= 2 {
                let inner_w = gw - 12.0;
                let inner_h = gh - 10.0;
                let step = inner_w / ((samples - 1).max(1) as f32);
                for idx in 1..samples {
                    let prev = self.frame_times_ms[idx - 1].clamp(0.0, 40.0);
                    let cur = self.frame_times_ms[idx].clamp(0.0, 40.0);
                    let px0 = gx + 6.0 + ((idx - 1) as f32) * step;
                    let py0 = gy + gh - 5.0 - (prev / 40.0) * inner_h;
                    let px1 = gx + 6.0 + (idx as f32) * step;
                    let py1 = gy + gh - 5.0 - (cur / 40.0) * inner_h;
                    b.draw_line(px0, py0, px1, py1, [0.32, 0.90, 0.78, 0.95]);
                }
            }
        }
    }
}

/// Draw crisp lightweight stroke-vector ASCII glyphs via `DrawLine` (zero font dependencies).
pub fn draw_vector_text(
    b: &mut PixelSceneBuilder,
    start_x: f32,
    start_y: f32,
    glyph_w: f32,
    glyph_h: f32,
    text: &str,
    rgba: [f32; 4],
) {
    let advance = glyph_w + 2.5;
    let mut x = start_x;
    for ch in text.chars().take(32) {
        let segs = glyph_segments(ch.to_ascii_uppercase());
        for &(x0, y0, x1, y1) in segs {
            b.draw_line(
                x + x0 * glyph_w,
                start_y + y0 * glyph_h,
                x + x1 * glyph_w,
                start_y + y1 * glyph_h,
                rgba,
            );
        }
        x += advance;
    }
}

/// Minimal stroke segments in unit `[0, 1] x [0, 1]` box for uppercase ASCII HUD labels.
fn glyph_segments(ch: char) -> &'static [(f32, f32, f32, f32)] {
    match ch {
        '0' => &[
            (0.0, 0.0, 1.0, 0.0),
            (1.0, 0.0, 1.0, 1.0),
            (1.0, 1.0, 0.0, 1.0),
            (0.0, 1.0, 0.0, 0.0),
            (0.0, 1.0, 1.0, 0.0),
        ],
        '1' => &[(0.5, 0.0, 0.5, 1.0), (0.2, 0.2, 0.5, 0.0), (0.2, 1.0, 0.8, 1.0)],
        '2' => &[
            (0.0, 0.0, 1.0, 0.0),
            (1.0, 0.0, 1.0, 0.5),
            (1.0, 0.5, 0.0, 0.5),
            (0.0, 0.5, 0.0, 1.0),
            (0.0, 1.0, 1.0, 1.0),
        ],
        '3' => &[
            (0.0, 0.0, 1.0, 0.0),
            (1.0, 0.0, 1.0, 1.0),
            (0.2, 0.5, 1.0, 0.5),
            (0.0, 1.0, 1.0, 1.0),
        ],
        '4' => &[
            (0.0, 0.0, 0.0, 0.5),
            (0.0, 0.5, 1.0, 0.5),
            (1.0, 0.0, 1.0, 1.0),
        ],
        '5' => &[
            (1.0, 0.0, 0.0, 0.0),
            (0.0, 0.0, 0.0, 0.5),
            (0.0, 0.5, 1.0, 0.5),
            (1.0, 0.5, 1.0, 1.0),
            (1.0, 1.0, 0.0, 1.0),
        ],
        '6' => &[
            (1.0, 0.0, 0.0, 0.0),
            (0.0, 0.0, 0.0, 1.0),
            (0.0, 1.0, 1.0, 1.0),
            (1.0, 1.0, 1.0, 0.5),
            (1.0, 0.5, 0.0, 0.5),
        ],
        '7' => &[(0.0, 0.0, 1.0, 0.0), (1.0, 0.0, 0.4, 1.0)],
        '8' => &[
            (0.0, 0.0, 1.0, 0.0),
            (1.0, 0.0, 1.0, 1.0),
            (1.0, 1.0, 0.0, 1.0),
            (0.0, 1.0, 0.0, 0.0),
            (0.0, 0.5, 1.0, 0.5),
        ],
        '9' => &[
            (0.0, 1.0, 1.0, 1.0),
            (1.0, 1.0, 1.0, 0.0),
            (1.0, 0.0, 0.0, 0.0),
            (0.0, 0.0, 0.0, 0.5),
            (0.0, 0.5, 1.0, 0.5),
        ],
        'A' => &[
            (0.0, 1.0, 0.5, 0.0),
            (0.5, 0.0, 1.0, 1.0),
            (0.2, 0.6, 0.8, 0.6),
        ],
        'B' => &[
            (0.0, 0.0, 0.0, 1.0),
            (0.0, 0.0, 0.8, 0.0),
            (0.8, 0.0, 0.8, 0.5),
            (0.0, 0.5, 1.0, 0.5),
            (1.0, 0.5, 1.0, 1.0),
            (1.0, 1.0, 0.0, 1.0),
        ],
        'C' => &[(1.0, 0.0, 0.0, 0.0), (0.0, 0.0, 0.0, 1.0), (0.0, 1.0, 1.0, 1.0)],
        'D' => &[
            (0.0, 0.0, 0.0, 1.0),
            (0.0, 0.0, 0.7, 0.0),
            (0.7, 0.0, 1.0, 0.3),
            (1.0, 0.3, 1.0, 0.7),
            (1.0, 0.7, 0.7, 1.0),
            (0.7, 1.0, 0.0, 1.0),
        ],
        'E' => &[
            (1.0, 0.0, 0.0, 0.0),
            (0.0, 0.0, 0.0, 1.0),
            (0.0, 0.5, 0.8, 0.5),
            (0.0, 1.0, 1.0, 1.0),
        ],
        'F' => &[(1.0, 0.0, 0.0, 0.0), (0.0, 0.0, 0.0, 1.0), (0.0, 0.5, 0.8, 0.5)],
        'G' => &[
            (1.0, 0.0, 0.0, 0.0),
            (0.0, 0.0, 0.0, 1.0),
            (0.0, 1.0, 1.0, 1.0),
            (1.0, 1.0, 1.0, 0.5),
            (0.5, 0.5, 1.0, 0.5),
        ],
        'H' => &[(0.0, 0.0, 0.0, 1.0), (1.0, 0.0, 1.0, 1.0), (0.0, 0.5, 1.0, 0.5)],
        'I' => &[(0.2, 0.0, 0.8, 0.0), (0.5, 0.0, 0.5, 1.0), (0.2, 1.0, 0.8, 1.0)],
        'K' => &[(0.0, 0.0, 0.0, 1.0), (1.0, 0.0, 0.0, 0.5), (0.0, 0.5, 1.0, 1.0)],
        'L' => &[(0.0, 0.0, 0.0, 1.0), (0.0, 1.0, 1.0, 1.0)],
        'M' => &[
            (0.0, 1.0, 0.0, 0.0),
            (0.0, 0.0, 0.5, 0.5),
            (0.5, 0.5, 1.0, 0.0),
            (1.0, 0.0, 1.0, 1.0),
        ],
        'N' => &[(0.0, 1.0, 0.0, 0.0), (0.0, 0.0, 1.0, 1.0), (1.0, 1.0, 1.0, 0.0)],
        'O' => &[
            (0.0, 0.0, 1.0, 0.0),
            (1.0, 0.0, 1.0, 1.0),
            (1.0, 1.0, 0.0, 1.0),
            (0.0, 1.0, 0.0, 0.0),
        ],
        'P' => &[
            (0.0, 1.0, 0.0, 0.0),
            (0.0, 0.0, 1.0, 0.0),
            (1.0, 0.0, 1.0, 0.5),
            (1.0, 0.5, 0.0, 0.5),
        ],
        'R' => &[
            (0.0, 1.0, 0.0, 0.0),
            (0.0, 0.0, 1.0, 0.0),
            (1.0, 0.0, 1.0, 0.5),
            (1.0, 0.5, 0.0, 0.5),
            (0.4, 0.5, 1.0, 1.0),
        ],
        'S' => &[
            (1.0, 0.0, 0.0, 0.0),
            (0.0, 0.0, 0.0, 0.5),
            (0.0, 0.5, 1.0, 0.5),
            (1.0, 0.5, 1.0, 1.0),
            (1.0, 1.0, 0.0, 1.0),
        ],
        'T' => &[(0.0, 0.0, 1.0, 0.0), (0.5, 0.0, 0.5, 1.0)],
        'U' => &[(0.0, 0.0, 0.0, 1.0), (0.0, 1.0, 1.0, 1.0), (1.0, 1.0, 1.0, 0.0)],
        'V' => &[(0.0, 0.0, 0.5, 1.0), (0.5, 1.0, 1.0, 0.0)],
        'W' => &[
            (0.0, 0.0, 0.25, 1.0),
            (0.25, 1.0, 0.5, 0.4),
            (0.5, 0.4, 0.75, 1.0),
            (0.75, 1.0, 1.0, 0.0),
        ],
        'X' => &[(0.0, 0.0, 1.0, 1.0), (1.0, 0.0, 0.0, 1.0)],
        'Y' => &[(0.0, 0.0, 0.5, 0.5), (1.0, 0.0, 0.5, 0.5), (0.5, 0.5, 0.5, 1.0)],
        'Z' => &[(0.0, 0.0, 1.0, 0.0), (1.0, 0.0, 0.0, 1.0), (0.0, 1.0, 1.0, 1.0)],
        '-' => &[(0.15, 0.5, 0.85, 0.5)],
        '/' => &[(0.0, 1.0, 1.0, 0.0)],
        _ => &[],
    }
}
