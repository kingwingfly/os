//! Deterministic CPU `Software2d` 3D Z-buffer + 2D HUD rasterizer for `pixel-scene-v1`.
//!
//! Safety & DoS guarantees:
//! - Zero `unsafe` code; all buffer indices are checked against `(width, height)`.
//! - Sutherland-Hodgman near-plane clipping (`z >= 0` & `w >= 1e-4`) eliminates divide-by-zero
//!   or wrap-around artifacts for triangles straddling the camera.
//! - Liang-Barsky viewport clipping bounds every `DrawLine` to O(viewport diagonal) steps so
//!   malicious guest coordinates (`1e12`) can never stall CPU rendering.
//! - Viewport-clamped bounding boxes bound every triangle and rectangle strictly inside `[0, w) x [0, h)`.

use crate::renderer::scene::{MeshVertex, ProceduralMesh};
use os_gui_proto::{
    MAX_PIXEL_SCENE_DIM, PixelMaterialMode, PixelMeshId, PixelSceneCmd, PixelSceneFrame, dot3,
    mat4_identity, normalize3, sha384_hex,
};

#[derive(Clone, Copy)]
struct ClipVertex {
    clip: [f32; 4],
    world_pos: [f32; 3],
    world_normal: [f32; 3],
    color: [f32; 4],
    uv: [f32; 2],
}

impl ClipVertex {
    fn lerp(a: Self, b: Self, t: f32) -> Self {
        let mix = |x: f32, y: f32| x + (y - x) * t;
        Self {
            clip: [
                mix(a.clip[0], b.clip[0]),
                mix(a.clip[1], b.clip[1]),
                mix(a.clip[2], b.clip[2]),
                mix(a.clip[3], b.clip[3]),
            ],
            world_pos: [
                mix(a.world_pos[0], b.world_pos[0]),
                mix(a.world_pos[1], b.world_pos[1]),
                mix(a.world_pos[2], b.world_pos[2]),
            ],
            world_normal: [
                mix(a.world_normal[0], b.world_normal[0]),
                mix(a.world_normal[1], b.world_normal[1]),
                mix(a.world_normal[2], b.world_normal[2]),
            ],
            color: [
                mix(a.color[0], b.color[0]),
                mix(a.color[1], b.color[1]),
                mix(a.color[2], b.color[2]),
                mix(a.color[3], b.color[3]),
            ],
            uv: [mix(a.uv[0], b.uv[0]), mix(a.uv[1], b.uv[1])],
        }
    }
}

/// Reusable deterministic CPU 3D+2D rasterizer producing RGBA8 and `softbuffer` XRGB frames.
pub struct SoftwareSceneRenderer {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    depth: Vec<f32>,
    torus: ProceduralMesh,
    cube: ProceduralMesh,
}

impl SoftwareSceneRenderer {
    pub fn new(width: u32, height: u32) -> Self {
        let mut r = Self {
            width: 0,
            height: 0,
            rgba: Vec::new(),
            depth: Vec::new(),
            torus: ProceduralMesh::for_id(PixelMeshId::Torus),
            cube: ProceduralMesh::for_id(PixelMeshId::Cube),
        };
        r.resize(width, height);
        r
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    pub fn resize(&mut self, width: u32, height: u32) {
        let w = width.clamp(1, MAX_PIXEL_SCENE_DIM);
        let h = height.clamp(1, MAX_PIXEL_SCENE_DIM);
        if self.width == w && self.height == h {
            return;
        }
        let Some(pixels) = (w as usize).checked_mul(h as usize) else {
            return;
        };
        let Some(bytes) = pixels.checked_mul(4) else {
            return;
        };
        self.width = w;
        self.height = h;
        self.rgba.resize(bytes, 0);
        self.depth.resize(pixels, 1.0);
    }

    /// Raw tightly-packed RGBA8 framebuffer (`width * height * 4` bytes).
    pub fn rgba_bytes(&self) -> &[u8] {
        &self.rgba
    }

    /// Deterministic SHA-384 hex digest of the rendered RGBA8 framebuffer.
    pub fn frame_sha384_hex(&self) -> String {
        sha384_hex(&self.rgba)
    }

    /// Encode the current RGBA8 framebuffer into binary P6 PPM (`P6\nW H\n255\n` + RGB bytes).
    pub fn encode_ppm(&self) -> Vec<u8> {
        let header = format!("P6\n{} {}\n255\n", self.width, self.height);
        let mut out = Vec::with_capacity(header.len() + (self.width * self.height * 3) as usize);
        out.extend_from_slice(header.as_bytes());
        for px in self.rgba.chunks_exact(4) {
            out.push(px[0]);
            out.push(px[1]);
            out.push(px[2]);
        }
        out
    }

    /// Copy the current framebuffer into a `softbuffer` `0x00RRGGBB` pixel slice safely.
    pub fn write_softbuffer_xrgb(&self, dst: &mut [u32]) {
        let pixels = (self.width as usize).saturating_mul(self.height as usize);
        let count = pixels.min(dst.len()).min(self.rgba.len() / 4);
        for (dst_px, src_px) in dst[..count].iter_mut().zip(self.rgba.chunks_exact(4)) {
            *dst_px = ((src_px[0] as u32) << 16) | ((src_px[1] as u32) << 8) | (src_px[2] as u32);
        }
    }

    /// Render a validated `pixel-scene-v1` frame into the internal RGBA8 + Z-buffer.
    pub fn render_scene(&mut self, frame: &PixelSceneFrame) {
        let target_w = self.width.max(1);
        let target_h = self.height.max(1);
        self.clear(frame.clear_rgba);

        let mut view_proj = mat4_identity();
        let mut light_dir = normalize3([0.55, 0.85, 0.65]);
        let mut model = mat4_identity();

        // Scale 2D overlay coordinates cleanly if the physical surface size differs from BeginFrame.
        let sx_2d = (target_w as f32) / (frame.width.max(1) as f32);
        let sy_2d = (target_h as f32) / (frame.height.max(1) as f32);

        for cmd in &frame.commands {
            match *cmd {
                PixelSceneCmd::BeginFrame { clear_rgba, .. } => {
                    self.clear(clear_rgba);
                }
                PixelSceneCmd::SetCamera {
                    view_proj: vp,
                    light_dir: ld,
                } => {
                    view_proj = vp;
                    light_dir = normalize3(ld);
                }
                PixelSceneCmd::SetTransform { model: m } => {
                    model = m;
                }
                PixelSceneCmd::DrawMesh {
                    mesh_id,
                    material_mode,
                    time_sec,
                } => {
                    // Borrow mesh slices without cloning.
                    let mesh_idx_len = match mesh_id {
                        PixelMeshId::Torus => self.torus.indices.len(),
                        PixelMeshId::Cube => self.cube.indices.len(),
                    };
                    for tri in (0..mesh_idx_len).step_by(3) {
                        let (v0, v1, v2) = match mesh_id {
                            PixelMeshId::Torus => (
                                self.torus.vertices[self.torus.indices[tri] as usize],
                                self.torus.vertices[self.torus.indices[tri + 1] as usize],
                                self.torus.vertices[self.torus.indices[tri + 2] as usize],
                            ),
                            PixelMeshId::Cube => (
                                self.cube.vertices[self.cube.indices[tri] as usize],
                                self.cube.vertices[self.cube.indices[tri + 1] as usize],
                                self.cube.vertices[self.cube.indices[tri + 2] as usize],
                            ),
                        };
                        self.rasterize_mesh_triangle(
                            [v0, v1, v2],
                            &view_proj,
                            &model,
                            light_dir,
                            material_mode,
                            time_sec,
                        );
                    }
                }
                PixelSceneCmd::DrawTriangles {
                    vertex_offset,
                    vertex_count,
                    material_mode,
                } => {
                    let start = vertex_offset as usize;
                    let end = start.saturating_add(vertex_count as usize);
                    if end > frame.vertices.len() {
                        continue;
                    }
                    let slice = &frame.vertices[start..end];
                    for chunk in slice.chunks_exact(3) {
                        let verts = [
                            MeshVertex {
                                position: chunk[0].position,
                                normal: chunk[0].normal,
                                color: chunk[0].color,
                                uv: [0.0, 0.0],
                            },
                            MeshVertex {
                                position: chunk[1].position,
                                normal: chunk[1].normal,
                                color: chunk[1].color,
                                uv: [1.0, 0.0],
                            },
                            MeshVertex {
                                position: chunk[2].position,
                                normal: chunk[2].normal,
                                color: chunk[2].color,
                                uv: [0.5, 1.0],
                            },
                        ];
                        self.rasterize_mesh_triangle(
                            verts,
                            &view_proj,
                            &model,
                            light_dir,
                            material_mode,
                            0.0,
                        );
                    }
                }
                PixelSceneCmd::DrawRect {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                } => {
                    self.draw_rect(
                        x * sx_2d,
                        y * sy_2d,
                        width * sx_2d,
                        height * sy_2d,
                        rgba,
                    );
                }
                PixelSceneCmd::DrawLine {
                    x0,
                    y0,
                    x1,
                    y1,
                    rgba,
                } => {
                    self.draw_line(
                        x0 * sx_2d,
                        y0 * sy_2d,
                        x1 * sx_2d,
                        y1 * sy_2d,
                        rgba,
                    );
                }
                PixelSceneCmd::EndFrame => break,
            }
        }
    }

    fn clear(&mut self, rgba: [f32; 4]) {
        let px = [
            f32_to_u8(rgba[0]),
            f32_to_u8(rgba[1]),
            f32_to_u8(rgba[2]),
            f32_to_u8(rgba[3]),
        ];
        for dst in self.rgba.chunks_exact_mut(4) {
            dst.copy_from_slice(&px);
        }
        self.depth.fill(1.0);
    }

    fn rasterize_mesh_triangle(
        &mut self,
        verts: [MeshVertex; 3],
        view_proj: &[f32; 16],
        model: &[f32; 16],
        light_dir: [f32; 3],
        material_mode: PixelMaterialMode,
        time_sec: f32,
    ) {
        let mut poly = [ClipVertex {
            clip: [0.0; 4],
            world_pos: [0.0; 3],
            world_normal: [0.0, 0.0, 1.0],
            color: [1.0; 4],
            uv: [0.0; 2],
        }; 6];
        let mut count = 3usize;
        for (i, v) in verts.iter().enumerate() {
            let wp = mul_mat4_vec4(model, [v.position[0], v.position[1], v.position[2], 1.0]);
            let clip = mul_mat4_vec4(view_proj, wp);
            let wn = normalize3(mul_mat3_vec3(model, v.normal));
            poly[i] = ClipVertex {
                clip,
                world_pos: [wp[0], wp[1], wp[2]],
                world_normal: wn,
                color: v.color,
                uv: v.uv,
            };
        }

        // Clip against near plane `z >= 0` and `w >= 1e-4` (Sutherland-Hodgman).
        count = clip_polygon_near(&mut poly, count);
        if count < 3 {
            return;
        }

        for i in 1..(count - 1) {
            self.rasterize_clipped_tri(
                poly[0],
                poly[i],
                poly[i + 1],
                light_dir,
                material_mode,
                time_sec,
            );
        }
    }

    fn rasterize_clipped_tri(
        &mut self,
        v0: ClipVertex,
        v1: ClipVertex,
        v2: ClipVertex,
        light_dir: [f32; 3],
        material_mode: PixelMaterialMode,
        time_sec: f32,
    ) {
        let w = self.width as f32;
        let h = self.height as f32;

        let inv_w0 = 1.0 / v0.clip[3].max(1e-5);
        let inv_w1 = 1.0 / v1.clip[3].max(1e-5);
        let inv_w2 = 1.0 / v2.clip[3].max(1e-5);

        let sx0 = (v0.clip[0] * inv_w0 * 0.5 + 0.5) * w;
        let sy0 = (0.5 - v0.clip[1] * inv_w0 * 0.5) * h;
        let sz0 = v0.clip[2] * inv_w0;

        let sx1 = (v1.clip[0] * inv_w1 * 0.5 + 0.5) * w;
        let sy1 = (0.5 - v1.clip[1] * inv_w1 * 0.5) * h;
        let sz1 = v1.clip[2] * inv_w1;

        let sx2 = (v2.clip[0] * inv_w2 * 0.5 + 0.5) * w;
        let sy2 = (0.5 - v2.clip[1] * inv_w2 * 0.5) * h;
        let sz2 = v2.clip[2] * inv_w2;

        if !sx0.is_finite()
            || !sy0.is_finite()
            || !sx1.is_finite()
            || !sy1.is_finite()
            || !sx2.is_finite()
            || !sy2.is_finite()
        {
            return;
        }

        let area = edge_fn(sx0, sy0, sx1, sy1, sx2, sy2);
        if area.abs() < 1e-4 {
            return;
        }
        // In Y-down viewport coordinates, a CCW NDC triangle has positive `edge_fn` area.
        let front_facing = area > 0.0;
        let inv_area = 1.0 / area;

        let min_x = clamp_coord(sx0.min(sx1).min(sx2).floor(), self.width);
        let max_x = clamp_coord(sx0.max(sx1).max(sx2).ceil(), self.width);
        let min_y = clamp_coord(sy0.min(sy1).min(sy2).floor(), self.height);
        let max_y = clamp_coord(sy0.max(sy1).max(sy2).ceil(), self.height);
        if min_x >= max_x || min_y >= max_y {
            return;
        }

        let stride = self.width as usize;
        for py in min_y..max_y {
            let fy = py as f32 + 0.5;
            let row = py * stride;
            for px in min_x..max_x {
                let fx = px as f32 + 0.5;
                let w0 = edge_fn(sx1, sy1, sx2, sy2, fx, fy) * inv_area;
                let w1 = edge_fn(sx2, sy2, sx0, sy0, fx, fy) * inv_area;
                let w2 = edge_fn(sx0, sy0, sx1, sy1, fx, fy) * inv_area;

                if w0 < -1e-5 || w1 < -1e-5 || w2 < -1e-5 {
                    continue;
                }

                let z = w0 * sz0 + w1 * sz1 + w2 * sz2;
                if !(0.0..=1.0).contains(&z) {
                    continue;
                }
                let idx = row + px;
                if z > self.depth[idx] {
                    continue;
                }

                // Perspective-correct attribute interpolation
                let p0 = w0 * inv_w0;
                let p1 = w1 * inv_w1;
                let p2 = w2 * inv_w2;
                let inv_p = 1.0 / (p0 + p1 + p2).max(1e-8);
                let b0 = p0 * inv_p;
                let b1 = p1 * inv_p;
                let b2 = p2 * inv_p;

                let mut n = normalize3([
                    b0 * v0.world_normal[0] + b1 * v1.world_normal[0] + b2 * v2.world_normal[0],
                    b0 * v0.world_normal[1] + b1 * v1.world_normal[1] + b2 * v2.world_normal[1],
                    b0 * v0.world_normal[2] + b1 * v1.world_normal[2] + b2 * v2.world_normal[2],
                ]);
                if !front_facing {
                    n = [-n[0], -n[1], -n[2]];
                }

                let world_pos = [
                    b0 * v0.world_pos[0] + b1 * v1.world_pos[0] + b2 * v2.world_pos[0],
                    b0 * v0.world_pos[1] + b1 * v1.world_pos[1] + b2 * v2.world_pos[1],
                    b0 * v0.world_pos[2] + b1 * v1.world_pos[2] + b2 * v2.world_pos[2],
                ];
                let col = [
                    b0 * v0.color[0] + b1 * v1.color[0] + b2 * v2.color[0],
                    b0 * v0.color[1] + b1 * v1.color[1] + b2 * v2.color[1],
                    b0 * v0.color[2] + b1 * v1.color[2] + b2 * v2.color[2],
                    b0 * v0.color[3] + b1 * v1.color[3] + b2 * v2.color[3],
                ];
                let uv = [
                    b0 * v0.uv[0] + b1 * v1.uv[0] + b2 * v2.uv[0],
                    b0 * v0.uv[1] + b1 * v1.uv[1] + b2 * v2.uv[1],
                ];

                let shaded = shade_fragment(n, world_pos, col, uv, light_dir, material_mode, time_sec);
                self.depth[idx] = z;
                self.blend_pixel(idx, shaded);
            }
        }
    }

    fn draw_rect(&mut self, x: f32, y: f32, w: f32, h: f32, rgba: [f32; 4]) {
        if w <= 0.0 || h <= 0.0 || rgba[3] <= 0.0 {
            return;
        }
        let x0 = clamp_coord(x.floor(), self.width);
        let y0 = clamp_coord(y.floor(), self.height);
        let x1 = clamp_coord((x + w).ceil(), self.width);
        let y1 = clamp_coord((y + h).ceil(), self.height);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        let stride = self.width as usize;
        for py in y0..y1 {
            let row = py * stride;
            for px in x0..x1 {
                self.blend_pixel(row + px, rgba);
            }
        }
    }

    fn draw_line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, rgba: [f32; 4]) {
        if rgba[3] <= 0.0 || self.width == 0 || self.height == 0 {
            return;
        }
        // Liang-Barsky clip strictly to [0, width-1] x [0, height-1] so giant guest coords
        // never cause unbounded iteration.
        let Some((cx0, cy0, cx1, cy1)) = liang_barsky_clip(
            x0,
            y0,
            x1,
            y1,
            0.0,
            0.0,
            (self.width - 1) as f32,
            (self.height - 1) as f32,
        ) else {
            return;
        };

        let dx = cx1 - cx0;
        let dy = cy1 - cy0;
        let steps = dx.abs().max(dy.abs()).ceil() as usize;
        let max_steps = (self.width as usize).saturating_add(self.height as usize);
        let steps = steps.min(max_steps);
        let stride = self.width as usize;

        if steps == 0 {
            let px = (cx0.round() as usize).min(self.width as usize - 1);
            let py = (cy0.round() as usize).min(self.height as usize - 1);
            self.blend_pixel(py * stride + px, rgba);
            return;
        }

        let inv = 1.0 / (steps as f32);
        for s in 0..=steps {
            let t = (s as f32) * inv;
            let px = ((cx0 + dx * t).round().max(0.0) as usize).min(self.width as usize - 1);
            let py = ((cy0 + dy * t).round().max(0.0) as usize).min(self.height as usize - 1);
            self.blend_pixel(py * stride + px, rgba);
        }
    }

    #[inline]
    fn blend_pixel(&mut self, idx: usize, rgba: [f32; 4]) {
        let base = idx * 4;
        if base + 3 >= self.rgba.len() {
            return;
        }
        let a = rgba[3].clamp(0.0, 1.0);
        if a >= 0.999 {
            self.rgba[base] = f32_to_u8(rgba[0]);
            self.rgba[base + 1] = f32_to_u8(rgba[1]);
            self.rgba[base + 2] = f32_to_u8(rgba[2]);
            self.rgba[base + 3] = 255;
        } else {
            let inv = 1.0 - a;
            let dr = self.rgba[base] as f32 / 255.0;
            let dg = self.rgba[base + 1] as f32 / 255.0;
            let db = self.rgba[base + 2] as f32 / 255.0;
            self.rgba[base] = f32_to_u8(rgba[0] * a + dr * inv);
            self.rgba[base + 1] = f32_to_u8(rgba[1] * a + dg * inv);
            self.rgba[base + 2] = f32_to_u8(rgba[2] * a + db * inv);
            self.rgba[base + 3] = 255;
        }
    }
}

fn shade_fragment(
    n: [f32; 3],
    world_pos: [f32; 3],
    color: [f32; 4],
    uv: [f32; 2],
    light_dir: [f32; 3],
    material_mode: PixelMaterialMode,
    time_sec: f32,
) -> [f32; 4] {
    match material_mode {
        PixelMaterialMode::Normals => [
            (n[0] * 0.5 + 0.5).clamp(0.0, 1.0),
            (n[1] * 0.5 + 0.5).clamp(0.0, 1.0),
            (n[2] * 0.5 + 0.5).clamp(0.0, 1.0),
            color[3],
        ],
        PixelMaterialMode::Wireframe => {
            let ndotl = dot3(n, light_dir).max(0.0);
            let view_dir = normalize3([-world_pos[0], 0.4 - world_pos[1], 3.6 - world_pos[2]]);
            let rim = (1.0 - dot3(n, view_dir).max(0.0)).powf(2.5);
            let gx = ((uv[0] * 12.0).rem_euclid(1.0) - 0.5).abs();
            let gy = ((uv[1] * 12.0).rem_euclid(1.0) - 0.5).abs();
            let edge = if gx.max(gy) >= 0.42 { 1.0 } else { 0.0 };
            let core_scale = 0.16 + 0.35 * ndotl;
            let core = [
                color[0] * core_scale,
                color[1] * core_scale,
                color[2] * core_scale,
            ];
            let wire = [0.42 + 0.25 * rim, 0.92 + 0.18 * rim, 0.84 + 0.05 * rim];
            [
                (core[0] + (wire[0] - core[0]) * edge).clamp(0.0, 1.0),
                (core[1] + (wire[1] - core[1]) * edge).clamp(0.0, 1.0),
                (core[2] + (wire[2] - core[2]) * edge).clamp(0.0, 1.0),
                color[3],
            ]
        }
        PixelMaterialMode::Lit => {
            let ndotl = dot3(n, light_dir).max(0.0);
            let view_dir = normalize3([-world_pos[0], 0.4 - world_pos[1], 3.6 - world_pos[2]]);
            let half_vec = normalize3([
                light_dir[0] + view_dir[0],
                light_dir[1] + view_dir[1],
                light_dir[2] + view_dir[2],
            ]);
            let rim = (1.0 - dot3(n, view_dir).max(0.0)).powf(2.5);
            let spec = dot3(n, half_vec).max(0.0).powi(32);
            let hemi = 0.22 + 0.14 * (n[1] * 0.5 + 0.5);
            let shimmer = 0.06 * (world_pos[0] * 4.0 + world_pos[1] * 3.0 + time_sec * 2.2).sin();
            let base_scale = hemi + 0.78 * ndotl + shimmer;
            let hi = 0.32 * spec + 0.18 * rim;
            [
                (color[0] * base_scale + 0.96 * hi).clamp(0.0, 1.0),
                (color[1] * base_scale + 0.90 * hi).clamp(0.0, 1.0),
                (color[2] * base_scale + 0.76 * hi).clamp(0.0, 1.0),
                color[3],
            ]
        }
    }
}

#[inline]
fn f32_to_u8(v: f32) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

#[inline]
fn clamp_coord(v: f32, max_dim: u32) -> usize {
    if !v.is_finite() || v <= 0.0 {
        0
    } else if v >= max_dim as f32 {
        max_dim as usize
    } else {
        v as usize
    }
}

#[inline]
fn edge_fn(ax: f32, ay: f32, bx: f32, by: f32, cx: f32, cy: f32) -> f32 {
    (cx - ax) * (by - ay) - (cy - ay) * (bx - ax)
}

#[inline]
fn mul_mat4_vec4(m: &[f32; 16], v: [f32; 4]) -> [f32; 4] {
    [
        m[0] * v[0] + m[4] * v[1] + m[8] * v[2] + m[12] * v[3],
        m[1] * v[0] + m[5] * v[1] + m[9] * v[2] + m[13] * v[3],
        m[2] * v[0] + m[6] * v[1] + m[10] * v[2] + m[14] * v[3],
        m[3] * v[0] + m[7] * v[1] + m[11] * v[2] + m[15] * v[3],
    ]
}

#[inline]
fn mul_mat3_vec3(m: &[f32; 16], v: [f32; 3]) -> [f32; 3] {
    [
        m[0] * v[0] + m[4] * v[1] + m[8] * v[2],
        m[1] * v[0] + m[5] * v[1] + m[9] * v[2],
        m[2] * v[0] + m[6] * v[1] + m[10] * v[2],
    ]
}

/// Sutherland-Hodgman polygon clip against `clip.z >= 0` and `clip.w >= 1e-4`.
fn clip_polygon_near(poly: &mut [ClipVertex; 6], mut count: usize) -> usize {
    const W_MIN: f32 = 1e-4;
    let planes: [fn(&ClipVertex) -> f32; 2] = [|v| v.clip[3] - W_MIN, |v| v.clip[2]];

    for eval in planes {
        if count < 3 {
            return 0;
        }
        let mut out = [poly[0]; 6];
        let mut out_len = 0usize;
        let mut prev = poly[count - 1];
        let mut prev_d = eval(&prev);

        for &cur in &poly[..count] {
            let cur_d = eval(&cur);
            let cur_in = cur_d >= 0.0;
            let prev_in = prev_d >= 0.0;
            if cur_in != prev_in {
                let denom = prev_d - cur_d;
                if denom.abs() > 1e-8 && out_len < 6 {
                    let t = (prev_d / denom).clamp(0.0, 1.0);
                    out[out_len] = ClipVertex::lerp(prev, cur, t);
                    out_len += 1;
                }
            }
            if cur_in && out_len < 6 {
                out[out_len] = cur;
                out_len += 1;
            }
            prev = cur;
            prev_d = cur_d;
        }
        poly[..out_len].copy_from_slice(&out[..out_len]);
        count = out_len;
    }
    count
}

fn liang_barsky_clip(
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    xmin: f32,
    ymin: f32,
    xmax: f32,
    ymax: f32,
) -> Option<(f32, f32, f32, f32)> {
    let dx = x1 - x0;
    let dy = y1 - y0;
    let mut t0 = 0.0f32;
    let mut t1 = 1.0f32;
    let checks = [
        (-dx, x0 - xmin),
        (dx, xmax - x0),
        (-dy, y0 - ymin),
        (dy, ymax - y0),
    ];
    for (p, q) in checks {
        if p.abs() < 1e-12 {
            if q < 0.0 {
                return None;
            }
        } else {
            let r = q / p;
            if p < 0.0 {
                if r > t1 {
                    return None;
                }
                if r > t0 {
                    t0 = r;
                }
            } else {
                if r < t0 {
                    return None;
                }
                if r < t1 {
                    t1 = r;
                }
            }
        }
    }
    Some((x0 + t0 * dx, y0 + t0 * dy, x0 + t1 * dx, y0 + t1 * dy))
}
