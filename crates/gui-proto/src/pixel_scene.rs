//! Strictly validated `pixel-scene-v1` binary scene/command protocol for `SurfaceKind::Pixel`.
//!
//! Security & DoS invariants:
//! - Host-owned WGSL pipelines only: ZERO untrusted guest WGSL/SPIR-V/compute shader injection.
//! - Hard byte cap (`MAX_PIXEL_SCENE_BYTES = 256 KiB`), command cap (`2048`), vertex cap (`4096`),
//!   dimension cap (`1..=8192`), and in-flight frame cap (`MAX_PIXEL_SCENE_IN_FLIGHT = 2`).
//! - Every floating-point scalar is checked finite (`!NaN`, `!Inf`); color channels are clamped
//!   / validated in `[0.0, 1.0]`; triangle vertex ranges are checked against the vertex table;
//!   `BeginFrame` MUST be command 0, `EndFrame` MUST be the final command, and trailing bytes are
//!   rejected fail-closed.

use abi::Errno;

/// Negotiated capability string for `ClientReq::Hello { required }`.
pub const PIXEL_SCENE_CAPABILITY: &str = "pixel-scene-v1";

/// Binary frame header magic (`"OSPS"` — OS Pixel Scene).
pub const PIXEL_SCENE_MAGIC: [u8; 4] = *b"OSPS";

/// Binary wire format version.
pub const PIXEL_SCENE_VERSION: u16 = 1;

/// Maximum serialized `pixel-scene-v1` frame payload size (`256 KiB`).
pub const MAX_PIXEL_SCENE_BYTES: usize = 256 * 1024;

/// Maximum render commands allowed in a single frame.
pub const MAX_PIXEL_SCENE_COMMANDS: usize = 2048;

/// Maximum user triangle vertices allowed in a single frame (`4096 * 40 B = 160 KiB`).
pub const MAX_PIXEL_SCENE_VERTICES: usize = 4096;

/// Maximum 3D draw calls (`DrawMesh` + `DrawTriangles`) allowed in a single frame across all backends.
pub const MAX_PIXEL_SCENE_MESH_DRAWS: usize = 64;

/// Maximum aggregate 3D triangles allowed in a single frame (bounds CPU `Software2d` and GPU work identically).
pub const MAX_PIXEL_SCENE_TRIANGLES_PER_FRAME: usize = 16_384;

/// Maximum 2D overlay draw ops (`DrawRect` + `DrawLine`) allowed in a single frame across all backends.
pub const MAX_PIXEL_SCENE_OVERLAY_OPS: usize = 1024;

/// Authoritative triangle count of the built-in procedural torus (`48 * 24 * 2`).
pub const TORUS_TRIANGLE_COUNT: usize = 2304;

/// Authoritative triangle count of the built-in procedural cube (`6 * 2`).
pub const CUBE_TRIANGLE_COUNT: usize = 12;

/// Maximum frames simultaneously in flight per pixel surface.
pub const MAX_PIXEL_SCENE_IN_FLIGHT: usize = 2;

/// Maximum allowed surface width or height in `BeginFrame`.
pub const MAX_PIXEL_SCENE_DIM: u32 = 8192;

/// Binary header size in bytes (`magic[4] + version[2] + flags[2] + cmd_count[4] + vtx_count[4] + reserved[4]`).
pub const PIXEL_SCENE_HEADER_BYTES: usize = 20;

/// Binary vertex size in bytes (`position[12] + normal[12] + color[16]`).
pub const PIXEL_SCENE_VERTEX_BYTES: usize = 40;

const OP_BEGIN_FRAME: u8 = 1;
const OP_SET_CAMERA: u8 = 2;
const OP_SET_TRANSFORM: u8 = 3;
const OP_DRAW_MESH: u8 = 4;
const OP_DRAW_TRIANGLES: u8 = 5;
const OP_DRAW_RECT: u8 = 6;
const OP_DRAW_LINE: u8 = 7;
const OP_END_FRAME: u8 = 8;

/// Host-owned procedural mesh identifiers selectable by `DrawMesh`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PixelMeshId {
    Torus = 0,
    Cube = 1,
}

impl PixelMeshId {
    pub fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Torus),
            1 => Some(Self::Cube),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Torus => "TORUS",
            Self::Cube => "CUBE",
        }
    }

    pub const fn triangle_count(self) -> usize {
        match self {
            Self::Torus => TORUS_TRIANGLE_COUNT,
            Self::Cube => CUBE_TRIANGLE_COUNT,
        }
    }
}

/// Host-owned shading modes selectable by `DrawMesh` and `DrawTriangles`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PixelMaterialMode {
    Lit = 0,
    Normals = 1,
    Wireframe = 2,
}

impl PixelMaterialMode {
    pub fn from_u32(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Lit),
            1 => Some(Self::Normals),
            2 => Some(Self::Wireframe),
            _ => None,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Lit => Self::Normals,
            Self::Normals => Self::Wireframe,
            Self::Wireframe => Self::Lit,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Lit => "LIT",
            Self::Normals => "NORMALS",
            Self::Wireframe => "WIRE",
        }
    }
}

/// Validation / codec errors for `pixel-scene-v1` payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PixelSceneError {
    PayloadTooLarge { len: usize, max: usize },
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u16),
    NonZeroHeaderFlags(u16),
    NonZeroReserved,
    TooFewCommands,
    TooManyCommands(usize),
    TooManyVertices(usize),
    InvalidOpcode(u8),
    UnexpectedBeginFrame,
    MissingBeginFrame,
    UnexpectedEndFrame,
    MissingEndFrame,
    TrailingBytes(usize),
    InvalidDimensions { width: u32, height: u32 },
    NonFiniteFloat,
    ColorOutOfRange,
    InvalidLightVector,
    InvalidMeshId(u32),
    InvalidMaterialMode(u32),
    InvalidTriangleRange { offset: u32, count: u32, available: usize },
    InvalidRectDimensions,
    WorkloadBudgetExceeded,
    FrameIdMismatch { expected: u32, actual: u32 },
}

impl PixelSceneError {
    pub fn to_errno(&self) -> Errno {
        match self {
            Self::PayloadTooLarge { .. } | Self::WorkloadBudgetExceeded => Errno::E2BIG,
            Self::UnsupportedVersion(_) => Errno::EPROTONOSUPPORT,
            _ => Errno::EINVAL,
        }
    }
}

impl std::fmt::Display for PixelSceneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for PixelSceneError {}

#[inline]
fn normalize_finite(v: f32) -> Result<f32, PixelSceneError> {
    if !v.is_finite() {
        return Err(PixelSceneError::NonFiniteFloat);
    }
    Ok(if v == 0.0 { 0.0 } else { v })
}

#[inline]
fn validate_color(rgba: [f32; 4]) -> Result<[f32; 4], PixelSceneError> {
    let mut out = [0.0f32; 4];
    for (i, &c) in rgba.iter().enumerate() {
        let v = normalize_finite(c)?;
        if !(0.0..=1.0).contains(&v) {
            return Err(PixelSceneError::ColorOutOfRange);
        }
        out[i] = v;
    }
    Ok(out)
}

#[inline]
fn validate_vec3(v: [f32; 3]) -> Result<[f32; 3], PixelSceneError> {
    Ok([
        normalize_finite(v[0])?,
        normalize_finite(v[1])?,
        normalize_finite(v[2])?,
    ])
}

#[inline]
fn validate_mat4(m: [f32; 16]) -> Result<[f32; 16], PixelSceneError> {
    let mut out = [0.0f32; 16];
    for (i, &v) in m.iter().enumerate() {
        out[i] = normalize_finite(v)?;
    }
    Ok(out)
}

#[inline]
fn f32_array_eq<const N: usize>(a: &[f32; N], b: &[f32; N]) -> bool {
    a.iter().zip(b.iter()).all(|(x, y)| x.to_bits() == y.to_bits())
}

/// One validated 3D triangle vertex carried in a `pixel-scene-v1` vertex table.
#[derive(Clone, Copy, Debug)]
pub struct PixelSceneVertex {
    pub position: [f32; 3],
    pub normal: [f32; 3],
    pub color: [f32; 4],
}

impl PartialEq for PixelSceneVertex {
    fn eq(&self, other: &Self) -> bool {
        f32_array_eq(&self.position, &other.position)
            && f32_array_eq(&self.normal, &other.normal)
            && f32_array_eq(&self.color, &other.color)
    }
}

impl Eq for PixelSceneVertex {}

/// Validated `pixel-scene-v1` command stream entry.
#[derive(Clone, Copy, Debug)]
pub enum PixelSceneCmd {
    BeginFrame {
        frame_id: u32,
        width: u32,
        height: u32,
        clear_rgba: [f32; 4],
    },
    SetCamera {
        view_proj: [f32; 16],
        light_dir: [f32; 3],
    },
    SetTransform {
        model: [f32; 16],
    },
    DrawMesh {
        mesh_id: PixelMeshId,
        material_mode: PixelMaterialMode,
        time_sec: f32,
    },
    DrawTriangles {
        vertex_offset: u32,
        vertex_count: u32,
        material_mode: PixelMaterialMode,
    },
    DrawRect {
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        rgba: [f32; 4],
    },
    DrawLine {
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        rgba: [f32; 4],
    },
    EndFrame,
}

impl PartialEq for PixelSceneCmd {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::BeginFrame {
                    frame_id: f1,
                    width: w1,
                    height: h1,
                    clear_rgba: c1,
                },
                Self::BeginFrame {
                    frame_id: f2,
                    width: w2,
                    height: h2,
                    clear_rgba: c2,
                },
            ) => f1 == f2 && w1 == w2 && h1 == h2 && f32_array_eq(c1, c2),
            (
                Self::SetCamera {
                    view_proj: vp1,
                    light_dir: l1,
                },
                Self::SetCamera {
                    view_proj: vp2,
                    light_dir: l2,
                },
            ) => f32_array_eq(vp1, vp2) && f32_array_eq(l1, l2),
            (Self::SetTransform { model: m1 }, Self::SetTransform { model: m2 }) => {
                f32_array_eq(m1, m2)
            }
            (
                Self::DrawMesh {
                    mesh_id: m1,
                    material_mode: mm1,
                    time_sec: t1,
                },
                Self::DrawMesh {
                    mesh_id: m2,
                    material_mode: mm2,
                    time_sec: t2,
                },
            ) => m1 == m2 && mm1 == mm2 && t1.to_bits() == t2.to_bits(),
            (
                Self::DrawTriangles {
                    vertex_offset: o1,
                    vertex_count: c1,
                    material_mode: mm1,
                },
                Self::DrawTriangles {
                    vertex_offset: o2,
                    vertex_count: c2,
                    material_mode: mm2,
                },
            ) => o1 == o2 && c1 == c2 && mm1 == mm2,
            (
                Self::DrawRect {
                    x: x1,
                    y: y1,
                    width: w1,
                    height: h1,
                    rgba: c1,
                },
                Self::DrawRect {
                    x: x2,
                    y: y2,
                    width: w2,
                    height: h2,
                    rgba: c2,
                },
            ) => {
                x1.to_bits() == x2.to_bits()
                    && y1.to_bits() == y2.to_bits()
                    && w1.to_bits() == w2.to_bits()
                    && h1.to_bits() == h2.to_bits()
                    && f32_array_eq(c1, c2)
            }
            (
                Self::DrawLine {
                    x0: ax0,
                    y0: ay0,
                    x1: ax1,
                    y1: ay1,
                    rgba: c1,
                },
                Self::DrawLine {
                    x0: bx0,
                    y0: by0,
                    x1: bx1,
                    y1: by1,
                    rgba: c2,
                },
            ) => {
                ax0.to_bits() == bx0.to_bits()
                    && ay0.to_bits() == by0.to_bits()
                    && ax1.to_bits() == bx1.to_bits()
                    && ay1.to_bits() == by1.to_bits()
                    && f32_array_eq(c1, c2)
            }
            (Self::EndFrame, Self::EndFrame) => true,
            _ => false,
        }
    }
}

impl Eq for PixelSceneCmd {}

/// Complete validated `pixel-scene-v1` frame ready for GPU or `Software2d` execution.
#[derive(Clone, Debug)]
pub struct PixelSceneFrame {
    pub frame_id: u32,
    pub width: u32,
    pub height: u32,
    pub clear_rgba: [f32; 4],
    pub vertices: Vec<PixelSceneVertex>,
    pub commands: Vec<PixelSceneCmd>,
}

impl PartialEq for PixelSceneFrame {
    fn eq(&self, other: &Self) -> bool {
        self.frame_id == other.frame_id
            && self.width == other.width
            && self.height == other.height
            && f32_array_eq(&self.clear_rgba, &other.clear_rgba)
            && self.vertices == other.vertices
            && self.commands == other.commands
    }
}

impl Eq for PixelSceneFrame {}

impl PixelSceneFrame {
    /// Validate every field, invariant, and resource cap of this frame.
    pub fn validate(&self) -> Result<(), PixelSceneError> {
        if self.commands.len() < 2 {
            return Err(PixelSceneError::TooFewCommands);
        }
        if self.commands.len() > MAX_PIXEL_SCENE_COMMANDS {
            return Err(PixelSceneError::TooManyCommands(self.commands.len()));
        }
        if self.vertices.len() > MAX_PIXEL_SCENE_VERTICES {
            return Err(PixelSceneError::TooManyVertices(self.vertices.len()));
        }
        if self.width == 0
            || self.height == 0
            || self.width > MAX_PIXEL_SCENE_DIM
            || self.height > MAX_PIXEL_SCENE_DIM
        {
            return Err(PixelSceneError::InvalidDimensions {
                width: self.width,
                height: self.height,
            });
        }
        validate_color(self.clear_rgba)?;
        for v in &self.vertices {
            validate_vec3(v.position)?;
            validate_vec3(v.normal)?;
            validate_color(v.color)?;
        }
        let last_idx = self.commands.len() - 1;
        let mut mesh_draws = 0usize;
        let mut total_tris = 0usize;
        let mut overlay_ops = 0usize;
        for (idx, cmd) in self.commands.iter().enumerate() {
            match *cmd {
                PixelSceneCmd::BeginFrame {
                    frame_id,
                    width,
                    height,
                    clear_rgba,
                } => {
                    if idx != 0 {
                        return Err(PixelSceneError::UnexpectedBeginFrame);
                    }
                    if frame_id != self.frame_id {
                        return Err(PixelSceneError::FrameIdMismatch {
                            expected: self.frame_id,
                            actual: frame_id,
                        });
                    }
                    if width != self.width
                        || height != self.height
                        || width == 0
                        || height == 0
                        || width > MAX_PIXEL_SCENE_DIM
                        || height > MAX_PIXEL_SCENE_DIM
                    {
                        return Err(PixelSceneError::InvalidDimensions { width, height });
                    }
                    validate_color(clear_rgba)?;
                }
                PixelSceneCmd::SetCamera {
                    view_proj,
                    light_dir,
                } => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    validate_mat4(view_proj)?;
                    let l = validate_vec3(light_dir)?;
                    let len_sq = l[0] * l[0] + l[1] * l[1] + l[2] * l[2];
                    if !len_sq.is_finite() || len_sq <= 1e-12 {
                        return Err(PixelSceneError::InvalidLightVector);
                    }
                }
                PixelSceneCmd::SetTransform { model } => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    validate_mat4(model)?;
                }
                PixelSceneCmd::DrawMesh {
                    mesh_id, time_sec, ..
                } => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    normalize_finite(time_sec)?;
                    mesh_draws = mesh_draws.saturating_add(1);
                    total_tris = total_tris.saturating_add(mesh_id.triangle_count());
                    if mesh_draws > MAX_PIXEL_SCENE_MESH_DRAWS
                        || total_tris > MAX_PIXEL_SCENE_TRIANGLES_PER_FRAME
                    {
                        return Err(PixelSceneError::WorkloadBudgetExceeded);
                    }
                }
                PixelSceneCmd::DrawTriangles {
                    vertex_offset,
                    vertex_count,
                    ..
                } => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    if vertex_count == 0 || !vertex_count.is_multiple_of(3) {
                        return Err(PixelSceneError::InvalidTriangleRange {
                            offset: vertex_offset,
                            count: vertex_count,
                            available: self.vertices.len(),
                        });
                    }
                    let end = (vertex_offset as usize).checked_add(vertex_count as usize);
                    if end.is_none_or(|e| e > self.vertices.len()) {
                        return Err(PixelSceneError::InvalidTriangleRange {
                            offset: vertex_offset,
                            count: vertex_count,
                            available: self.vertices.len(),
                        });
                    }
                    mesh_draws = mesh_draws.saturating_add(1);
                    total_tris = total_tris.saturating_add((vertex_count as usize) / 3);
                    if mesh_draws > MAX_PIXEL_SCENE_MESH_DRAWS
                        || total_tris > MAX_PIXEL_SCENE_TRIANGLES_PER_FRAME
                    {
                        return Err(PixelSceneError::WorkloadBudgetExceeded);
                    }
                }
                PixelSceneCmd::DrawRect {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                } => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    normalize_finite(x)?;
                    normalize_finite(y)?;
                    let w = normalize_finite(width)?;
                    let h = normalize_finite(height)?;
                    if w < 0.0 || h < 0.0 {
                        return Err(PixelSceneError::InvalidRectDimensions);
                    }
                    validate_color(rgba)?;
                    overlay_ops = overlay_ops.saturating_add(1);
                    if overlay_ops > MAX_PIXEL_SCENE_OVERLAY_OPS {
                        return Err(PixelSceneError::WorkloadBudgetExceeded);
                    }
                }
                PixelSceneCmd::DrawLine {
                    x0,
                    y0,
                    x1,
                    y1,
                    rgba,
                } => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    normalize_finite(x0)?;
                    normalize_finite(y0)?;
                    normalize_finite(x1)?;
                    normalize_finite(y1)?;
                    validate_color(rgba)?;
                    overlay_ops = overlay_ops.saturating_add(1);
                    if overlay_ops > MAX_PIXEL_SCENE_OVERLAY_OPS {
                        return Err(PixelSceneError::WorkloadBudgetExceeded);
                    }
                }
                PixelSceneCmd::EndFrame => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    if idx != last_idx {
                        return Err(PixelSceneError::UnexpectedEndFrame);
                    }
                }
            }
        }
        if !matches!(self.commands.first(), Some(PixelSceneCmd::BeginFrame { .. })) {
            return Err(PixelSceneError::MissingBeginFrame);
        }
        if !matches!(self.commands.last(), Some(PixelSceneCmd::EndFrame)) {
            return Err(PixelSceneError::MissingEndFrame);
        }
        Ok(())
    }

    /// Encode this frame into the canonical little-endian `pixel-scene-v1` wire payload.
    pub fn encode(&self) -> Result<Vec<u8>, PixelSceneError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            PIXEL_SCENE_HEADER_BYTES
                + self.vertices.len() * PIXEL_SCENE_VERTEX_BYTES
                + self.commands.len() * 36,
        );
        out.extend_from_slice(&PIXEL_SCENE_MAGIC);
        out.extend_from_slice(&PIXEL_SCENE_VERSION.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(self.commands.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.vertices.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());

        for v in &self.vertices {
            for &c in &v.position {
                out.extend_from_slice(&normalize_finite(c)?.to_le_bytes());
            }
            for &c in &v.normal {
                out.extend_from_slice(&normalize_finite(c)?.to_le_bytes());
            }
            for &c in &v.color {
                out.extend_from_slice(&normalize_finite(c)?.to_le_bytes());
            }
        }

        for cmd in &self.commands {
            match *cmd {
                PixelSceneCmd::BeginFrame {
                    frame_id,
                    width,
                    height,
                    clear_rgba,
                } => {
                    out.extend_from_slice(&[OP_BEGIN_FRAME, 0, 0, 0]);
                    out.extend_from_slice(&frame_id.to_le_bytes());
                    out.extend_from_slice(&width.to_le_bytes());
                    out.extend_from_slice(&height.to_le_bytes());
                    for c in clear_rgba {
                        out.extend_from_slice(&normalize_finite(c)?.to_le_bytes());
                    }
                }
                PixelSceneCmd::SetCamera {
                    view_proj,
                    light_dir,
                } => {
                    out.extend_from_slice(&[OP_SET_CAMERA, 0, 0, 0]);
                    for v in view_proj {
                        out.extend_from_slice(&normalize_finite(v)?.to_le_bytes());
                    }
                    for v in light_dir {
                        out.extend_from_slice(&normalize_finite(v)?.to_le_bytes());
                    }
                }
                PixelSceneCmd::SetTransform { model } => {
                    out.extend_from_slice(&[OP_SET_TRANSFORM, 0, 0, 0]);
                    for v in model {
                        out.extend_from_slice(&normalize_finite(v)?.to_le_bytes());
                    }
                }
                PixelSceneCmd::DrawMesh {
                    mesh_id,
                    material_mode,
                    time_sec,
                } => {
                    out.extend_from_slice(&[OP_DRAW_MESH, 0, 0, 0]);
                    out.extend_from_slice(&(mesh_id as u32).to_le_bytes());
                    out.extend_from_slice(&(material_mode as u32).to_le_bytes());
                    out.extend_from_slice(&normalize_finite(time_sec)?.to_le_bytes());
                }
                PixelSceneCmd::DrawTriangles {
                    vertex_offset,
                    vertex_count,
                    material_mode,
                } => {
                    out.extend_from_slice(&[OP_DRAW_TRIANGLES, 0, 0, 0]);
                    out.extend_from_slice(&vertex_offset.to_le_bytes());
                    out.extend_from_slice(&vertex_count.to_le_bytes());
                    out.extend_from_slice(&(material_mode as u32).to_le_bytes());
                }
                PixelSceneCmd::DrawRect {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                } => {
                    out.extend_from_slice(&[OP_DRAW_RECT, 0, 0, 0]);
                    for v in [x, y, width, height] {
                        out.extend_from_slice(&normalize_finite(v)?.to_le_bytes());
                    }
                    for c in rgba {
                        out.extend_from_slice(&normalize_finite(c)?.to_le_bytes());
                    }
                }
                PixelSceneCmd::DrawLine {
                    x0,
                    y0,
                    x1,
                    y1,
                    rgba,
                } => {
                    out.extend_from_slice(&[OP_DRAW_LINE, 0, 0, 0]);
                    for v in [x0, y0, x1, y1] {
                        out.extend_from_slice(&normalize_finite(v)?.to_le_bytes());
                    }
                    for c in rgba {
                        out.extend_from_slice(&normalize_finite(c)?.to_le_bytes());
                    }
                }
                PixelSceneCmd::EndFrame => {
                    out.extend_from_slice(&[OP_END_FRAME, 0, 0, 0]);
                }
            }
            if out.len() > MAX_PIXEL_SCENE_BYTES {
                return Err(PixelSceneError::PayloadTooLarge {
                    len: out.len(),
                    max: MAX_PIXEL_SCENE_BYTES,
                });
            }
        }
        Ok(out)
    }

    /// Strictly decode and validate an untrusted binary `pixel-scene-v1` payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, PixelSceneError> {
        if bytes.len() > MAX_PIXEL_SCENE_BYTES {
            return Err(PixelSceneError::PayloadTooLarge {
                len: bytes.len(),
                max: MAX_PIXEL_SCENE_BYTES,
            });
        }
        let mut r = Reader::new(bytes);
        let magic = r.take::<4>()?;
        if magic != PIXEL_SCENE_MAGIC {
            return Err(PixelSceneError::InvalidMagic);
        }
        let version = r.u16()?;
        if version != PIXEL_SCENE_VERSION {
            return Err(PixelSceneError::UnsupportedVersion(version));
        }
        let flags = r.u16()?;
        if flags != 0 {
            return Err(PixelSceneError::NonZeroHeaderFlags(flags));
        }
        let cmd_count = r.u32()? as usize;
        let vtx_count = r.u32()? as usize;
        let reserved = r.u32()?;
        if reserved != 0 {
            return Err(PixelSceneError::NonZeroReserved);
        }
        if cmd_count < 2 {
            return Err(PixelSceneError::TooFewCommands);
        }
        if cmd_count > MAX_PIXEL_SCENE_COMMANDS {
            return Err(PixelSceneError::TooManyCommands(cmd_count));
        }
        if vtx_count > MAX_PIXEL_SCENE_VERTICES {
            return Err(PixelSceneError::TooManyVertices(vtx_count));
        }
        let needed_vtx_bytes = vtx_count
            .checked_mul(PIXEL_SCENE_VERTEX_BYTES)
            .ok_or(PixelSceneError::Truncated)?;
        if r.remaining() < needed_vtx_bytes {
            return Err(PixelSceneError::Truncated);
        }

        let mut vertices = Vec::with_capacity(vtx_count);
        for _ in 0..vtx_count {
            let position = validate_vec3([r.f32()?, r.f32()?, r.f32()?])?;
            let normal = validate_vec3([r.f32()?, r.f32()?, r.f32()?])?;
            let color = validate_color([r.f32()?, r.f32()?, r.f32()?, r.f32()?])?;
            vertices.push(PixelSceneVertex {
                position,
                normal,
                color,
            });
        }

        let mut commands = Vec::with_capacity(cmd_count);
        let mut header_begin: Option<(u32, u32, u32, [f32; 4])> = None;

        for idx in 0..cmd_count {
            let tag = r.take::<4>()?;
            if tag[1] != 0 || tag[2] != 0 || tag[3] != 0 {
                return Err(PixelSceneError::NonZeroReserved);
            }
            let cmd = match tag[0] {
                OP_BEGIN_FRAME => {
                    if idx != 0 {
                        return Err(PixelSceneError::UnexpectedBeginFrame);
                    }
                    let frame_id = r.u32()?;
                    let width = r.u32()?;
                    let height = r.u32()?;
                    if width == 0
                        || height == 0
                        || width > MAX_PIXEL_SCENE_DIM
                        || height > MAX_PIXEL_SCENE_DIM
                    {
                        return Err(PixelSceneError::InvalidDimensions { width, height });
                    }
                    let clear_rgba = validate_color([r.f32()?, r.f32()?, r.f32()?, r.f32()?])?;
                    header_begin = Some((frame_id, width, height, clear_rgba));
                    PixelSceneCmd::BeginFrame {
                        frame_id,
                        width,
                        height,
                        clear_rgba,
                    }
                }
                OP_SET_CAMERA => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    let mut view_proj = [0.0f32; 16];
                    for slot in &mut view_proj {
                        *slot = normalize_finite(r.f32()?)?;
                    }
                    let light_dir = validate_vec3([r.f32()?, r.f32()?, r.f32()?])?;
                    let len_sq = light_dir[0] * light_dir[0]
                        + light_dir[1] * light_dir[1]
                        + light_dir[2] * light_dir[2];
                    if !len_sq.is_finite() || len_sq <= 1e-12 {
                        return Err(PixelSceneError::InvalidLightVector);
                    }
                    PixelSceneCmd::SetCamera {
                        view_proj,
                        light_dir,
                    }
                }
                OP_SET_TRANSFORM => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    let mut model = [0.0f32; 16];
                    for slot in &mut model {
                        *slot = normalize_finite(r.f32()?)?;
                    }
                    PixelSceneCmd::SetTransform { model }
                }
                OP_DRAW_MESH => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    let raw_mesh = r.u32()?;
                    let raw_mat = r.u32()?;
                    let time_sec = normalize_finite(r.f32()?)?;
                    let mesh_id = PixelMeshId::from_u32(raw_mesh)
                        .ok_or(PixelSceneError::InvalidMeshId(raw_mesh))?;
                    let material_mode = PixelMaterialMode::from_u32(raw_mat)
                        .ok_or(PixelSceneError::InvalidMaterialMode(raw_mat))?;
                    PixelSceneCmd::DrawMesh {
                        mesh_id,
                        material_mode,
                        time_sec,
                    }
                }
                OP_DRAW_TRIANGLES => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    let vertex_offset = r.u32()?;
                    let vertex_count = r.u32()?;
                    let raw_mat = r.u32()?;
                    let material_mode = PixelMaterialMode::from_u32(raw_mat)
                        .ok_or(PixelSceneError::InvalidMaterialMode(raw_mat))?;
                    if vertex_count == 0
                        || !vertex_count.is_multiple_of(3)
                        || (vertex_offset as usize)
                            .checked_add(vertex_count as usize)
                            .is_none_or(|end| end > vertices.len())
                    {
                        return Err(PixelSceneError::InvalidTriangleRange {
                            offset: vertex_offset,
                            count: vertex_count,
                            available: vertices.len(),
                        });
                    }
                    PixelSceneCmd::DrawTriangles {
                        vertex_offset,
                        vertex_count,
                        material_mode,
                    }
                }
                OP_DRAW_RECT => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    let x = normalize_finite(r.f32()?)?;
                    let y = normalize_finite(r.f32()?)?;
                    let width = normalize_finite(r.f32()?)?;
                    let height = normalize_finite(r.f32()?)?;
                    if width < 0.0 || height < 0.0 {
                        return Err(PixelSceneError::InvalidRectDimensions);
                    }
                    let rgba = validate_color([r.f32()?, r.f32()?, r.f32()?, r.f32()?])?;
                    PixelSceneCmd::DrawRect {
                        x,
                        y,
                        width,
                        height,
                        rgba,
                    }
                }
                OP_DRAW_LINE => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    let x0 = normalize_finite(r.f32()?)?;
                    let y0 = normalize_finite(r.f32()?)?;
                    let x1 = normalize_finite(r.f32()?)?;
                    let y1 = normalize_finite(r.f32()?)?;
                    let rgba = validate_color([r.f32()?, r.f32()?, r.f32()?, r.f32()?])?;
                    PixelSceneCmd::DrawLine {
                        x0,
                        y0,
                        x1,
                        y1,
                        rgba,
                    }
                }
                OP_END_FRAME => {
                    if idx == 0 {
                        return Err(PixelSceneError::MissingBeginFrame);
                    }
                    if idx + 1 != cmd_count {
                        return Err(PixelSceneError::UnexpectedEndFrame);
                    }
                    PixelSceneCmd::EndFrame
                }
                other => return Err(PixelSceneError::InvalidOpcode(other)),
            };
            commands.push(cmd);
        }

        if r.remaining() != 0 {
            return Err(PixelSceneError::TrailingBytes(r.remaining()));
        }
        let (frame_id, width, height, clear_rgba) =
            header_begin.ok_or(PixelSceneError::MissingBeginFrame)?;
        if !matches!(commands.last(), Some(PixelSceneCmd::EndFrame)) {
            return Err(PixelSceneError::MissingEndFrame);
        }

        let frame = Self {
            frame_id,
            width,
            height,
            clear_rgba,
            vertices,
            commands,
        };
        frame.validate()?;
        Ok(frame)
    }

    /// Decode and verify that the payload's `BeginFrame.frame_id` matches `expected_frame_id`.
    pub fn decode_checked(bytes: &[u8], expected_frame_id: u32) -> Result<Self, PixelSceneError> {
        let frame = Self::decode(bytes)?;
        if frame.frame_id != expected_frame_id {
            return Err(PixelSceneError::FrameIdMismatch {
                expected: expected_frame_id,
                actual: frame.frame_id,
            });
        }
        Ok(frame)
    }
}

/// Ergonomic builder for constructing valid `pixel-scene-v1` frames in guests and tests.
#[derive(Clone, Debug)]
pub struct PixelSceneBuilder {
    frame_id: u32,
    width: u32,
    height: u32,
    clear_rgba: [f32; 4],
    vertices: Vec<PixelSceneVertex>,
    commands: Vec<PixelSceneCmd>,
}

impl PixelSceneBuilder {
    pub fn new(frame_id: u32, width: u32, height: u32, clear_rgba: [f32; 4]) -> Self {
        Self {
            frame_id,
            width,
            height,
            clear_rgba,
            vertices: Vec::new(),
            commands: vec![PixelSceneCmd::BeginFrame {
                frame_id,
                width,
                height,
                clear_rgba,
            }],
        }
    }

    pub fn set_camera(&mut self, view_proj: [f32; 16], light_dir: [f32; 3]) -> &mut Self {
        self.commands.push(PixelSceneCmd::SetCamera {
            view_proj,
            light_dir,
        });
        self
    }

    pub fn set_transform(&mut self, model: [f32; 16]) -> &mut Self {
        self.commands.push(PixelSceneCmd::SetTransform { model });
        self
    }

    pub fn draw_mesh(
        &mut self,
        mesh_id: PixelMeshId,
        material_mode: PixelMaterialMode,
        time_sec: f32,
    ) -> &mut Self {
        self.commands.push(PixelSceneCmd::DrawMesh {
            mesh_id,
            material_mode,
            time_sec,
        });
        self
    }

    pub fn draw_triangles(
        &mut self,
        verts: &[PixelSceneVertex],
        material_mode: PixelMaterialMode,
    ) -> &mut Self {
        let offset = self.vertices.len() as u32;
        self.vertices.extend_from_slice(verts);
        self.commands.push(PixelSceneCmd::DrawTriangles {
            vertex_offset: offset,
            vertex_count: verts.len() as u32,
            material_mode,
        });
        self
    }

    pub fn draw_rect(
        &mut self,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        rgba: [f32; 4],
    ) -> &mut Self {
        self.commands.push(PixelSceneCmd::DrawRect {
            x,
            y,
            width,
            height,
            rgba,
        });
        self
    }

    pub fn draw_line(
        &mut self,
        x0: f32,
        y0: f32,
        x1: f32,
        y1: f32,
        rgba: [f32; 4],
    ) -> &mut Self {
        self.commands.push(PixelSceneCmd::DrawLine {
            x0,
            y0,
            x1,
            y1,
            rgba,
        });
        self
    }

    pub fn finish(mut self) -> PixelSceneFrame {
        self.commands.push(PixelSceneCmd::EndFrame);
        PixelSceneFrame {
            frame_id: self.frame_id,
            width: self.width,
            height: self.height,
            clear_rgba: self.clear_rgba,
            vertices: self.vertices,
            commands: self.commands,
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn take<const N: usize>(&mut self) -> Result<[u8; N], PixelSceneError> {
        let end = self.pos.checked_add(N).ok_or(PixelSceneError::Truncated)?;
        if end > self.bytes.len() {
            return Err(PixelSceneError::Truncated);
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(out)
    }

    fn u16(&mut self) -> Result<u16, PixelSceneError> {
        Ok(u16::from_le_bytes(self.take::<2>()?))
    }

    fn u32(&mut self) -> Result<u32, PixelSceneError> {
        Ok(u32::from_le_bytes(self.take::<4>()?))
    }

    fn f32(&mut self) -> Result<f32, PixelSceneError> {
        Ok(f32::from_le_bytes(self.take::<4>()?))
    }
}

/// Column-major 4x4 identity matrix.
pub const fn mat4_identity() -> [f32; 16] {
    [
        1.0, 0.0, 0.0, 0.0, //
        0.0, 1.0, 0.0, 0.0, //
        0.0, 0.0, 1.0, 0.0, //
        0.0, 0.0, 0.0, 1.0,
    ]
}

/// Multiply two column-major 4x4 matrices (`a * b`).
pub fn mat4_mul(a: [f32; 16], b: [f32; 16]) -> [f32; 16] {
    let mut out = [0.0f32; 16];
    for col in 0..4 {
        for row in 0..4 {
            let mut sum = 0.0f32;
            for k in 0..4 {
                sum += a[k * 4 + row] * b[col * 4 + k];
            }
            out[col * 4 + row] = sum;
        }
    }
    out
}

/// Right-handed perspective projection mapping depth to `[0, 1]` (WebGPU/wgpu NDC).
pub fn mat4_perspective(fov_y_rad: f32, aspect: f32, near: f32, far: f32) -> [f32; 16] {
    let f = 1.0 / (fov_y_rad * 0.5).tan();
    let aspect = aspect.max(1e-4);
    let nf = 1.0 / (near - far);
    [
        f / aspect,
        0.0,
        0.0,
        0.0,
        0.0,
        f,
        0.0,
        0.0,
        0.0,
        0.0,
        far * nf,
        -1.0,
        0.0,
        0.0,
        far * near * nf,
        0.0,
    ]
}

/// Right-handed look-at view matrix.
pub fn mat4_look_at(eye: [f32; 3], target: [f32; 3], up: [f32; 3]) -> [f32; 16] {
    let f = normalize3([target[0] - eye[0], target[1] - eye[1], target[2] - eye[2]]);
    let s = normalize3(cross3(f, up));
    let u = cross3(s, f);
    [
        s[0],
        u[0],
        -f[0],
        0.0,
        s[1],
        u[1],
        -f[1],
        0.0,
        s[2],
        u[2],
        -f[2],
        0.0,
        -dot3(s, eye),
        -dot3(u, eye),
        dot3(f, eye),
        1.0,
    ]
}

/// Column-major 4x4 rotation around X axis.
pub fn mat4_rotation_x(rad: f32) -> [f32; 16] {
    let (s, c) = rad.sin_cos();
    [
        1.0, 0.0, 0.0, 0.0, //
        0.0, c, s, 0.0, //
        0.0, -s, c, 0.0, //
        0.0, 0.0, 0.0, 1.0,
    ]
}

/// Column-major 4x4 rotation around Y axis.
pub fn mat4_rotation_y(rad: f32) -> [f32; 16] {
    let (s, c) = rad.sin_cos();
    [
        c, 0.0, -s, 0.0, //
        0.0, 1.0, 0.0, 0.0, //
        s, 0.0, c, 0.0, //
        0.0, 0.0, 0.0, 1.0,
    ]
}

/// Column-major 4x4 translation matrix.
pub fn mat4_translation(tx: f32, ty: f32, tz: f32) -> [f32; 16] {
    [
        1.0, 0.0, 0.0, 0.0, //
        0.0, 1.0, 0.0, 0.0, //
        0.0, 0.0, 1.0, 0.0, //
        tx, ty, tz, 1.0,
    ]
}

/// Column-major 4x4 uniform/non-uniform scale matrix.
pub fn mat4_scale(sx: f32, sy: f32, sz: f32) -> [f32; 16] {
    [
        sx, 0.0, 0.0, 0.0, //
        0.0, sy, 0.0, 0.0, //
        0.0, 0.0, sz, 0.0, //
        0.0, 0.0, 0.0, 1.0,
    ]
}

#[inline]
pub fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

#[inline]
pub fn cross3(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    ]
}

#[inline]
pub fn normalize3(v: [f32; 3]) -> [f32; 3] {
    let len = (v[0] * v[0] + v[1] * v[1] + v[2] * v[2]).sqrt();
    if len <= 1e-8 || !len.is_finite() {
        [0.0, 0.0, 1.0]
    } else {
        [v[0] / len, v[1] / len, v[2] / len]
    }
}

/// Build an orbit camera `view_proj` matrix targeting the origin.
pub fn orbit_view_proj(width: u32, height: u32, yaw: f32, pitch: f32, distance: f32) -> [f32; 16] {
    let pitch = pitch.clamp(-1.35, 1.35);
    let dist = distance.clamp(1.6, 12.0);
    let eye = [
        dist * pitch.cos() * yaw.sin(),
        dist * pitch.sin(),
        dist * pitch.cos() * yaw.cos(),
    ];
    let aspect = (width.max(1) as f32) / (height.max(1) as f32);
    let proj = mat4_perspective(45.0_f32.to_radians(), aspect, 0.1, 50.0);
    let view = mat4_look_at(eye, [0.0, 0.0, 0.0], [0.0, 1.0, 0.0]);
    mat4_mul(proj, view)
}

/// Convert packed `0x00RRGGBB` to normalized RGBA `[r, g, b, 1.0]`.
pub fn rgb24_to_rgba_f32(rgb: u32) -> [f32; 4] {
    [
        ((rgb >> 16) & 0xff) as f32 / 255.0,
        ((rgb >> 8) & 0xff) as f32 / 255.0,
        (rgb & 0xff) as f32 / 255.0,
        1.0,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_encode_decode_full_command_set() {
        let vp = orbit_view_proj(640, 480, 0.5, 0.3, 3.6);
        let model = mat4_rotation_y(0.8);
        let mut b = PixelSceneBuilder::new(7, 640, 480, rgb24_to_rgba_f32(0x297268));
        b.set_camera(vp, [0.4, 0.8, 0.5])
            .set_transform(model)
            .draw_mesh(PixelMeshId::Torus, PixelMaterialMode::Lit, 1.25)
            .draw_triangles(
                &[
                    PixelSceneVertex {
                        position: [0.0, 0.5, 0.0],
                        normal: [0.0, 0.0, 1.0],
                        color: [1.0, 0.8, 0.2, 1.0],
                    },
                    PixelSceneVertex {
                        position: [-0.5, -0.5, 0.0],
                        normal: [0.0, 0.0, 1.0],
                        color: [0.2, 0.9, 0.6, 1.0],
                    },
                    PixelSceneVertex {
                        position: [0.5, -0.5, 0.0],
                        normal: [0.0, 0.0, 1.0],
                        color: [0.2, 0.5, 1.0, 1.0],
                    },
                ],
                PixelMaterialMode::Normals,
            )
            .draw_rect(12.0, 420.0, 220.0, 32.0, [0.1, 0.15, 0.2, 0.85])
            .draw_line(16.0, 444.0, 224.0, 430.0, [0.9, 0.75, 0.45, 1.0]);
        let frame = b.finish();
        let bytes = frame.encode().expect("encode valid scene");
        let decoded = PixelSceneFrame::decode_checked(&bytes, 7).expect("decode valid scene");
        assert_eq!(decoded, frame);
        assert_eq!(
            PixelSceneFrame::decode_checked(&bytes, 8).unwrap_err(),
            PixelSceneError::FrameIdMismatch {
                expected: 8,
                actual: 7
            }
        );
    }

    #[test]
    fn rejects_nan_inf_oversized_oob_and_malformed_payloads() {
        // Oversized payload -> E2BIG
        let huge = vec![0u8; MAX_PIXEL_SCENE_BYTES + 1];
        let err = PixelSceneFrame::decode(&huge).unwrap_err();
        assert_eq!(err.to_errno(), Errno::E2BIG);

        // NaN in camera matrix
        let mut bad_vp = mat4_identity();
        bad_vp[5] = f32::NAN;
        let mut b = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0]);
        b.set_camera(bad_vp, [0.0, 1.0, 0.0]);
        assert_eq!(
            b.finish().encode().unwrap_err(),
            PixelSceneError::NonFiniteFloat
        );

        // Inf in DrawRect
        let mut b = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0]);
        b.draw_rect(0.0, f32::INFINITY, 10.0, 10.0, [1.0, 1.0, 1.0, 1.0]);
        assert_eq!(
            b.finish().encode().unwrap_err(),
            PixelSceneError::NonFiniteFloat
        );

        // Trailing bytes rejected fail-closed
        let valid = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0])
            .finish()
            .encode()
            .unwrap();
        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            PixelSceneFrame::decode(&trailing).unwrap_err(),
            PixelSceneError::TrailingBytes(1)
        );

        // Out-of-bounds triangle vertex range rejected
        let mut bad_tri = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0]).finish();
        bad_tri.commands.insert(
            1,
            PixelSceneCmd::DrawTriangles {
                vertex_offset: 0,
                vertex_count: 3,
                material_mode: PixelMaterialMode::Lit,
            },
        );
        assert!(matches!(
            bad_tri.validate(),
            Err(PixelSceneError::InvalidTriangleRange { .. })
        ));

        // Unknown mesh ID in raw bytes rejected
        let mut raw = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0]);
        raw.draw_mesh(PixelMeshId::Torus, PixelMaterialMode::Lit, 0.0);
        let mut raw_bytes = raw.finish().encode().unwrap();
        // Header (20) + BeginFrame (4+28=32) + DrawMesh tag (4) = offset 56 is mesh_id
        raw_bytes[56..60].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            PixelSceneFrame::decode(&raw_bytes).unwrap_err(),
            PixelSceneError::InvalidMeshId(99)
        );

        // Non-zero flags in header rejected
        let mut flagged = valid.clone();
        flagged[6..8].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(
            PixelSceneFrame::decode(&flagged).unwrap_err(),
            PixelSceneError::NonZeroHeaderFlags(1)
        );

        // Aggregate triangle workload budget exceeded -> E2BIG (8 toruses = 18,432 tris > 16,384)
        let mut heavy = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0]);
        for _ in 0..8 {
            heavy.draw_mesh(PixelMeshId::Torus, PixelMaterialMode::Lit, 0.0);
        }
        let heavy_err = heavy.finish().validate().unwrap_err();
        assert_eq!(heavy_err, PixelSceneError::WorkloadBudgetExceeded);
        assert_eq!(heavy_err.to_errno(), Errno::E2BIG);

        // Aggregate mesh-draw cap exceeded -> E2BIG (65 cubes > 64)
        let mut many_cubes = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0]);
        for _ in 0..=MAX_PIXEL_SCENE_MESH_DRAWS {
            many_cubes.draw_mesh(PixelMeshId::Cube, PixelMaterialMode::Lit, 0.0);
        }
        assert_eq!(
            many_cubes.finish().validate().unwrap_err(),
            PixelSceneError::WorkloadBudgetExceeded
        );

        // Aggregate overlay op cap exceeded -> E2BIG (1025 rects > 1024)
        let mut many_rects = PixelSceneBuilder::new(1, 320, 240, [0.1, 0.2, 0.3, 1.0]);
        for _ in 0..=MAX_PIXEL_SCENE_OVERLAY_OPS {
            many_rects.draw_rect(0.0, 0.0, 4.0, 4.0, [1.0, 1.0, 1.0, 1.0]);
        }
        assert_eq!(
            many_rects.finish().validate().unwrap_err(),
            PixelSceneError::WorkloadBudgetExceeded
        );
    }
}
