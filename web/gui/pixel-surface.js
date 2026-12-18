// Runs on the owning process Worker. A latched GPU canvas is disposable.
// Supports legacy `gui_paint(id, gen, color)` AND upgraded `pixel-scene-v1` (`gui_submit`)
// with generation-pinned `resize`, strict bounds/NaN validation, max 2 frames in flight,
// host-owned WebGPU pipelines, and deterministic Canvas2D 3D+2D fallback.

const MAX_PIXEL_SCENE_BYTES = 256 * 1024;
const MAX_PIXEL_SCENE_COMMANDS = 2048;
const MAX_PIXEL_SCENE_VERTICES = 4096;
const MAX_PIXEL_SCENE_MESH_DRAWS = 64;
const MAX_PIXEL_SCENE_TRIANGLES_PER_FRAME = 16384;
const MAX_PIXEL_SCENE_OVERLAY_OPS = 1024;
const TORUS_TRIANGLE_COUNT = 2304;
const CUBE_TRIANGLE_COUNT = 12;
const MAX_PIXEL_SCENE_DIM = 8192;
const MAX_PIXEL_SCENE_IN_FLIGHT = 2;

const OP_BEGIN_FRAME = 1;
const OP_SET_CAMERA = 2;
const OP_SET_TRANSFORM = 3;
const OP_DRAW_MESH = 4;
const OP_DRAW_TRIANGLES = 5;
const OP_DRAW_RECT = 6;
const OP_DRAW_LINE = 7;
const OP_END_FRAME = 8;

const ERR_E2BIG = 1;
const ERR_EACCES = 2;
const ERR_EAGAIN = 6;
const ERR_EINVAL = 28;
const ERR_EPROTONOSUPPORT = 66;
const ERR_ESTALE = 72;

const MESH_WGSL = `
struct MeshUniforms {
  view_proj: mat4x4<f32>,
  model: mat4x4<f32>,
  light_dir_and_mode: vec4<f32>,
  time_and_params: vec4<f32>,
};
@group(0) @binding(0) var<uniform> u: MeshUniforms;
struct VertexIn {
  @location(0) position: vec3<f32>,
  @location(1) normal: vec3<f32>,
  @location(2) color: vec4<f32>,
  @location(3) uv: vec2<f32>,
};
struct VertexOut {
  @builtin(position) clip_position: vec4<f32>,
  @location(0) world_normal: vec3<f32>,
  @location(1) world_pos: vec3<f32>,
  @location(2) color: vec4<f32>,
  @location(3) uv: vec2<f32>,
};
@vertex fn vs_main(v: VertexIn) -> VertexOut {
  var out: VertexOut;
  let wp = u.model * vec4<f32>(v.position, 1.0);
  out.clip_position = u.view_proj * wp;
  out.world_pos = wp.xyz;
  let n = u.model[0].xyz * v.normal.x + u.model[1].xyz * v.normal.y + u.model[2].xyz * v.normal.z;
  out.world_normal = n / max(length(n), 1e-5);
  out.color = v.color;
  out.uv = v.uv;
  return out;
}
@fragment fn fs_main(in: VertexOut, @builtin(front_facing) ff: bool) -> @location(0) vec4<f32> {
  var n = normalize(in.world_normal);
  if (!ff) { n = -n; }
  let mode = u.light_dir_and_mode.w;
  if (mode > 0.5 && mode < 1.5) { return vec4<f32>(n * 0.5 + vec3<f32>(0.5), in.color.a); }
  let light_dir = normalize(u.light_dir_and_mode.xyz);
  let view_dir = normalize(vec3<f32>(0.0, 0.4, 3.6) - in.world_pos);
  let half_vec = normalize(light_dir + view_dir);
  let ndotl = max(dot(n, light_dir), 0.0);
  let rim = pow(1.0 - max(dot(n, view_dir), 0.0), 2.5);
  let spec = pow(max(dot(n, half_vec), 0.0), 32.0);
  let hemi = 0.22 + 0.14 * (n.y * 0.5 + 0.5);
  let shimmer = 0.06 * sin(in.world_pos.x * 4.0 + in.world_pos.y * 3.0 + u.time_and_params.x * 2.2);
  if (mode >= 1.5) {
    let gx = abs(fract(in.uv.x * 12.0) - 0.5);
    let gy = abs(fract(in.uv.y * 12.0) - 0.5);
    let edge = step(0.42, max(gx, gy));
    let core = in.color.rgb * (0.16 + 0.35 * ndotl);
    let wire = vec3<f32>(0.42, 0.92, 0.84) + vec3<f32>(0.25, 0.18, 0.05) * rim;
    return vec4<f32>(clamp(mix(core, wire, edge), vec3<f32>(0.0), vec3<f32>(1.0)), in.color.a);
  }
  let base = in.color.rgb * (hemi + 0.78 * ndotl + shimmer);
  let hi = vec3<f32>(0.96, 0.90, 0.76) * (0.32 * spec + 0.18 * rim);
  return vec4<f32>(clamp(base + hi, vec3<f32>(0.0), vec3<f32>(1.0)), in.color.a);
}
`;

const OVERLAY_WGSL = `
struct OverlayUniforms { viewport_px: vec4<f32>, };
@group(0) @binding(0) var<uniform> u: OverlayUniforms;
struct VertexIn { @location(0) position_px: vec2<f32>, @location(1) color: vec4<f32>, };
struct VertexOut { @builtin(position) clip_position: vec4<f32>, @location(0) color: vec4<f32>, };
@vertex fn vs_main(v: VertexIn) -> VertexOut {
  var out: VertexOut;
  out.clip_position = vec4<f32>(
    (v.position_px.x * u.viewport_px.z) * 2.0 - 1.0,
    1.0 - (v.position_px.y * u.viewport_px.w) * 2.0,
    0.0, 1.0,
  );
  out.color = v.color;
  return out;
}
@fragment fn fs_main(in: VertexOut) -> @location(0) vec4<f32> { return in.color; }
`;

function buildProceduralMeshes() {
  // Torus (24x12 segments for crisp browser Canvas2D + WebGPU parity)
  const torusVerts = [];
  const torusIdx = [];
  const majorSegs = 28, minorSegs = 14, majorR = 0.85, minorR = 0.34;
  for (let i = 0; i <= majorSegs; i++) {
    const u = i / majorSegs, theta = u * Math.PI * 2;
    const st = Math.sin(theta), ct = Math.cos(theta);
    for (let j = 0; j <= minorSegs; j++) {
      const v = j / minorSegs, phi = v * Math.PI * 2;
      const sp = Math.sin(phi), cp = Math.cos(phi);
      const rad = majorR + minorR * cp;
      const mix = 0.5 + 0.5 * Math.sin(theta + phi * 0.5);
      torusVerts.push(
        rad * ct, minorR * sp, rad * st,
        cp * ct, sp, cp * st,
        Math.min(1, Math.max(0, 0.17 + 0.72 * mix)),
        Math.min(1, Math.max(0, 0.58 + 0.24 * (0.5 + 0.5 * cp))),
        Math.min(1, Math.max(0, 0.62 - 0.26 * mix)),
        1.0,
        u, v,
      );
    }
  }
  const stride = minorSegs + 1;
  for (let i = 0; i < majorSegs; i++) {
    for (let j = 0; j < minorSegs; j++) {
      const a = i * stride + j, b = (i + 1) * stride + j;
      const c = (i + 1) * stride + j + 1, d = i * stride + j + 1;
      torusIdx.push(a, b, c, a, c, d);
    }
  }

  // Cube (6 faces x 4 vertices)
  const h = 0.78;
  const faces = [
    [[0, 0, 1], [[-h, -h, h], [h, -h, h], [h, h, h], [-h, h, h]], [0.20, 0.68, 0.64, 1]],
    [[0, 0, -1], [[h, -h, -h], [-h, -h, -h], [-h, h, -h], [h, h, -h]], [0.89, 0.74, 0.45, 1]],
    [[1, 0, 0], [[h, -h, h], [h, -h, -h], [h, h, -h], [h, h, h]], [0.88, 0.45, 0.36, 1]],
    [[-1, 0, 0], [[-h, -h, -h], [-h, -h, h], [-h, h, h], [-h, h, -h]], [0.34, 0.62, 0.88, 1]],
    [[0, 1, 0], [[-h, h, h], [h, h, h], [h, h, -h], [-h, h, -h]], [0.45, 0.84, 0.66, 1]],
    [[0, -1, 0], [[-h, -h, -h], [h, -h, -h], [h, -h, h], [-h, -h, h]], [0.36, 0.44, 0.56, 1]],
  ];
  const uvs = [[0, 1], [1, 1], [1, 0], [0, 0]];
  const cubeVerts = [], cubeIdx = [];
  for (const [n, corners, col] of faces) {
    const base = cubeVerts.length / 12;
    for (let k = 0; k < 4; k++) {
      const p = corners[k], uv = uvs[k];
      cubeVerts.push(p[0], p[1], p[2], n[0], n[1], n[2], col[0], col[1], col[2], col[3], uv[0], uv[1]);
    }
    cubeIdx.push(base, base + 1, base + 2, base, base + 2, base + 3);
  }
  return [
    { vertices: new Float32Array(torusVerts), indices: new Uint32Array(torusIdx) },
    { vertices: new Float32Array(cubeVerts), indices: new Uint32Array(cubeIdx) },
  ];
}

const PROCEDURAL_MESHES = buildProceduralMeshes();

function isColor(v) { return Number.isFinite(v) && v >= 0 && v <= 1; }

export function decodePixelSceneV1(bytes, expectedFrameId = null) {
  if (!(bytes instanceof Uint8Array)) return { err: ERR_EINVAL };
  if (bytes.byteLength > MAX_PIXEL_SCENE_BYTES) return { err: ERR_E2BIG };
  if (bytes.byteLength < 20) return { err: ERR_EINVAL };
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes[0] !== 0x4f || bytes[1] !== 0x53 || bytes[2] !== 0x50 || bytes[3] !== 0x53) {
    return { err: ERR_EINVAL };
  }
  const version = dv.getUint16(4, true);
  if (version !== 1) return { err: ERR_EPROTONOSUPPORT };
  const flags = dv.getUint16(6, true);
  if (flags !== 0) return { err: ERR_EINVAL };
  const cmdCount = dv.getUint32(8, true);
  const vtxCount = dv.getUint32(12, true);
  const reserved = dv.getUint32(16, true);
  if (reserved !== 0 || cmdCount < 2 || cmdCount > MAX_PIXEL_SCENE_COMMANDS || vtxCount > MAX_PIXEL_SCENE_VERTICES) {
    return { err: ERR_EINVAL };
  }
  let pos = 20;
  if (pos + vtxCount * 40 > bytes.byteLength) return { err: ERR_EINVAL };
  const vertices = new Float32Array(vtxCount * 10);
  for (let i = 0; i < vtxCount; i++) {
    const base = i * 10;
    for (let k = 0; k < 10; k++) {
      const f = dv.getFloat32(pos, true);
      pos += 4;
      if (!Number.isFinite(f)) return { err: ERR_EINVAL };
      if (k >= 6 && !isColor(f)) return { err: ERR_EINVAL };
      vertices[base + k] = f === 0 ? 0 : f;
    }
  }
  const commands = [];
  let begin = null;
  let meshDraws = 0, totalTris = 0, overlayOps = 0;
  for (let idx = 0; idx < cmdCount; idx++) {
    if (pos + 4 > bytes.byteLength) return { err: ERR_EINVAL };
    const op = bytes[pos];
    if (bytes[pos + 1] !== 0 || bytes[pos + 2] !== 0 || bytes[pos + 3] !== 0) return { err: ERR_EINVAL };
    pos += 4;
    if (op === OP_BEGIN_FRAME) {
      if (idx !== 0 || pos + 28 > bytes.byteLength) return { err: ERR_EINVAL };
      const frameId = dv.getUint32(pos, true);
      const width = dv.getUint32(pos + 4, true);
      const height = dv.getUint32(pos + 8, true);
      const clear = [
        dv.getFloat32(pos + 12, true), dv.getFloat32(pos + 16, true),
        dv.getFloat32(pos + 20, true), dv.getFloat32(pos + 24, true),
      ];
      pos += 28;
      if (width < 1 || height < 1 || width > MAX_PIXEL_SCENE_DIM || height > MAX_PIXEL_SCENE_DIM) return { err: ERR_EINVAL };
      if (!clear.every(isColor)) return { err: ERR_EINVAL };
      begin = { frameId, width, height, clear };
      commands.push({ op, frameId, width, height, clear });
    } else if (op === OP_SET_CAMERA) {
      if (idx === 0 || pos + 76 > bytes.byteLength) return { err: ERR_EINVAL };
      const viewProj = new Float32Array(16);
      for (let k = 0; k < 16; k++) {
        const f = dv.getFloat32(pos, true); pos += 4;
        if (!Number.isFinite(f)) return { err: ERR_EINVAL };
        viewProj[k] = f;
      }
      const lightDir = [dv.getFloat32(pos, true), dv.getFloat32(pos + 4, true), dv.getFloat32(pos + 8, true)];
      pos += 12;
      const lenSq = lightDir[0] ** 2 + lightDir[1] ** 2 + lightDir[2] ** 2;
      if (!lightDir.every(Number.isFinite) || !Number.isFinite(lenSq) || lenSq <= 1e-12) return { err: ERR_EINVAL };
      commands.push({ op, viewProj, lightDir });
    } else if (op === OP_SET_TRANSFORM) {
      if (idx === 0 || pos + 64 > bytes.byteLength) return { err: ERR_EINVAL };
      const model = new Float32Array(16);
      for (let k = 0; k < 16; k++) {
        const f = dv.getFloat32(pos, true); pos += 4;
        if (!Number.isFinite(f)) return { err: ERR_EINVAL };
        model[k] = f;
      }
      commands.push({ op, model });
    } else if (op === OP_DRAW_MESH) {
      if (idx === 0 || pos + 12 > bytes.byteLength) return { err: ERR_EINVAL };
      const meshId = dv.getUint32(pos, true);
      const materialMode = dv.getUint32(pos + 4, true);
      const timeSec = dv.getFloat32(pos + 8, true);
      pos += 12;
      if (meshId > 1 || materialMode > 2 || !Number.isFinite(timeSec)) return { err: ERR_EINVAL };
      meshDraws++;
      totalTris += meshId === 0 ? TORUS_TRIANGLE_COUNT : CUBE_TRIANGLE_COUNT;
      if (meshDraws > MAX_PIXEL_SCENE_MESH_DRAWS || totalTris > MAX_PIXEL_SCENE_TRIANGLES_PER_FRAME) {
        return { err: ERR_E2BIG };
      }
      commands.push({ op, meshId, materialMode, timeSec });
    } else if (op === OP_DRAW_TRIANGLES) {
      if (idx === 0 || pos + 12 > bytes.byteLength) return { err: ERR_EINVAL };
      const vertexOffset = dv.getUint32(pos, true);
      const vertexCount = dv.getUint32(pos + 4, true);
      const materialMode = dv.getUint32(pos + 8, true);
      pos += 12;
      if (materialMode > 2 || vertexCount === 0 || (vertexCount % 3) !== 0 || vertexOffset + vertexCount > vtxCount) {
        return { err: ERR_EINVAL };
      }
      meshDraws++;
      totalTris += vertexCount / 3;
      if (meshDraws > MAX_PIXEL_SCENE_MESH_DRAWS || totalTris > MAX_PIXEL_SCENE_TRIANGLES_PER_FRAME) {
        return { err: ERR_E2BIG };
      }
      commands.push({ op, vertexOffset, vertexCount, materialMode });
    } else if (op === OP_DRAW_RECT) {
      if (idx === 0 || pos + 32 > bytes.byteLength) return { err: ERR_EINVAL };
      const x = dv.getFloat32(pos, true), y = dv.getFloat32(pos + 4, true);
      const w = dv.getFloat32(pos + 8, true), h = dv.getFloat32(pos + 12, true);
      const rgba = [
        dv.getFloat32(pos + 16, true), dv.getFloat32(pos + 20, true),
        dv.getFloat32(pos + 24, true), dv.getFloat32(pos + 28, true),
      ];
      pos += 32;
      if (!Number.isFinite(x) || !Number.isFinite(y) || !Number.isFinite(w) || !Number.isFinite(h) || w < 0 || h < 0 || !rgba.every(isColor)) {
        return { err: ERR_EINVAL };
      }
      overlayOps++;
      if (overlayOps > MAX_PIXEL_SCENE_OVERLAY_OPS) return { err: ERR_E2BIG };
      commands.push({ op, x, y, w, h, rgba });
    } else if (op === OP_DRAW_LINE) {
      if (idx === 0 || pos + 32 > bytes.byteLength) return { err: ERR_EINVAL };
      const x0 = dv.getFloat32(pos, true), y0 = dv.getFloat32(pos + 4, true);
      const x1 = dv.getFloat32(pos + 8, true), y1 = dv.getFloat32(pos + 12, true);
      const rgba = [
        dv.getFloat32(pos + 16, true), dv.getFloat32(pos + 20, true),
        dv.getFloat32(pos + 24, true), dv.getFloat32(pos + 28, true),
      ];
      pos += 32;
      if (!Number.isFinite(x0) || !Number.isFinite(y0) || !Number.isFinite(x1) || !Number.isFinite(y1) || !rgba.every(isColor)) {
        return { err: ERR_EINVAL };
      }
      overlayOps++;
      if (overlayOps > MAX_PIXEL_SCENE_OVERLAY_OPS) return { err: ERR_E2BIG };
      commands.push({ op, x0, y0, x1, y1, rgba });
    } else if (op === OP_END_FRAME) {
      if (idx === 0 || idx + 1 !== cmdCount) return { err: ERR_EINVAL };
      commands.push({ op });
    } else {
      return { err: ERR_EINVAL };
    }
  }
  if (pos !== bytes.byteLength || !begin || commands[commands.length - 1]?.op !== OP_END_FRAME) {
    return { err: ERR_EINVAL };
  }
  if (expectedFrameId !== null && begin.frameId !== expectedFrameId) {
    return { err: ERR_EINVAL };
  }
  return { frame: { ...begin, vertices, commands } };
}

function mulMat4Vec4(m, x, y, z, w) {
  return [
    m[0] * x + m[4] * y + m[8] * z + m[12] * w,
    m[1] * x + m[5] * y + m[9] * z + m[13] * w,
    m[2] * x + m[6] * y + m[10] * z + m[14] * w,
    m[3] * x + m[7] * y + m[11] * z + m[15] * w,
  ];
}

function normalize3(x, y, z) {
  const len = Math.hypot(x, y, z);
  return len > 1e-8 ? [x / len, y / len, z / len] : [0, 0, 1];
}

function cssRgba(rgba) {
  return `rgba(${Math.round(rgba[0] * 255)},${Math.round(rgba[1] * 255)},${Math.round(rgba[2] * 255)},${rgba[3].toFixed(3)})`;
}

function renderSceneCanvas2d(ctx, canvas, scene) {
  const w = Math.max(1, canvas.width | 0), h = Math.max(1, canvas.height | 0);
  const sx2d = w / Math.max(1, scene.width);
  const sy2d = h / Math.max(1, scene.height);
  const clear = scene.clear;
  ctx.fillStyle = `rgb(${Math.round(clear[0] * 255)},${Math.round(clear[1] * 255)},${Math.round(clear[2] * 255)})`;
  ctx.fillRect(0, 0, w, h);

  let viewProj = new Float32Array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
  let model = new Float32Array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
  let light = normalize3(0.55, 0.85, 0.65);

  const drawTriList = (verts, stride, indices, mode, timeSec) => {
    const tris = [];
    const count = indices ? indices.length : Math.floor(verts.length / stride);
    for (let i = 0; i + 2 < count; i += 3) {
      const i0 = (indices ? indices[i] : i) * stride;
      const i1 = (indices ? indices[i + 1] : i + 1) * stride;
      const i2 = (indices ? indices[i + 2] : i + 2) * stride;
      const wp0 = mulMat4Vec4(model, verts[i0], verts[i0 + 1], verts[i0 + 2], 1);
      const wp1 = mulMat4Vec4(model, verts[i1], verts[i1 + 1], verts[i1 + 2], 1);
      const wp2 = mulMat4Vec4(model, verts[i2], verts[i2 + 1], verts[i2 + 2], 1);
      const c0 = mulMat4Vec4(viewProj, wp0[0], wp0[1], wp0[2], 1);
      const c1 = mulMat4Vec4(viewProj, wp1[0], wp1[1], wp1[2], 1);
      const c2 = mulMat4Vec4(viewProj, wp2[0], wp2[1], wp2[2], 1);
      if (c0[3] <= 1e-4 || c1[3] <= 1e-4 || c2[3] <= 1e-4) continue;
      const z = (c0[2] / c0[3] + c1[2] / c1[3] + c2[2] / c2[3]) / 3;
      if (z < 0 || z > 1) continue;
      const x0 = (c0[0] / c0[3] * 0.5 + 0.5) * w, y0 = (0.5 - c0[1] / c0[3] * 0.5) * h;
      const x1 = (c1[0] / c1[3] * 0.5 + 0.5) * w, y1 = (0.5 - c1[1] / c1[3] * 0.5) * h;
      const x2 = (c2[0] / c2[3] * 0.5 + 0.5) * w, y2 = (0.5 - c2[1] / c2[3] * 0.5) * h;
      const nx = (verts[i0 + 3] + verts[i1 + 3] + verts[i2 + 3]) / 3;
      const ny = (verts[i0 + 4] + verts[i1 + 4] + verts[i2 + 4]) / 3;
      const nz = (verts[i0 + 5] + verts[i1 + 5] + verts[i2 + 5]) / 3;
      const wn = normalize3(
        model[0] * nx + model[4] * ny + model[8] * nz,
        model[1] * nx + model[5] * ny + model[9] * nz,
        model[2] * nx + model[6] * ny + model[10] * nz,
      );
      const cr = (verts[i0 + 6] + verts[i1 + 6] + verts[i2 + 6]) / 3;
      const cg = (verts[i0 + 7] + verts[i1 + 7] + verts[i2 + 7]) / 3;
      const cb = (verts[i0 + 8] + verts[i1 + 8] + verts[i2 + 8]) / 3;
      let r, g, b;
      if (mode === 1) {
        r = wn[0] * 0.5 + 0.5; g = wn[1] * 0.5 + 0.5; b = wn[2] * 0.5 + 0.5;
      } else {
        const ndotl = Math.max(0, wn[0] * light[0] + wn[1] * light[1] + wn[2] * light[2]);
        const shimmer = 0.05 * Math.sin((wp0[0] + wp1[0]) * 2 + timeSec * 2.2);
        const k = mode === 2 ? (0.18 + 0.32 * ndotl) : (0.28 + 0.72 * ndotl + shimmer);
        r = Math.min(1, Math.max(0, cr * k));
        g = Math.min(1, Math.max(0, cg * k));
        b = Math.min(1, Math.max(0, cb * k));
      }
      tris.push({ z, x0, y0, x1, y1, x2, y2, fill: cssRgba([r, g, b, 1]), wire: mode === 2 });
    }
    tris.sort((a, b) => b.z - a.z);
    for (const t of tris) {
      ctx.fillStyle = t.fill;
      ctx.beginPath();
      ctx.moveTo(t.x0, t.y0); ctx.lineTo(t.x1, t.y1); ctx.lineTo(t.x2, t.y2);
      ctx.closePath(); ctx.fill();
      if (t.wire && ctx.stroke) {
        ctx.strokeStyle = 'rgba(107,235,214,0.85)';
        ctx.lineWidth = 1;
        ctx.stroke();
      }
    }
  };

  for (const cmd of scene.commands) {
    if (cmd.op === OP_SET_CAMERA) {
      viewProj = cmd.viewProj;
      light = normalize3(cmd.lightDir[0], cmd.lightDir[1], cmd.lightDir[2]);
    } else if (cmd.op === OP_SET_TRANSFORM) {
      model = cmd.model;
    } else if (cmd.op === OP_DRAW_MESH) {
      const m = PROCEDURAL_MESHES[cmd.meshId];
      if (m) drawTriList(m.vertices, 12, m.indices, cmd.materialMode, cmd.timeSec);
    } else if (cmd.op === OP_DRAW_TRIANGLES) {
      const sub = scene.vertices.subarray(cmd.vertexOffset * 10, (cmd.vertexOffset + cmd.vertexCount) * 10);
      drawTriList(sub, 10, null, cmd.materialMode, 0);
    } else if (cmd.op === OP_DRAW_RECT) {
      ctx.fillStyle = cssRgba(cmd.rgba);
      ctx.fillRect(cmd.x * sx2d, cmd.y * sy2d, cmd.w * sx2d, cmd.h * sy2d);
    } else if (cmd.op === OP_DRAW_LINE && ctx.moveTo && ctx.lineTo && ctx.stroke) {
      ctx.strokeStyle = cssRgba(cmd.rgba);
      ctx.lineWidth = 1.25;
      ctx.beginPath();
      ctx.moveTo(cmd.x0 * sx2d, cmd.y0 * sy2d);
      ctx.lineTo(cmd.x1 * sx2d, cmd.y1 * sy2d);
      ctx.stroke();
    }
  }
}

function initWebGpuSceneState(device, format) {
  if (typeof device.createRenderPipeline !== 'function' || typeof device.createShaderModule !== 'function') {
    return null;
  }
  const meshMod = device.createShaderModule({ code: MESH_WGSL });
  const overlayMod = device.createShaderModule({ code: OVERLAY_WGSL });
  const uniformAlign = Math.max(256, device.limits?.minUniformBufferOffsetAlignment ?? 256);
  const maxMeshDraws = 64;
  const meshBgl = device.createBindGroupLayout({
    entries: [{
      binding: 0,
      visibility: GPUShaderStage.VERTEX | GPUShaderStage.FRAGMENT,
      buffer: { type: 'uniform', hasDynamicOffset: true, minBindingSize: 160 },
    }],
  });
  const meshPipeline = device.createRenderPipeline({
    layout: device.createPipelineLayout({ bindGroupLayouts: [meshBgl] }),
    vertex: {
      module: meshMod,
      entryPoint: 'vs_main',
      buffers: [{
        arrayStride: 48,
        attributes: [
          { shaderLocation: 0, offset: 0, format: 'float32x3' },
          { shaderLocation: 1, offset: 12, format: 'float32x3' },
          { shaderLocation: 2, offset: 24, format: 'float32x4' },
          { shaderLocation: 3, offset: 40, format: 'float32x2' },
        ],
      }],
    },
    fragment: {
      module: meshMod,
      entryPoint: 'fs_main',
      targets: [{ format }],
    },
    primitive: { topology: 'triangle-list', cullMode: 'none' },
    depthStencil: { format: 'depth24plus', depthWriteEnabled: true, depthCompare: 'less-equal' },
  });
  const overlayPipeline = device.createRenderPipeline({
    layout: 'auto',
    vertex: {
      module: overlayMod,
      entryPoint: 'vs_main',
      buffers: [{
        arrayStride: 24,
        attributes: [
          { shaderLocation: 0, offset: 0, format: 'float32x2' },
          { shaderLocation: 1, offset: 8, format: 'float32x4' },
        ],
      }],
    },
    fragment: {
      module: overlayMod,
      entryPoint: 'fs_main',
      targets: [{
        format,
        blend: {
          color: { srcFactor: 'src-alpha', dstFactor: 'one-minus-src-alpha', operation: 'add' },
          alpha: { srcFactor: 'one', dstFactor: 'one-minus-src-alpha', operation: 'add' },
        },
      }],
    },
    primitive: { topology: 'triangle-list', cullMode: 'none' },
  });

  const upload = (data, usage) => {
    const buf = device.createBuffer({ size: Math.max(16, (data.byteLength + 3) & ~3), usage: usage | GPUBufferUsage.COPY_DST });
    device.queue.writeBuffer(buf, 0, data);
    return buf;
  };
  const meshes = PROCEDURAL_MESHES.map(m => ({
    vbuf: upload(m.vertices, GPUBufferUsage.VERTEX),
    ibuf: upload(m.indices, GPUBufferUsage.INDEX),
    count: m.indices.length,
  }));
  const meshUniformBuf = device.createBuffer({
    size: uniformAlign * maxMeshDraws,
    usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
  });
  const meshBindGroup = device.createBindGroup({
    layout: meshBgl,
    entries: [{ binding: 0, resource: { buffer: meshUniformBuf, offset: 0, size: 160 } }],
  });
  const overlayUniformBuf = device.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
  const overlayBindGroup = device.createBindGroup({
    layout: overlayPipeline.getBindGroupLayout(0),
    entries: [{ binding: 0, resource: { buffer: overlayUniformBuf } }],
  });
  return {
    meshPipeline, overlayPipeline, meshes, uniformAlign, maxMeshDraws,
    meshUniformBuf, meshBindGroup, overlayUniformBuf, overlayBindGroup,
    depthTex: null, depthW: 0, depthH: 0,
  };
}

function renderSceneWebGpu(record, scene) {
  const { device, context, canvas } = record;
  const w = Math.max(1, canvas.width | 0), h = Math.max(1, canvas.height | 0);
  if (record.gpuScene === undefined) {
    try { record.gpuScene = initWebGpuSceneState(device, record.gpuFormat || 'bgra8unorm'); }
    catch { record.gpuScene = false; }
  }
  const colorView = context.getCurrentTexture().createView();
  if (!record.gpuScene) {
    // Minimal WebGPU fallback (e.g. unit-test mock device without pipeline APIs): clear to scene clear color.
    const encoder = device.createCommandEncoder();
    const pass = encoder.beginRenderPass({
      colorAttachments: [{ view: colorView, loadOp: 'clear', storeOp: 'store', clearValue: scene.clear }],
    });
    pass.end();
    device.queue.submit([encoder.finish()]);
    return;
  }

  const gs = record.gpuScene;
  if (!gs.depthTex || gs.depthW !== w || gs.depthH !== h) {
    gs.depthTex?.destroy?.();
    gs.depthTex = device.createTexture({
      size: [w, h], format: 'depth24plus', usage: GPUTextureUsage.RENDER_ATTACHMENT,
    });
    gs.depthW = w; gs.depthH = h;
  }

  let viewProj = new Float32Array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
  let model = new Float32Array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
  let light = normalize3(0.55, 0.85, 0.65);
  const meshDraws = [];
  const sx2d = w / Math.max(1, scene.width), sy2d = h / Math.max(1, scene.height);
  const overlayFloats = [];
  const pushQuad = (p0, p1, p2, p3, c) => {
    for (const p of [p0, p1, p2, p0, p2, p3]) overlayFloats.push(p[0], p[1], c[0], c[1], c[2], c[3]);
  };

  for (const cmd of scene.commands) {
    if (cmd.op === OP_SET_CAMERA) {
      viewProj = cmd.viewProj;
      light = normalize3(cmd.lightDir[0], cmd.lightDir[1], cmd.lightDir[2]);
    } else if (cmd.op === OP_SET_TRANSFORM) {
      model = cmd.model;
    } else if (cmd.op === OP_DRAW_MESH && meshDraws.length < gs.maxMeshDraws) {
      meshDraws.push({ kind: 'mesh', meshId: cmd.meshId, mode: cmd.materialMode, timeSec: cmd.timeSec, vp: viewProj, model, light });
    } else if (cmd.op === OP_DRAW_TRIANGLES && meshDraws.length < gs.maxMeshDraws) {
      meshDraws.push({ kind: 'tri', offset: cmd.vertexOffset, count: cmd.vertexCount, mode: cmd.materialMode, timeSec: 0, vp: viewProj, model, light });
    } else if (cmd.op === OP_DRAW_RECT && cmd.w > 0 && cmd.h > 0) {
      const rx = cmd.x * sx2d, ry = cmd.y * sy2d, rw = cmd.w * sx2d, rh = cmd.h * sy2d;
      pushQuad([rx, ry], [rx + rw, ry], [rx + rw, ry + rh], [rx, ry + rh], cmd.rgba);
    } else if (cmd.op === OP_DRAW_LINE) {
      const ax = cmd.x0 * sx2d, ay = cmd.y0 * sy2d, bx = cmd.x1 * sx2d, by = cmd.y1 * sy2d;
      const len = Math.hypot(bx - ax, by - ay);
      const nx = len > 1e-4 ? -(by - ay) / len * 0.75 : 0.75;
      const ny = len > 1e-4 ? (bx - ax) / len * 0.75 : 0.75;
      pushQuad([ax - nx, ay - ny], [bx - nx, by - ny], [bx + nx, by + ny], [ax + nx, ay + ny], cmd.rgba);
    }
  }

  let tmpTriBuf = null;
  if (scene.vertices.length > 0) {
    const vCount = scene.vertices.length / 10;
    const expanded = new Float32Array(vCount * 12);
    for (let i = 0; i < vCount; i++) {
      const s = i * 10, d = i * 12;
      expanded.set(scene.vertices.subarray(s, s + 10), d);
      expanded[d + 10] = (i % 3) === 1 ? 1.0 : (i % 3) === 2 ? 0.5 : 0.0;
      expanded[d + 11] = (i % 3) === 2 ? 1.0 : 0.0;
    }
    tmpTriBuf = device.createBuffer({ size: expanded.byteLength, usage: GPUBufferUsage.VERTEX | GPUBufferUsage.COPY_DST });
    device.queue.writeBuffer(tmpTriBuf, 0, expanded);
  }

  if (meshDraws.length > 0) {
    const uniformStaging = new Uint8Array(meshDraws.length * gs.uniformAlign);
    for (let i = 0; i < meshDraws.length; i++) {
      const draw = meshDraws[i];
      const u = new Float32Array(uniformStaging.buffer, i * gs.uniformAlign, 40);
      u.set(draw.vp, 0);
      u.set(draw.model, 16);
      u[32] = draw.light[0]; u[33] = draw.light[1]; u[34] = draw.light[2]; u[35] = draw.mode;
      u[36] = draw.timeSec;
    }
    device.queue.writeBuffer(gs.meshUniformBuf, 0, uniformStaging);
  }

  const encoder = device.createCommandEncoder();
  const pass3d = encoder.beginRenderPass({
    colorAttachments: [{ view: colorView, loadOp: 'clear', storeOp: 'store', clearValue: scene.clear }],
    depthStencilAttachment: { view: gs.depthTex.createView(), depthClearValue: 1.0, depthLoadOp: 'clear', depthStoreOp: 'store' },
  });
  if (meshDraws.length > 0) {
    pass3d.setPipeline(gs.meshPipeline);
    for (let i = 0; i < meshDraws.length; i++) {
      const draw = meshDraws[i];
      pass3d.setBindGroup(0, gs.meshBindGroup, [i * gs.uniformAlign]);
      if (draw.kind === 'mesh') {
        const m = gs.meshes[draw.meshId];
        pass3d.setVertexBuffer(0, m.vbuf);
        pass3d.setIndexBuffer(m.ibuf, 'uint32');
        pass3d.drawIndexed(m.count);
      } else if (draw.kind === 'tri' && tmpTriBuf) {
        pass3d.setVertexBuffer(0, tmpTriBuf);
        pass3d.draw(draw.count, 1, draw.offset, 0);
      }
    }
  }
  pass3d.end();

  let tmpOverlayBuf = null;
  if (overlayFloats.length > 0) {
    device.queue.writeBuffer(gs.overlayUniformBuf, 0, new Float32Array([w, h, 1 / w, 1 / h]));
    const f32 = new Float32Array(overlayFloats);
    tmpOverlayBuf = device.createBuffer({ size: f32.byteLength, usage: GPUBufferUsage.VERTEX | GPUBufferUsage.COPY_DST });
    device.queue.writeBuffer(tmpOverlayBuf, 0, f32);
    const pass2d = encoder.beginRenderPass({
      colorAttachments: [{ view: colorView, loadOp: 'load', storeOp: 'store' }],
    });
    pass2d.setPipeline(gs.overlayPipeline);
    pass2d.setBindGroup(0, gs.overlayBindGroup);
    pass2d.setVertexBuffer(0, tmpOverlayBuf);
    pass2d.draw(overlayFloats.length / 6);
    pass2d.end();
  }
  device.queue.submit([encoder.finish()]);
  tmpTriBuf?.destroy?.();
  tmpOverlayBuf?.destroy?.();
}

export class PixelSurface {
  constructor(report) { this.report = report; this.current = new Map(); this.desiredSizes = new Map(); }
  dispose({ surface_id, generation, retainSize = false }) {
    const record = this.current.get(surface_id);
    if (record && record.generation !== generation) return;
    if (!retainSize) this.desiredSizes.delete(surface_id);
    this.current.delete(surface_id);
    record?.gpuScene?.depthTex?.destroy?.();
    record?.device?.destroy?.();
  }
  async bind({ surface_id, generation, canvas, backend, decoration }) {
    const old = this.current.get(surface_id);
    if (old && old.generation >= generation) return;
    const record = { canvas, generation, decoration, inFlight: 0 };
    this.current.set(surface_id, record);
    old?.gpuScene?.depthTex?.destroy?.();
    old?.device?.destroy?.();
    const size = this.desiredSizes.get(surface_id);
    if (size) this.resize(surface_id, size.width, size.height);
    const lost = reason => {
      if (this.current.get(surface_id) !== record || record.lost) return;
      record.lost = true;
      this.report({ op: 'surface_device_lost', surface_id, generation, reason: String(reason).slice(0, 256), fallback: 'software2d' });
    };
    for (const type of ['contextlost', 'webglcontextlost']) {
      canvas.addEventListener?.(type, e => { e.preventDefault(); lost('context lost'); });
    }
    if (backend !== 'software2d' && globalThis.navigator?.gpu) {
      try {
        const gpu = navigator.gpu;
        const adapter = await gpu.requestAdapter();
        if (this.current.get(surface_id) !== record) return;
        if (adapter) {
          record.device = await adapter.requestDevice();
          if (this.current.get(surface_id) !== record) { record.device.destroy(); return; }
          record.context = canvas.getContext('webgpu');
          if (!record.context) throw new Error('WebGPU context unavailable');
          record.gpuFormat = gpu.getPreferredCanvasFormat();
          record.context.configure({ device: record.device, format: record.gpuFormat, alphaMode: 'opaque' });
          record.device.lost.then(info => lost(info.message || info.reason));
        }
      } catch (e) { lost(e.message); return; }
    }
    try { record.context ??= canvas.getContext('2d'); }
    catch (e) { lost(e.message); return; }
    if (!record.context) { lost('2D context unavailable'); return; }
    this.report({ op: 'surface_ready', surface_id, generation, backend: record.device ? 'web_gpu' : 'software2d', width: canvas.width, height: canvas.height });
  }
  resize(id, width, height, generation = null) {
    if (!Number.isFinite(width) || !Number.isFinite(height)) return;
    width = Math.min(MAX_PIXEL_SCENE_DIM, Math.max(1, Math.trunc(width)));
    height = Math.min(MAX_PIXEL_SCENE_DIM, Math.max(1, Math.trunc(height)));
    const r = this.current.get(id);
    if (generation !== null && generation !== undefined) {
      // Generation-pinned guest resizes MUST address a live matching record so a stale
      // resize arriving during canvas disposal/recreation can never poison desiredSizes.
      if (generation === 0 || !r || r.lost || r.generation !== generation) return;
    }
    this.desiredSizes.set(id, { width, height });
    if (!r || r.lost) return;
    // Configure describes the window rectangle. The canvas uses its content box.
    width = Math.max(1, width - (r.decoration?.width ?? 0));
    height = Math.max(1, height - (r.decoration?.height ?? 0));
    if (r.canvas.width === width && r.canvas.height === height) return;
    r.canvas.width = width; r.canvas.height = height;
    if (r.lastScene) {
      this._renderScene(id, r, r.lastScene, false);
    } else if (r.color != null) {
      this.paint(id, r.generation, r.color);
    }
  }
  paint(id, generation, color) {
    const r = this.current.get(id);
    if (!r || r.generation !== generation || r.lost || !r.context) return;
    r.color = color;
    r.lastScene = null;
    const rgb = [color >> 16 & 255, color >> 8 & 255, color & 255];
    if (r.device) {
      const encoder = r.device.createCommandEncoder();
      const pass = encoder.beginRenderPass({ colorAttachments: [{ view: r.context.getCurrentTexture().createView(), loadOp: 'clear', storeOp: 'store', clearValue: [...rgb.map(n => n / 255), 1] }] });
      pass.end(); r.device.queue.submit([encoder.finish()]);
    } else {
      const ctx = r.context, { width, height } = r.canvas;
      ctx.fillStyle = 'rgb(' + rgb.join(',') + ')'; ctx.fillRect(0, 0, width, height);
      ctx.fillStyle = '#e3bd72'; ctx.beginPath(); ctx.arc(width * .47, height * .46, Math.min(width, height) * .27, 0, Math.PI * 2); ctx.fill();
      ctx.fillStyle = '#284940'; ctx.fillRect(width * .24, height * .62, width * .52, height * .1);
    }
  }
  submit(id, generation, frameId, bytes) {
    const parsed = decodePixelSceneV1(bytes, frameId);
    if (parsed.err) return -parsed.err;
    const r = this.current.get(id);
    if (!r) return -ERR_EACCES;
    if (r.generation !== generation || r.lost || !r.context) return -ERR_ESTALE;
    if (r.inFlight >= MAX_PIXEL_SCENE_IN_FLIGHT) {
      this.report({ op: 'frame_dropped', surface_id: id, generation, frame_id: frameId, reason: 'in_flight_limit' });
      return -ERR_EAGAIN;
    }
    r.inFlight++;
    r.lastScene = parsed.frame;
    const outcome = this._renderScene(id, r, parsed.frame, true);
    if (outcome === 'async') {
      // Reservation stays held until GPU `queue.onSubmittedWorkDone()` resolves, fenced by record+gen.
      return 0;
    }
    r.inFlight = Math.max(0, r.inFlight - 1);
    return outcome === 'ok' ? 0 : -ERR_ESTALE;
  }
  _renderScene(id, r, scene, emitEvent) {
    try {
      if (r.device) {
        renderSceneWebGpu(r, scene);
        if (emitEvent && typeof r.device.queue?.onSubmittedWorkDone === 'function') {
          const gen = r.generation;
          const fid = scene.frameId;
          Promise.resolve(r.device.queue.onSubmittedWorkDone()).then(
            () => {
              r.inFlight = Math.max(0, r.inFlight - 1);
              if (this.current.get(id) === r && !r.lost && r.generation === gen) {
                this.report({ op: 'frame_presented', surface_id: id, generation: gen, frame_id: fid });
              }
            },
            err => {
              r.inFlight = Math.max(0, r.inFlight - 1);
              if (this.current.get(id) === r && !r.lost && r.generation === gen) {
                this.report({
                  op: 'frame_dropped',
                  surface_id: id,
                  generation: gen,
                  frame_id: fid,
                  reason: String(err?.message || err).slice(0, 128),
                });
              }
            },
          );
          return 'async';
        }
      } else {
        renderSceneCanvas2d(r.context, r.canvas, scene);
      }
      if (emitEvent) {
        this.report({ op: 'frame_presented', surface_id: id, generation: r.generation, frame_id: scene.frameId });
      }
      return 'ok';
    } catch (e) {
      if (emitEvent) {
        this.report({ op: 'frame_dropped', surface_id: id, generation: r.generation, frame_id: scene.frameId, reason: String(e?.message || e).slice(0, 128) });
      }
      return 'err';
    }
  }
}
