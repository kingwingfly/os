// Host-owned 3D lit/normals/wireframe WGSL shader for `pixel-scene-v1` and `os-shader-demo`.

struct MeshUniforms {
    view_proj: mat4x4<f32>,
    model: mat4x4<f32>,
    // xyz = normalized light direction, w = material mode (0 = lit, 1 = normals, 2 = wireframe)
    light_dir_and_mode: vec4<f32>,
    // x = animation time in seconds, yzw = reserved
    time_and_params: vec4<f32>,
};

@group(0) @binding(0)
var<uniform> u: MeshUniforms;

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

@vertex
fn vs_main(v: VertexIn) -> VertexOut {
    var out: VertexOut;
    let world_pos4 = u.model * vec4<f32>(v.position, 1.0);
    out.clip_position = u.view_proj * world_pos4;
    out.world_pos = world_pos4.xyz;

    let m0 = u.model[0].xyz;
    let m1 = u.model[1].xyz;
    let m2 = u.model[2].xyz;
    let n = m0 * v.normal.x + m1 * v.normal.y + m2 * v.normal.z;
    let n_len = max(length(n), 1e-5);
    out.world_normal = n / n_len;
    out.color = v.color;
    out.uv = v.uv;
    return out;
}

@fragment
fn fs_main(in: VertexOut, @builtin(front_facing) front_facing: bool) -> @location(0) vec4<f32> {
    var n = normalize(in.world_normal);
    if (!front_facing) {
        n = -n;
    }

    let mode = u.light_dir_and_mode.w;
    if (mode > 0.5 && mode < 1.5) {
        // World-space normal visualization
        return vec4<f32>(n * 0.5 + vec3<f32>(0.5), in.color.a);
    }

    let light_dir = normalize(u.light_dir_and_mode.xyz);
    let view_dir = normalize(vec3<f32>(0.0, 0.4, 3.6) - in.world_pos);
    let half_vec = normalize(light_dir + view_dir);

    let ndotl = max(dot(n, light_dir), 0.0);
    let rim = pow(1.0 - max(dot(n, view_dir), 0.0), 2.5);
    let spec = pow(max(dot(n, half_vec), 0.0), 32.0);
    let hemi = 0.22 + 0.14 * (n.y * 0.5 + 0.5);

    // Subtle animated shimmer along surface coordinates
    let shimmer = 0.06 * sin(in.world_pos.x * 4.0 + in.world_pos.y * 3.0 + u.time_and_params.x * 2.2);

    if (mode >= 1.5) {
        // Wireframe-style UV/grid edge highlight over dark shaded core
        let gx = abs(fract(in.uv.x * 12.0) - 0.5);
        let gy = abs(fract(in.uv.y * 12.0) - 0.5);
        let edge = step(0.42, max(gx, gy));
        let core = in.color.rgb * (0.16 + 0.35 * ndotl);
        let wire_col = vec3<f32>(0.42, 0.92, 0.84) + vec3<f32>(0.25, 0.18, 0.05) * rim;
        let rgb = clamp(mix(core, wire_col, edge), vec3<f32>(0.0), vec3<f32>(1.0));
        return vec4<f32>(rgb, in.color.a);
    }

    let base = in.color.rgb * (hemi + 0.78 * ndotl + shimmer);
    let highlight = vec3<f32>(0.96, 0.90, 0.76) * (0.32 * spec + 0.18 * rim);
    let rgb = clamp(base + highlight, vec3<f32>(0.0), vec3<f32>(1.0));
    return vec4<f32>(rgb, in.color.a);
}
