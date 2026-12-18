// Host-owned 2D pixel-space HUD overlay shader (rects, lines, and frame-time sparklines).

struct OverlayUniforms {
    viewport_px: vec4<f32>, // xy = (width, height), zw = (1/width, 1/height)
};

@group(0) @binding(0)
var<uniform> u: OverlayUniforms;

struct VertexIn {
    @location(0) position_px: vec2<f32>,
    @location(1) color: vec4<f32>,
};

struct VertexOut {
    @builtin(position) clip_position: vec4<f32>,
    @location(0) color: vec4<f32>,
};

@vertex
fn vs_main(v: VertexIn) -> VertexOut {
    var out: VertexOut;
    let ndc_x = (v.position_px.x * u.viewport_px.z) * 2.0 - 1.0;
    let ndc_y = 1.0 - (v.position_px.y * u.viewport_px.w) * 2.0;
    out.clip_position = vec4<f32>(ndc_x, ndc_y, 0.0, 1.0);
    out.color = v.color;
    return out;
}

@fragment
fn fs_main(in: VertexOut) -> @location(0) vec4<f32> {
    return in.color;
}
