//! Shared `wgpu 31` 3D WGSL + 2D HUD renderer for native surfaces (`raw-window-handle` 0.6)
//! AND headless offscreen `wgpu::Texture` readback (zero `tao` or `winit` coupling).

use crate::pixel::PixelPresentError;
use crate::renderer::scene::{MeshVertex, ProceduralMesh};
use os_gui_proto::{
    MAX_PIXEL_SCENE_DIM, MAX_PIXEL_SCENE_MESH_DRAWS, MAX_PIXEL_SCENE_OVERLAY_OPS,
    MAX_PIXEL_SCENE_VERTICES, PixelMaterialMode, PixelMeshId, PixelSceneCmd, PixelSceneFrame,
    mat4_identity, normalize3,
};
use raw_window_handle::{HasDisplayHandle, HasWindowHandle};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const MESH_SHADER_WGSL: &str = include_str!("shaders/mesh.wgsl");
const OVERLAY_SHADER_WGSL: &str = include_str!("shaders/overlay.wgsl");

/// Uniform block size for `MeshUniforms`: 2x mat4 (128 B) + 2x vec4 (32 B) = 160 B.
const MESH_UNIFORM_SIZE: u64 = 160;
/// Maximum 3D draw calls encoded per frame in the dynamic uniform buffer (matches protocol cap).
const MAX_MESH_DRAWS_PER_FRAME: usize = MAX_PIXEL_SCENE_MESH_DRAWS;
/// Maximum 2D overlay vertices (6 vertices per quad/line segment, matches protocol overlay cap).
const MAX_OVERLAY_VERTICES: usize = MAX_PIXEL_SCENE_OVERLAY_OPS * 6;
const OVERLAY_VERTEX_STRIDE: usize = 24;

#[derive(Clone, Copy)]
enum PreparedMeshDraw {
    Builtin {
        mesh_id: PixelMeshId,
        uniform_offset: u32,
    },
    Triangles {
        first_vertex: u32,
        vertex_count: u32,
        uniform_offset: u32,
    },
}

/// Shared GPU pipelines, depth target, and static procedural geometry used by both windowed
/// swapchains (`WgpuWindowRenderer`) and headless offscreen targets (`WgpuOffscreenRenderer`).
pub struct WgpuSceneCore {
    device: wgpu::Device,
    queue: wgpu::Queue,
    adapter_info: wgpu::AdapterInfo,
    color_format: wgpu::TextureFormat,
    max_texture_dim: u32,
    device_lost: Arc<AtomicBool>,
    width: u32,
    height: u32,

    mesh_pipeline: wgpu::RenderPipeline,
    overlay_pipeline: wgpu::RenderPipeline,

    torus_vbuf: wgpu::Buffer,
    torus_ibuf: wgpu::Buffer,
    torus_index_count: u32,
    cube_vbuf: wgpu::Buffer,
    cube_ibuf: wgpu::Buffer,
    cube_index_count: u32,

    uniform_stride: u32,
    mesh_uniform_buf: wgpu::Buffer,
    mesh_bind_group: wgpu::BindGroup,

    overlay_uniform_buf: wgpu::Buffer,
    overlay_bind_group: wgpu::BindGroup,

    dyn_tri_vbuf: wgpu::Buffer,
    dyn_tri_cap_bytes: usize,
    overlay_vbuf: wgpu::Buffer,
    overlay_cap_bytes: usize,

    depth_texture: wgpu::Texture,
    depth_view: wgpu::TextureView,
}

impl WgpuSceneCore {
    fn new(
        adapter: &wgpu::Adapter,
        device: wgpu::Device,
        queue: wgpu::Queue,
        color_format: wgpu::TextureFormat,
        width: u32,
        height: u32,
    ) -> Result<Self, String> {
        let max_texture_dim = device
            .limits()
            .max_texture_dimension_2d
            .min(MAX_PIXEL_SCENE_DIM);
        if width == 0 || height == 0 || width > max_texture_dim || height > max_texture_dim {
            return Err(format!(
                "requested dimensions {width}x{height} exceed wgpu max_texture_dimension_2d ({max_texture_dim})"
            ));
        }
        let adapter_info = adapter.get_info();
        let device_lost = Arc::new(AtomicBool::new(false));
        {
            let flag = Arc::clone(&device_lost);
            device.set_device_lost_callback(move |_reason, _msg| {
                flag.store(true, Ordering::Release);
            });
        }

        let uniform_align = device.limits().min_uniform_buffer_offset_alignment.max(256);
        let uniform_stride = align_up_u32(MESH_UNIFORM_SIZE as u32, uniform_align);

        // ---- 3D Mesh Shader & Pipeline ----
        let mesh_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("os-scene-mesh-wgsl"),
            source: wgpu::ShaderSource::Wgsl(MESH_SHADER_WGSL.into()),
        });
        let mesh_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("os-scene-mesh-bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX_FRAGMENT,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: true,
                    min_binding_size: NonZeroU64::new(MESH_UNIFORM_SIZE),
                },
                count: None,
            }],
        });
        let mesh_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("os-scene-mesh-layout"),
            bind_group_layouts: &[Some(&mesh_bgl)],
            immediate_size: 0,
        });
        let mesh_vbuf_layout = wgpu::VertexBufferLayout {
            array_stride: MeshVertex::BYTE_STRIDE as u64,
            step_mode: wgpu::VertexStepMode::Vertex,
            attributes: &[
                wgpu::VertexAttribute {
                    offset: 0,
                    shader_location: 0,
                    format: wgpu::VertexFormat::Float32x3,
                },
                wgpu::VertexAttribute {
                    offset: 12,
                    shader_location: 1,
                    format: wgpu::VertexFormat::Float32x3,
                },
                wgpu::VertexAttribute {
                    offset: 24,
                    shader_location: 2,
                    format: wgpu::VertexFormat::Float32x4,
                },
                wgpu::VertexAttribute {
                    offset: 40,
                    shader_location: 3,
                    format: wgpu::VertexFormat::Float32x2,
                },
            ],
        };
        let mesh_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("os-scene-mesh-pipeline"),
            layout: Some(&mesh_layout),
            vertex: wgpu::VertexState {
                module: &mesh_shader,
                entry_point: Some("vs_main"),
                buffers: &[Some(mesh_vbuf_layout)],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &mesh_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: color_format,
                    blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                strip_index_format: None,
                front_face: wgpu::FrontFace::Ccw,
                cull_mode: None,
                unclipped_depth: false,
                polygon_mode: wgpu::PolygonMode::Fill,
                conservative: false,
            },
            depth_stencil: Some(wgpu::DepthStencilState {
                format: wgpu::TextureFormat::Depth32Float,
                depth_write_enabled: Some(true),
                depth_compare: Some(wgpu::CompareFunction::LessEqual),
                stencil: wgpu::StencilState::default(),
                bias: wgpu::DepthBiasState::default(),
            }),
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        // ---- 2D HUD Overlay Shader & Pipeline ----
        let overlay_shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("os-scene-overlay-wgsl"),
            source: wgpu::ShaderSource::Wgsl(OVERLAY_SHADER_WGSL.into()),
        });
        let overlay_bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("os-scene-overlay-bgl"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::VERTEX,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Uniform,
                    has_dynamic_offset: false,
                    min_binding_size: NonZeroU64::new(16),
                },
                count: None,
            }],
        });
        let overlay_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("os-scene-overlay-layout"),
            bind_group_layouts: &[Some(&overlay_bgl)],
            immediate_size: 0,
        });
        let overlay_vbuf_layout = wgpu::VertexBufferLayout {
            array_stride: OVERLAY_VERTEX_STRIDE as u64,
            step_mode: wgpu::VertexStepMode::Vertex,
            attributes: &[
                wgpu::VertexAttribute {
                    offset: 0,
                    shader_location: 0,
                    format: wgpu::VertexFormat::Float32x2,
                },
                wgpu::VertexAttribute {
                    offset: 8,
                    shader_location: 1,
                    format: wgpu::VertexFormat::Float32x4,
                },
            ],
        };
        let overlay_pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("os-scene-overlay-pipeline"),
            layout: Some(&overlay_layout),
            vertex: wgpu::VertexState {
                module: &overlay_shader,
                entry_point: Some("vs_main"),
                buffers: &[Some(overlay_vbuf_layout)],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            },
            fragment: Some(wgpu::FragmentState {
                module: &overlay_shader,
                entry_point: Some("fs_main"),
                targets: &[Some(wgpu::ColorTargetState {
                    format: color_format,
                    blend: Some(wgpu::BlendState::ALPHA_BLENDING),
                    write_mask: wgpu::ColorWrites::ALL,
                })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState {
                topology: wgpu::PrimitiveTopology::TriangleList,
                strip_index_format: None,
                front_face: wgpu::FrontFace::Ccw,
                cull_mode: None,
                unclipped_depth: false,
                polygon_mode: wgpu::PolygonMode::Fill,
                conservative: false,
            },
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview_mask: None,
            cache: None,
        });

        // ---- Procedural Meshes Uploaded Once ----
        let torus = ProceduralMesh::for_id(PixelMeshId::Torus);
        let torus_vbytes = torus.vertex_bytes();
        let torus_ibytes = torus.index_bytes();
        let torus_vbuf = create_init_buffer(
            &device,
            &queue,
            "os-scene-torus-vb",
            wgpu::BufferUsages::VERTEX,
            &torus_vbytes,
        );
        let torus_ibuf = create_init_buffer(
            &device,
            &queue,
            "os-scene-torus-ib",
            wgpu::BufferUsages::INDEX,
            &torus_ibytes,
        );
        let torus_index_count = torus.indices.len() as u32;

        let cube = ProceduralMesh::for_id(PixelMeshId::Cube);
        let cube_vbytes = cube.vertex_bytes();
        let cube_ibytes = cube.index_bytes();
        let cube_vbuf = create_init_buffer(
            &device,
            &queue,
            "os-scene-cube-vb",
            wgpu::BufferUsages::VERTEX,
            &cube_vbytes,
        );
        let cube_ibuf = create_init_buffer(
            &device,
            &queue,
            "os-scene-cube-ib",
            wgpu::BufferUsages::INDEX,
            &cube_ibytes,
        );
        let cube_index_count = cube.indices.len() as u32;

        // ---- Uniform Buffers & Bind Groups ----
        let mesh_uniform_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("os-scene-mesh-uniforms"),
            size: (uniform_stride as u64) * (MAX_MESH_DRAWS_PER_FRAME as u64),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let mesh_bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("os-scene-mesh-bg"),
            layout: &mesh_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
                    buffer: &mesh_uniform_buf,
                    offset: 0,
                    size: NonZeroU64::new(MESH_UNIFORM_SIZE),
                }),
            }],
        });

        let overlay_uniform_buf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("os-scene-overlay-uniforms"),
            size: 16,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let overlay_bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("os-scene-overlay-bg"),
            layout: &overlay_bgl,
            entries: &[wgpu::BindGroupEntry {
                binding: 0,
                resource: overlay_uniform_buf.as_entire_binding(),
            }],
        });

        // ---- Reusable Dynamic Buffers (Allocated Once, Grown Boundedly If Needed) ----
        let dyn_tri_cap_bytes = 256 * MeshVertex::BYTE_STRIDE;
        let dyn_tri_vbuf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("os-scene-dyn-tri-vb"),
            size: dyn_tri_cap_bytes as u64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let overlay_cap_bytes = 2048 * OVERLAY_VERTEX_STRIDE;
        let overlay_vbuf = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("os-scene-overlay-vb"),
            size: overlay_cap_bytes as u64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let (depth_texture, depth_view) = create_depth_target(&device, width, height);

        Ok(Self {
            device,
            queue,
            adapter_info,
            color_format,
            max_texture_dim,
            device_lost,
            width,
            height,
            mesh_pipeline,
            overlay_pipeline,
            torus_vbuf,
            torus_ibuf,
            torus_index_count,
            cube_vbuf,
            cube_ibuf,
            cube_index_count,
            uniform_stride,
            mesh_uniform_buf,
            mesh_bind_group,
            overlay_uniform_buf,
            overlay_bind_group,
            dyn_tri_vbuf,
            dyn_tri_cap_bytes,
            overlay_vbuf,
            overlay_cap_bytes,
            depth_texture,
            depth_view,
        })
    }

    pub fn max_texture_dim(&self) -> u32 {
        self.max_texture_dim
    }

    pub fn backend_label(&self) -> String {
        format!("wgpu-{:?}", self.adapter_info.backend)
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_info.name
    }

    pub fn is_device_lost(&self) -> bool {
        self.device_lost.load(Ordering::Acquire)
    }

    fn resize_depth(&mut self, width: u32, height: u32) -> Result<(), String> {
        if width == 0 || height == 0 || width > self.max_texture_dim || height > self.max_texture_dim
        {
            return Err(format!(
                "resize dimensions {width}x{height} exceed wgpu max_texture_dimension_2d ({})",
                self.max_texture_dim
            ));
        }
        if self.width == width && self.height == height {
            return Ok(());
        }
        self.width = width;
        self.height = height;
        let (tex, view) = create_depth_target(&self.device, width, height);
        self.depth_texture = tex;
        self.depth_view = view;
        Ok(())
    }

    fn ensure_dyn_tri_buffer(&mut self, needed_bytes: usize) {
        let cap_limit = MAX_PIXEL_SCENE_VERTICES * MeshVertex::BYTE_STRIDE;
        let needed = needed_bytes.min(cap_limit);
        if needed <= self.dyn_tri_cap_bytes {
            return;
        }
        let next = needed.next_power_of_two().min(cap_limit);
        self.dyn_tri_vbuf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("os-scene-dyn-tri-vb"),
            size: next as u64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        self.dyn_tri_cap_bytes = next;
    }

    fn ensure_overlay_buffer(&mut self, needed_bytes: usize) {
        let cap_limit = MAX_OVERLAY_VERTICES * OVERLAY_VERTEX_STRIDE;
        let needed = needed_bytes.min(cap_limit);
        if needed <= self.overlay_cap_bytes {
            return;
        }
        let next = needed.next_power_of_two().min(cap_limit);
        self.overlay_vbuf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("os-scene-overlay-vb"),
            size: next as u64,
            usage: wgpu::BufferUsages::VERTEX | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        self.overlay_cap_bytes = next;
    }

    fn encode_scene(
        &mut self,
        encoder: &mut wgpu::CommandEncoder,
        color_view: &wgpu::TextureView,
        frame: &PixelSceneFrame,
    ) {
        let target_w = self.width.max(1) as f32;
        let target_h = self.height.max(1) as f32;
        let sx_2d = target_w / (frame.width.max(1) as f32);
        let sy_2d = target_h / (frame.height.max(1) as f32);

        let mut view_proj = mat4_identity();
        let mut light_dir = normalize3([0.55, 0.85, 0.65]);
        let mut model = mat4_identity();
        let mut clear = frame.clear_rgba;

        let stride = self.uniform_stride as usize;
        let mut uniform_staging = Vec::<u8>::new();
        let mut mesh_draws = Vec::<PreparedMeshDraw>::new();
        let mut overlay_bytes = Vec::<u8>::new();
        let mut overlay_vcount = 0u32;

        // Upload frame triangle vertex table once if present.
        if !frame.vertices.is_empty() {
            let mut vbytes = Vec::with_capacity(frame.vertices.len() * MeshVertex::BYTE_STRIDE);
            for (idx, v) in frame.vertices.iter().enumerate() {
                let uv = match idx % 3 {
                    0 => [0.0, 0.0],
                    1 => [1.0, 0.0],
                    _ => [0.5, 1.0],
                };
                MeshVertex {
                    position: v.position,
                    normal: v.normal,
                    color: v.color,
                    uv,
                }
                .write_le_bytes(&mut vbytes);
            }
            self.ensure_dyn_tri_buffer(vbytes.len());
            let capped = vbytes.len().min(self.dyn_tri_cap_bytes);
            self.queue
                .write_buffer(&self.dyn_tri_vbuf, 0, &vbytes[..capped]);
        }

        for cmd in &frame.commands {
            match *cmd {
                PixelSceneCmd::BeginFrame { clear_rgba, .. } => {
                    clear = clear_rgba;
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
                    if mesh_draws.len() >= MAX_MESH_DRAWS_PER_FRAME {
                        continue;
                    }
                    let offset = (mesh_draws.len() * stride) as u32;
                    push_mesh_uniform_slot(
                        &mut uniform_staging,
                        stride,
                        &view_proj,
                        &model,
                        light_dir,
                        material_mode,
                        time_sec,
                    );
                    mesh_draws.push(PreparedMeshDraw::Builtin {
                        mesh_id,
                        uniform_offset: offset,
                    });
                }
                PixelSceneCmd::DrawTriangles {
                    vertex_offset,
                    vertex_count,
                    material_mode,
                } => {
                    if mesh_draws.len() >= MAX_MESH_DRAWS_PER_FRAME {
                        continue;
                    }
                    let end = (vertex_offset as usize).saturating_add(vertex_count as usize);
                    if end > frame.vertices.len() || vertex_count == 0 {
                        continue;
                    }
                    let offset = (mesh_draws.len() * stride) as u32;
                    push_mesh_uniform_slot(
                        &mut uniform_staging,
                        stride,
                        &view_proj,
                        &model,
                        light_dir,
                        material_mode,
                        0.0,
                    );
                    mesh_draws.push(PreparedMeshDraw::Triangles {
                        first_vertex: vertex_offset,
                        vertex_count,
                        uniform_offset: offset,
                    });
                }
                PixelSceneCmd::DrawRect {
                    x,
                    y,
                    width,
                    height,
                    rgba,
                } => {
                    if (overlay_vcount as usize) + 6 > MAX_OVERLAY_VERTICES || width <= 0.0 || height <= 0.0 {
                        continue;
                    }
                    let rx = x * sx_2d;
                    let ry = y * sy_2d;
                    let rw = width * sx_2d;
                    let rh = height * sy_2d;
                    push_overlay_quad(
                        &mut overlay_bytes,
                        [rx, ry],
                        [rx + rw, ry],
                        [rx + rw, ry + rh],
                        [rx, ry + rh],
                        rgba,
                    );
                    overlay_vcount += 6;
                }
                PixelSceneCmd::DrawLine {
                    x0,
                    y0,
                    x1,
                    y1,
                    rgba,
                } => {
                    if (overlay_vcount as usize) + 6 > MAX_OVERLAY_VERTICES {
                        continue;
                    }
                    let ax = x0 * sx_2d;
                    let ay = y0 * sy_2d;
                    let bx = x1 * sx_2d;
                    let by = y1 * sy_2d;
                    let dx = bx - ax;
                    let dy = by - ay;
                    let len = (dx * dx + dy * dy).sqrt();
                    let (nx, ny) = if len > 1e-4 {
                        (-dy / len * 0.75, dx / len * 0.75)
                    } else {
                        (0.75, 0.75)
                    };
                    push_overlay_quad(
                        &mut overlay_bytes,
                        [ax - nx, ay - ny],
                        [bx - nx, by - ny],
                        [bx + nx, by + ny],
                        [ax + nx, ay + ny],
                        rgba,
                    );
                    overlay_vcount += 6;
                }
                PixelSceneCmd::EndFrame => break,
            }
        }

        if !uniform_staging.is_empty() {
            self.queue
                .write_buffer(&self.mesh_uniform_buf, 0, &uniform_staging);
        }

        let clear_color = wgpu::Color {
            r: clear[0] as f64,
            g: clear[1] as f64,
            b: clear[2] as f64,
            a: clear[3] as f64,
        };

        // Pass 1: 3D depth-buffered mesh pass (always clears color + depth).
        {
            let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                label: Some("os-scene-3d-pass"),
                color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                    view: color_view,
                    resolve_target: None,
                    ops: wgpu::Operations {
                        load: wgpu::LoadOp::Clear(clear_color),
                        store: wgpu::StoreOp::Store,
                    },
                    depth_slice: None,
                })],
                depth_stencil_attachment: Some(wgpu::RenderPassDepthStencilAttachment {
                    view: &self.depth_view,
                    depth_ops: Some(wgpu::Operations {
                        load: wgpu::LoadOp::Clear(1.0),
                        store: wgpu::StoreOp::Store,
                    }),
                    stencil_ops: None,
                }),
                timestamp_writes: None,
                occlusion_query_set: None,
                multiview_mask: None,
            });
            pass.set_pipeline(&self.mesh_pipeline);
            for draw in &mesh_draws {
                match *draw {
                    PreparedMeshDraw::Builtin {
                        mesh_id,
                        uniform_offset,
                    } => {
                        pass.set_bind_group(0, &self.mesh_bind_group, &[uniform_offset]);
                        match mesh_id {
                            PixelMeshId::Torus => {
                                pass.set_vertex_buffer(0, self.torus_vbuf.slice(..));
                                pass.set_index_buffer(
                                    self.torus_ibuf.slice(..),
                                    wgpu::IndexFormat::Uint32,
                                );
                                pass.draw_indexed(0..self.torus_index_count, 0, 0..1);
                            }
                            PixelMeshId::Cube => {
                                pass.set_vertex_buffer(0, self.cube_vbuf.slice(..));
                                pass.set_index_buffer(
                                    self.cube_ibuf.slice(..),
                                    wgpu::IndexFormat::Uint32,
                                );
                                pass.draw_indexed(0..self.cube_index_count, 0, 0..1);
                            }
                        }
                    }
                    PreparedMeshDraw::Triangles {
                        first_vertex,
                        vertex_count,
                        uniform_offset,
                    } => {
                        pass.set_bind_group(0, &self.mesh_bind_group, &[uniform_offset]);
                        pass.set_vertex_buffer(0, self.dyn_tri_vbuf.slice(..));
                        pass.draw(first_vertex..(first_vertex + vertex_count), 0..1);
                    }
                }
            }
        }

        // Pass 2: 2D alpha-blended HUD overlay pass (preserves color, no depth test).
        if overlay_vcount > 0 && !overlay_bytes.is_empty() {
            let mut vp_uniform = [0u8; 16];
            vp_uniform[0..4].copy_from_slice(&target_w.to_le_bytes());
            vp_uniform[4..8].copy_from_slice(&target_h.to_le_bytes());
            vp_uniform[8..12].copy_from_slice(&(1.0 / target_w).to_le_bytes());
            vp_uniform[12..16].copy_from_slice(&(1.0 / target_h).to_le_bytes());
            self.queue
                .write_buffer(&self.overlay_uniform_buf, 0, &vp_uniform);

            self.ensure_overlay_buffer(overlay_bytes.len());
            let capped = overlay_bytes.len().min(self.overlay_cap_bytes);
            self.queue
                .write_buffer(&self.overlay_vbuf, 0, &overlay_bytes[..capped]);

            let draw_verts = (capped / OVERLAY_VERTEX_STRIDE) as u32;
            if draw_verts > 0 {
                let mut pass = encoder.begin_render_pass(&wgpu::RenderPassDescriptor {
                    label: Some("os-scene-2d-overlay-pass"),
                    color_attachments: &[Some(wgpu::RenderPassColorAttachment {
                        view: color_view,
                        resolve_target: None,
                        ops: wgpu::Operations {
                            load: wgpu::LoadOp::Load,
                            store: wgpu::StoreOp::Store,
                        },
                        depth_slice: None,
                    })],
                    depth_stencil_attachment: None,
                    timestamp_writes: None,
                    occlusion_query_set: None,
                    multiview_mask: None,
                });
                pass.set_pipeline(&self.overlay_pipeline);
                pass.set_bind_group(0, &self.overlay_bind_group, &[]);
                pass.set_vertex_buffer(0, self.overlay_vbuf.slice(..(capped as u64)));
                pass.draw(0..draw_verts, 0..1);
            }
        }
    }
}

/// Windowed native `wgpu 31` renderer accepting ANY `raw-window-handle` 0.6 window
/// (both `tao::window::Window` and `winit::window::Window`).
pub struct WgpuWindowRenderer {
    surface: wgpu::Surface<'static>,
    config: wgpu::SurfaceConfiguration,
    core: WgpuSceneCore,
    last_color: Option<u32>,
    last_scene: Option<PixelSceneFrame>,
}

impl WgpuWindowRenderer {
    pub fn new<W>(window: Arc<W>, width: u32, height: u32) -> Result<Self, String>
    where
        W: HasWindowHandle + HasDisplayHandle + Send + Sync + 'static,
    {
        let width = width.max(1);
        let height = height.max(1);
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
        let surface = instance
            .create_surface(window)
            .map_err(|e| format!("wgpu create_surface: {e}"))?;

        let (adapter, device, queue) = poll_wgpu_init(&instance, Some(&surface))?;
        let max_dim = device
            .limits()
            .max_texture_dimension_2d
            .min(MAX_PIXEL_SCENE_DIM);
        if width > max_dim || height > max_dim {
            return Err(format!(
                "window surface size {width}x{height} exceeds wgpu max_texture_dimension_2d ({max_dim})"
            ));
        }
        let caps = surface.get_capabilities(&adapter);
        // Prefer non-sRGB unorm first so linear clear/shading matches Software2d & browser parity.
        let format = caps
            .formats
            .iter()
            .copied()
            .find(|f| {
                matches!(
                    f,
                    wgpu::TextureFormat::Bgra8Unorm | wgpu::TextureFormat::Rgba8Unorm
                )
            })
            .or_else(|| {
                caps.formats.iter().copied().find(|f| {
                    matches!(
                        f,
                        wgpu::TextureFormat::Bgra8UnormSrgb | wgpu::TextureFormat::Rgba8UnormSrgb
                    )
                })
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
        let core = WgpuSceneCore::new(&adapter, device, queue, format, width, height)?;

        Ok(Self {
            surface,
            config,
            core,
            last_color: None,
            last_scene: None,
        })
    }

    pub fn size(&self) -> (u32, u32) {
        (self.config.width, self.config.height)
    }

    pub fn backend_label(&self) -> String {
        self.core.backend_label()
    }

    pub fn adapter_name(&self) -> &str {
        self.core.adapter_name()
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), PixelPresentError> {
        if width == 0 || height == 0 {
            return Ok(());
        }
        let max_dim = self.core.max_texture_dim();
        if width > max_dim || height > max_dim {
            return Err(PixelPresentError::PresentFailed(format!(
                "resize dimensions {width}x{height} exceed wgpu max_texture_dimension_2d ({max_dim})"
            )));
        }
        if self.config.width == width && self.config.height == height {
            return Ok(());
        }
        if self.core.is_device_lost() {
            return Err(PixelPresentError::DeviceLost(
                "wgpu device lost before resize".into(),
            ));
        }
        self.core
            .resize_depth(width, height)
            .map_err(PixelPresentError::PresentFailed)?;
        self.config.width = width;
        self.config.height = height;
        self.surface.configure(&self.core.device, &self.config);
        if let Some(scene) = self.last_scene.clone() {
            self.render_scene(&scene)?;
        } else if let Some(color) = self.last_color {
            self.paint_solid(color)?;
        }
        Ok(())
    }

    fn acquire_surface_texture(&mut self) -> Result<wgpu::SurfaceTexture, PixelPresentError> {
        if self.core.is_device_lost() {
            return Err(PixelPresentError::DeviceLost(
                "wgpu device reported lost".into(),
            ));
        }
        match self.surface.get_current_texture() {
            wgpu::CurrentSurfaceTexture::Success(tex)
            | wgpu::CurrentSurfaceTexture::Suboptimal(tex) => Ok(tex),
            wgpu::CurrentSurfaceTexture::Outdated => {
                self.surface.configure(&self.core.device, &self.config);
                match self.surface.get_current_texture() {
                    wgpu::CurrentSurfaceTexture::Success(tex)
                    | wgpu::CurrentSurfaceTexture::Suboptimal(tex) => Ok(tex),
                    wgpu::CurrentSurfaceTexture::Occluded => Err(PixelPresentError::Occluded),
                    other => Err(PixelPresentError::DeviceLost(format!(
                        "wgpu surface outdated after reconfigure: {other:?}"
                    ))),
                }
            }
            wgpu::CurrentSurfaceTexture::Lost => Err(PixelPresentError::DeviceLost(
                "wgpu swapchain lost".into(),
            )),
            wgpu::CurrentSurfaceTexture::Timeout => Err(PixelPresentError::PresentFailed(
                "wgpu acquire timeout".into(),
            )),
            wgpu::CurrentSurfaceTexture::Occluded => Err(PixelPresentError::Occluded),
            wgpu::CurrentSurfaceTexture::Validation => Err(PixelPresentError::DeviceLost(
                "wgpu validation error acquiring surface".into(),
            )),
        }
    }

    pub fn paint_solid(&mut self, color: u32) -> Result<(), PixelPresentError> {
        self.last_color = Some(color);
        self.last_scene = None;
        let frame = self.acquire_surface_texture()?;
        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        let r = ((color >> 16) & 0xff) as f64 / 255.0;
        let g = ((color >> 8) & 0xff) as f64 / 255.0;
        let b = (color & 0xff) as f64 / 255.0;

        let mut encoder =
            self.core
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
        self.core.queue.submit(Some(encoder.finish()));
        self.core.queue.present(frame);
        Ok(())
    }

    pub fn render_scene(&mut self, scene: &PixelSceneFrame) -> Result<(), PixelPresentError> {
        self.last_scene = Some(scene.clone());
        let frame = self.acquire_surface_texture()?;
        let view = frame
            .texture
            .create_view(&wgpu::TextureViewDescriptor::default());
        let mut encoder =
            self.core
                .device
                .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                    label: Some("os-scene-window-encoder"),
                });
        self.core.encode_scene(&mut encoder, &view, scene);
        self.core.queue.submit(Some(encoder.finish()));
        self.core.queue.present(frame);
        Ok(())
    }
}

/// Headless offscreen `wgpu 31` renderer (no display server required) supporting RGBA8 readback.
pub struct WgpuOffscreenRenderer {
    core: WgpuSceneCore,
    color_texture: wgpu::Texture,
    color_view: wgpu::TextureView,
    readback_buf: wgpu::Buffer,
    padded_bytes_per_row: u32,
}

impl WgpuOffscreenRenderer {
    pub fn new(width: u32, height: u32) -> Result<Self, String> {
        let width = width.max(1);
        let height = height.max(1);
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor::new_without_display_handle());
        let (adapter, device, queue) = poll_wgpu_init(&instance, None)?;
        let format = wgpu::TextureFormat::Rgba8Unorm;
        let core = WgpuSceneCore::new(&adapter, device, queue, format, width, height)?;
        let (color_texture, color_view, readback_buf, padded_bytes_per_row) =
            create_offscreen_target(&core.device, format, width, height);
        Ok(Self {
            core,
            color_texture,
            color_view,
            readback_buf,
            padded_bytes_per_row,
        })
    }

    pub fn backend_label(&self) -> String {
        self.core.backend_label()
    }

    pub fn adapter_name(&self) -> &str {
        self.core.adapter_name()
    }

    pub fn size(&self) -> (u32, u32) {
        (self.core.width, self.core.height)
    }

    pub fn resize(&mut self, width: u32, height: u32) -> Result<(), String> {
        let width = width.max(1);
        let height = height.max(1);
        if self.core.width == width && self.core.height == height {
            return Ok(());
        }
        self.core.resize_depth(width, height)?;
        let (tex, view, buf, row) =
            create_offscreen_target(&self.core.device, self.core.color_format, width, height);
        self.color_texture = tex;
        self.color_view = view;
        self.readback_buf = buf;
        self.padded_bytes_per_row = row;
        Ok(())
    }

    /// Render `scene` on the GPU and synchronously read back tightly packed RGBA8 pixels.
    pub fn render_scene_rgba(&mut self, scene: &PixelSceneFrame) -> Result<Vec<u8>, String> {
        if self.core.is_device_lost() {
            return Err("wgpu offscreen device lost".into());
        }
        let mut encoder =
            self.core
                .device
                .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                    label: Some("os-scene-offscreen-encoder"),
                });
        self.core
            .encode_scene(&mut encoder, &self.color_view, scene);
        encoder.copy_texture_to_buffer(
            wgpu::TexelCopyTextureInfo {
                texture: &self.color_texture,
                mip_level: 0,
                origin: wgpu::Origin3d::ZERO,
                aspect: wgpu::TextureAspect::All,
            },
            wgpu::TexelCopyBufferInfo {
                buffer: &self.readback_buf,
                layout: wgpu::TexelCopyBufferLayout {
                    offset: 0,
                    bytes_per_row: Some(self.padded_bytes_per_row),
                    rows_per_image: Some(self.core.height),
                },
            },
            wgpu::Extent3d {
                width: self.core.width,
                height: self.core.height,
                depth_or_array_layers: 1,
            },
        );
        self.core.queue.submit(Some(encoder.finish()));

        let slice = self.readback_buf.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        self.core
            .device
            .poll(wgpu::PollType::wait_indefinitely())
            .map_err(|e| format!("wgpu device poll: {e}"))?;
        rx.recv()
            .map_err(|_| "wgpu readback channel closed".to_string())?
            .map_err(|e| format!("wgpu buffer map_async: {e}"))?;

        let mapped = slice
            .get_mapped_range()
            .map_err(|e| format!("wgpu get_mapped_range: {e}"))?;
        let unpadded_row = (self.core.width as usize) * 4;
        let padded_row = self.padded_bytes_per_row as usize;
        let mut out = vec![0u8; unpadded_row * (self.core.height as usize)];
        for y in 0..(self.core.height as usize) {
            let src = &mapped[(y * padded_row)..(y * padded_row + unpadded_row)];
            let dst = &mut out[(y * unpadded_row)..((y + 1) * unpadded_row)];
            dst.copy_from_slice(src);
        }
        drop(mapped);
        self.readback_buf.unmap();
        Ok(out)
    }
}

fn poll_wgpu_init(
    instance: &wgpu::Instance,
    surface: Option<&wgpu::Surface<'static>>,
) -> Result<(wgpu::Adapter, wgpu::Device, wgpu::Queue), String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|e| format!("wgpu init runtime: {e}"))?;
    rt.block_on(async {
        let adapter = match instance
            .request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::default(),
                compatible_surface: surface,
                force_fallback_adapter: false,
                ..Default::default()
            })
            .await
        {
            Ok(a) => a,
            Err(primary_err) => instance
                .request_adapter(&wgpu::RequestAdapterOptions {
                    power_preference: wgpu::PowerPreference::LowPower,
                    compatible_surface: surface,
                    force_fallback_adapter: true,
                    ..Default::default()
                })
                .await
                .map_err(|fallback_err| {
                    format!(
                        "wgpu request_adapter failed (primary: {primary_err}; fallback: {fallback_err})"
                    )
                })?,
        };
        let limits = wgpu::Limits::downlevel_webgl2_defaults().using_resolution(adapter.limits());
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("os-native-gui-scene-device"),
                required_features: wgpu::Features::empty(),
                required_limits: limits,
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

fn create_init_buffer(
    device: &wgpu::Device,
    queue: &wgpu::Queue,
    label: &str,
    usage: wgpu::BufferUsages,
    data: &[u8],
) -> wgpu::Buffer {
    let size = (data.len().max(16) as u64).next_multiple_of(4);
    let buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some(label),
        size,
        usage: usage | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    if !data.is_empty() {
        queue.write_buffer(&buf, 0, data);
    }
    buf
}

fn create_depth_target(
    device: &wgpu::Device,
    width: u32,
    height: u32,
) -> (wgpu::Texture, wgpu::TextureView) {
    let tex = device.create_texture(&wgpu::TextureDescriptor {
        label: Some("os-scene-depth"),
        size: wgpu::Extent3d {
            width: width.max(1),
            height: height.max(1),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: wgpu::TextureFormat::Depth32Float,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
        view_formats: &[],
        texture_binding_view_dimension: None,
    });
    let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
    (tex, view)
}

fn create_offscreen_target(
    device: &wgpu::Device,
    format: wgpu::TextureFormat,
    width: u32,
    height: u32,
) -> (wgpu::Texture, wgpu::TextureView, wgpu::Buffer, u32) {
    let tex = device.create_texture(&wgpu::TextureDescriptor {
        label: Some("os-scene-offscreen-color"),
        size: wgpu::Extent3d {
            width: width.max(1),
            height: height.max(1),
            depth_or_array_layers: 1,
        },
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format,
        usage: wgpu::TextureUsages::RENDER_ATTACHMENT | wgpu::TextureUsages::COPY_SRC,
        view_formats: &[],
        texture_binding_view_dimension: None,
    });
    let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
    let unpadded = width.max(1) * 4;
    let padded = align_up_u32(unpadded, wgpu::COPY_BYTES_PER_ROW_ALIGNMENT);
    let buf = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("os-scene-offscreen-readback"),
        size: (padded as u64) * (height.max(1) as u64),
        usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
        mapped_at_creation: false,
    });
    (tex, view, buf, padded)
}

fn push_mesh_uniform_slot(
    out: &mut Vec<u8>,
    stride: usize,
    view_proj: &[f32; 16],
    model: &[f32; 16],
    light_dir: [f32; 3],
    material_mode: PixelMaterialMode,
    time_sec: f32,
) {
    let start = out.len();
    for v in view_proj {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in model {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in light_dir {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mode_f = (material_mode as u32) as f32;
    out.extend_from_slice(&mode_f.to_le_bytes());
    out.extend_from_slice(&time_sec.to_le_bytes());
    out.extend_from_slice(&0.0f32.to_le_bytes());
    out.extend_from_slice(&0.0f32.to_le_bytes());
    out.extend_from_slice(&0.0f32.to_le_bytes());
    let written = out.len() - start;
    if written < stride {
        out.resize(start + stride, 0);
    }
}

fn push_overlay_vertex(out: &mut Vec<u8>, pos: [f32; 2], color: [f32; 4]) {
    out.extend_from_slice(&pos[0].to_le_bytes());
    out.extend_from_slice(&pos[1].to_le_bytes());
    for c in color {
        out.extend_from_slice(&c.to_le_bytes());
    }
}

fn push_overlay_quad(
    out: &mut Vec<u8>,
    p0: [f32; 2],
    p1: [f32; 2],
    p2: [f32; 2],
    p3: [f32; 2],
    color: [f32; 4],
) {
    push_overlay_vertex(out, p0, color);
    push_overlay_vertex(out, p1, color);
    push_overlay_vertex(out, p2, color);
    push_overlay_vertex(out, p0, color);
    push_overlay_vertex(out, p2, color);
    push_overlay_vertex(out, p3, color);
}

#[inline]
fn align_up_u32(val: u32, align: u32) -> u32 {
    if align <= 1 {
        val
    } else {
        val.div_ceil(align) * align
    }
}
