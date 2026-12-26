//! Les constantes et les structures de la carte VMware SVGA II, telles que
//! ses en-têtes publics les définissent. C'est le seul module du pilote qui
//! en reprend quelque chose ; seules les valeurs dont il se sert y sont.
//!
//! Origine : Mesa 21.3.9 (celui de l'ICD, ADR-027),
//! `src/gallium/drivers/svga/include/` : `svga_reg.h` (registres, file,
//! tampons de commandes), `svga3d_cmd.h`, `svga3d_dx.h`, `svga3d_types.h`,
//! `svga3d_devcaps.h`, `svga3d_limits.h`, `svga3d_surfacedefs.h` (commandes 3D,
//! limites, formats) et `VGPU10ShaderTokens.h` (shaders).
//! Les noms que ces en-têtes n'ont pas encore ([`CAP_DX`],
//! [`CAP2_DX2`], [`CAP2_DX3`], [`CB_FLAG_DX_CONTEXT`], les champs `offset` et
//! `dx_context` de [`CommandBufferHeader`]) viennent de la version suivante du
//! même `svga_reg.h` (© 1998-2021 VMware, Inc., « GPL-2.0 OR MIT », prise ici
//! sous la licence MIT), telle que VirtualBox la distribue
//! (`src/VBox/Devices/Graphics/vmsvga_include/svga_reg.h`, commit 9bdaee97).
//!
//! Licence de ces en-têtes (MIT), qui vaut pour ce module :
//!
//! ```text
//! Copyright 1998-2021 VMware, Inc.  All rights reserved.
//!
//! Permission is hereby granted, free of charge, to any person
//! obtaining a copy of this software and associated documentation
//! files (the "Software"), to deal in the Software without
//! restriction, including without limitation the rights to use, copy,
//! modify, merge, publish, distribute, sublicense, and/or sell copies
//! of the Software, and to permit persons to whom the Software is
//! furnished to do so, subject to the following conditions:
//!
//! The above copyright notice and this permission notice shall be
//! included in all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
//! EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//! MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
//! NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
//! BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
//! ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
//! CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! SOFTWARE.
//! ```

// ── The ports and the registers (svga_reg.h) ────────────────────────────────

/// The index port, from the start of the I/O BAR.
pub const PORT_INDEX: u16 = 0;
/// The value port.
pub const PORT_VALUE: u16 = 1;

/// The version the driver asks for (SVGA_ID_2).
pub const ID_2: u32 = 0x900000 << 8 | 2;

pub const REG_ID: u32 = 0;
pub const REG_ENABLE: u32 = 1;
/// The mode the framebuffer shows: its size, its depth, the size of its lines.
pub const REG_WIDTH: u32 = 2;
pub const REG_HEIGHT: u32 = 3;
pub const REG_BITS_PER_PIXEL: u32 = 7;
pub const REG_BYTES_PER_LINE: u32 = 12;
pub const REG_VRAM_SIZE: u32 = 15;
pub const REG_CAPABILITIES: u32 = 17;
/// The size of the FIFO's memory.
pub const REG_MEM_SIZE: u32 = 19;
pub const REG_CONFIG_DONE: u32 = 20;
pub const REG_SYNC: u32 = 21;
pub const REG_BUSY: u32 = 22;
/// How many registers the FIFO's memory starts with.
pub const REG_MEM_REGS: u32 = 30;
/// The size of a line, for every mode; the card works it out when it is 0.
pub const REG_PITCHLOCK: u32 = 32;
/// The card watches what is written to the framebuffer and shows it.
pub const REG_TRACES: u32 = 45;
/// Writing it submits a command buffer: the low half of its address.
pub const REG_COMMAND_LOW: u32 = 48;
pub const REG_COMMAND_HIGH: u32 = 49;
pub const REG_SUGGESTED_GBOBJECT_MEM_SIZE_KB: u32 = 51;
/// A 3D capability: write its index, read its value.
pub const REG_DEV_CAP: u32 = 52;
pub const REG_MOB_MAX_SIZE: u32 = 57;
pub const REG_CAP2: u32 = 59;

pub const CAP_RECT_COPY: u32 = 0x0000_0002;
pub const CAP_CURSOR: u32 = 0x0000_0020;
pub const CAP_ALPHA_CURSOR: u32 = 0x0000_0200;
pub const CAP_3D: u32 = 0x0000_4000;
pub const CAP_EXTENDED_FIFO: u32 = 0x0000_8000;
pub const CAP_PITCHLOCK: u32 = 0x0002_0000;
pub const CAP_IRQMASK: u32 = 0x0004_0000;
pub const CAP_GMR: u32 = 0x0010_0000;
pub const CAP_TRACES: u32 = 0x0020_0000;
pub const CAP_GMR2: u32 = 0x0040_0000;
pub const CAP_SCREEN_OBJECT_2: u32 = 0x0080_0000;
pub const CAP_COMMAND_BUFFERS: u32 = 0x0100_0000;
pub const CAP_COMMAND_BUFFERS_2: u32 = 0x0400_0000;
/// Guest-backed objects: surfaces whose content lives in the guest's memory.
pub const CAP_GBOBJECTS: u32 = 0x0800_0000;
/// The DX contexts, the way a Direct3D 10 or 11 driver draws.
pub const CAP_DX: u32 = 0x1000_0000;
/// [`REG_CAP2`] exists.
pub const CAP_CAP2_REGISTER: u32 = 0x8000_0000;

pub const CAP2_GROW_OTABLE: u32 = 0x0000_0001;
pub const CAP2_INTRA_SURFACE_COPY: u32 = 0x0000_0002;
pub const CAP2_DX2: u32 = 0x0000_0004;
pub const CAP2_DX3: u32 = 0x0000_0400;

// ── The FIFO (svga_reg.h) ───────────────────────────────────────────────────

/// Its registers, words at the start of its memory: the bounds of the commands
/// (in bytes), the guest's and the card's positions.
pub const FIFO_MIN: usize = 0;
pub const FIFO_MAX: usize = 1;
pub const FIFO_NEXT_CMD: usize = 2;
pub const FIFO_STOP: usize = 3;
/// With [`CAP_EXTENDED_FIFO`].
pub const FIFO_CAPABILITIES: usize = 4;
/// The last fence the card has passed, with [`FIFO_CAP_FENCE`].
pub const FIFO_FENCE: usize = 6;

pub const FIFO_CAP_FENCE: u32 = 1 << 0;

/// Copies a rectangle of the framebuffer: source x, y, destination x, y,
/// width, height.
pub const CMD_RECT_COPY: u32 = 3;
/// Writes its number to [`FIFO_FENCE`].
pub const CMD_FENCE: u32 = 30;

// ── The command buffers (svga_reg.h) ────────────────────────────────────────

/// The context that takes the commands about the contexts themselves.
pub const CB_CONTEXT_DEVICE: u32 = 0x3F;
/// The context of the drawing commands.
pub const CB_CONTEXT_0: u32 = 0;
pub const CB_MAX_SIZE: usize = 512 * 1024;

pub const CB_STATUS_NONE: u32 = 0;
pub const CB_STATUS_COMPLETED: u32 = 1;
pub const CB_STATUS_QUEUE_FULL: u32 = 2;
pub const CB_STATUS_COMMAND_ERROR: u32 = 3;
pub const CB_STATUS_CB_HEADER_ERROR: u32 = 4;
pub const CB_STATUS_PREEMPTED: u32 = 5;
pub const CB_STATUS_SUBMISSION_ERROR: u32 = 6;

/// No interrupt when the buffer ends.
pub const CB_FLAG_NO_IRQ: u32 = 1 << 0;
/// `dx_context` names the DX context of the commands.
pub const CB_FLAG_DX_CONTEXT: u32 = 1 << 1;

/// SVGACBHeader: what the card reads at a submission, and where it leaves the
/// status. Its address is a multiple of 64.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default)]
pub struct CommandBufferHeader {
    pub status: u32,
    /// Where the faulty command starts, with [`CB_STATUS_COMMAND_ERROR`].
    pub error_offset: u32,
    pub id: u64,
    pub flags: u32,
    /// The size of the commands, in bytes.
    pub length: u32,
    /// Their physical address.
    pub address: u64,
    pub offset: u32,
    pub dx_context: u32,
    pub must_be_zero: [u32; 6],
}

const _: () = {
    assert!(core::mem::size_of::<CommandBufferHeader>() == 64);
    assert!(core::mem::offset_of!(CommandBufferHeader, status) == 0);
    assert!(core::mem::offset_of!(CommandBufferHeader, error_offset) == 4);
    assert!(core::mem::offset_of!(CommandBufferHeader, id) == 8);
    assert!(core::mem::offset_of!(CommandBufferHeader, flags) == 16);
    assert!(core::mem::offset_of!(CommandBufferHeader, length) == 20);
    assert!(core::mem::offset_of!(CommandBufferHeader, address) == 24);
    assert!(core::mem::offset_of!(CommandBufferHeader, offset) == 32);
    assert!(core::mem::offset_of!(CommandBufferHeader, dx_context) == 36);
};

/// Starts (1) or stops (0) a context: `{enable, context}`, for
/// [`CB_CONTEXT_DEVICE`].
pub const DC_CMD_START_STOP_CONTEXT: u32 = 1;

// ── The 3D capabilities (svga3d_devcaps.h) ──────────────────────────────────

pub const DEVCAP_3D: u32 = 0;
pub const DEVCAP_MAX_RENDER_TARGETS: u32 = 8;
pub const DEVCAP_MAX_TEXTURE_WIDTH: u32 = 19;
pub const DEVCAP_DXCONTEXT: u32 = 95;
/// What a surface of B8G8R8A8_UNORM can be used for (a mask, 0: nothing).
pub const DEVCAP_DXFMT_B8G8R8A8_UNORM: u32 = 240;
pub const DEVCAP_SM41: u32 = 244;
pub const DEVCAP_SM5: u32 = 258;
/// How many there are.
pub const DEVCAP_MAX: u32 = 261;
pub const DEVCAP_MAX_CONTEXT_IDS: u32 = 77;
pub const DEVCAP_MAX_SURFACE_IDS: u32 = 78;
/// What a surface of each format can be used for: two runs of capabilities,
/// of masks where [`DXFMT_MULTISAMPLE`] is a use.
pub const DEVCAP_DXFMT: [core::ops::RangeInclusive<u32>; 2] = [100..=243, 250..=257];
pub const DXFMT_MULTISAMPLE: u32 = 1 << 9;
/// Surfaces of several samples: twice, four times, at full quality, eight
/// times.
pub const DEVCAP_MULTISAMPLE: [u32; 4] = [245, 246, 247, 259];

// ── The 3D commands (svga3d_cmd.h, svga3d_dx.h) ─────────────────────────────

/// The commands, objects and values of the 3D commands: those the verifier
/// lets through, those only the kernel may give, and those of the self-test's
/// triangle.
pub mod d3 {
    pub const CMD_DESTROY_GB_MOB: u32 = 1094;
    pub const CMD_DESTROY_GB_SURFACE: u32 = 1098;
    pub const CMD_BIND_GB_SURFACE: u32 = 1099;
    pub const CMD_UPDATE_GB_IMAGE: u32 = 1101;
    pub const CMD_UPDATE_GB_SURFACE: u32 = 1102;
    pub const CMD_READBACK_GB_IMAGE: u32 = 1103;
    pub const CMD_READBACK_GB_SURFACE: u32 = 1104;
    pub const CMD_INVALIDATE_GB_SURFACE: u32 = 1106;
    pub const CMD_SET_OTABLE_BASE64: u32 = 1115;
    pub const CMD_NOP: u32 = 1119;
    pub const CMD_DEFINE_GB_SURFACE_V2: u32 = 1134;
    pub const CMD_DEFINE_GB_MOB64: u32 = 1135;
    pub const CMD_DX_DEFINE_CONTEXT: u32 = 1143;
    pub const CMD_DX_DESTROY_CONTEXT: u32 = 1144;
    pub const CMD_DX_BIND_CONTEXT: u32 = 1145;
    pub const CMD_DX_SET_SINGLE_CONSTANT_BUFFER: u32 = 1148;
    pub const CMD_DX_SET_SHADER_RESOURCES: u32 = 1149;
    pub const CMD_DX_SET_SHADER: u32 = 1150;
    pub const CMD_DX_SET_SAMPLERS: u32 = 1151;
    pub const CMD_DX_DRAW: u32 = 1152;
    pub const CMD_DX_DRAW_INDEXED: u32 = 1153;
    pub const CMD_DX_DRAW_INSTANCED: u32 = 1154;
    pub const CMD_DX_DRAW_INDEXED_INSTANCED: u32 = 1155;
    pub const CMD_DX_DRAW_AUTO: u32 = 1156;
    pub const CMD_DX_SET_INPUT_LAYOUT: u32 = 1157;
    pub const CMD_DX_SET_VERTEX_BUFFERS: u32 = 1158;
    pub const CMD_DX_SET_INDEX_BUFFER: u32 = 1159;
    pub const CMD_DX_SET_TOPOLOGY: u32 = 1160;
    pub const CMD_DX_SET_RENDERTARGETS: u32 = 1161;
    pub const CMD_DX_SET_BLEND_STATE: u32 = 1162;
    pub const CMD_DX_SET_DEPTHSTENCIL_STATE: u32 = 1163;
    pub const CMD_DX_SET_RASTERIZER_STATE: u32 = 1164;
    pub const CMD_DX_DEFINE_QUERY: u32 = 1165;
    pub const CMD_DX_DESTROY_QUERY: u32 = 1166;
    pub const CMD_DX_BIND_QUERY: u32 = 1167;
    pub const CMD_DX_SET_QUERY_OFFSET: u32 = 1168;
    pub const CMD_DX_BEGIN_QUERY: u32 = 1169;
    pub const CMD_DX_END_QUERY: u32 = 1170;
    pub const CMD_DX_READBACK_QUERY: u32 = 1171;
    pub const CMD_DX_SET_PREDICATION: u32 = 1172;
    pub const CMD_DX_SET_SOTARGETS: u32 = 1173;
    pub const CMD_DX_SET_VIEWPORTS: u32 = 1174;
    pub const CMD_DX_SET_SCISSORRECTS: u32 = 1175;
    pub const CMD_DX_CLEAR_RENDERTARGET_VIEW: u32 = 1176;
    pub const CMD_DX_CLEAR_DEPTHSTENCIL_VIEW: u32 = 1177;
    pub const CMD_DX_PRED_COPY_REGION: u32 = 1178;
    pub const CMD_DX_GENMIPS: u32 = 1181;
    pub const CMD_DX_UPDATE_SUBRESOURCE: u32 = 1182;
    pub const CMD_DX_READBACK_SUBRESOURCE: u32 = 1183;
    pub const CMD_DX_DEFINE_SHADERRESOURCE_VIEW: u32 = 1185;
    pub const CMD_DX_DESTROY_SHADERRESOURCE_VIEW: u32 = 1186;
    pub const CMD_DX_DEFINE_RENDERTARGET_VIEW: u32 = 1187;
    pub const CMD_DX_DESTROY_RENDERTARGET_VIEW: u32 = 1188;
    pub const CMD_DX_DEFINE_DEPTHSTENCIL_VIEW: u32 = 1189;
    pub const CMD_DX_DESTROY_DEPTHSTENCIL_VIEW: u32 = 1190;
    pub const CMD_DX_DEFINE_ELEMENTLAYOUT: u32 = 1191;
    pub const CMD_DX_DESTROY_ELEMENTLAYOUT: u32 = 1192;
    pub const CMD_DX_DEFINE_BLEND_STATE: u32 = 1193;
    pub const CMD_DX_DESTROY_BLEND_STATE: u32 = 1194;
    pub const CMD_DX_DEFINE_DEPTHSTENCIL_STATE: u32 = 1195;
    pub const CMD_DX_DESTROY_DEPTHSTENCIL_STATE: u32 = 1196;
    pub const CMD_DX_DEFINE_RASTERIZER_STATE: u32 = 1197;
    pub const CMD_DX_DESTROY_RASTERIZER_STATE: u32 = 1198;
    pub const CMD_DX_DEFINE_SAMPLER_STATE: u32 = 1199;
    pub const CMD_DX_DESTROY_SAMPLER_STATE: u32 = 1200;
    pub const CMD_DX_DEFINE_SHADER: u32 = 1201;
    pub const CMD_DX_DESTROY_SHADER: u32 = 1202;
    pub const CMD_DX_BIND_SHADER: u32 = 1203;
    pub const CMD_DX_DEFINE_STREAMOUTPUT: u32 = 1204;
    pub const CMD_DX_DESTROY_STREAMOUTPUT: u32 = 1205;
    pub const CMD_DX_SET_STREAMOUTPUT: u32 = 1206;
    pub const CMD_DX_SET_COTABLE: u32 = 1207;
    pub const CMD_DX_BUFFER_COPY: u32 = 1209;
    pub const CMD_DX_TRANSFER_FROM_BUFFER: u32 = 1210;
    /// Then the pixel and the geometry shader's.
    pub const CMD_DX_SET_VS_CONSTANT_BUFFER_OFFSET: u32 = 1220;
    pub const CMD_DX_SET_PS_CONSTANT_BUFFER_OFFSET: u32 = 1221;
    pub const CMD_DX_SET_GS_CONSTANT_BUFFER_OFFSET: u32 = 1222;

    /// The largest command (SVGA_CB_MAX_COMMAND_SIZE), in bytes.
    pub const MAX_COMMAND_BYTES: u32 = 32 * 1024;

    // The slots of a DX context (svga3d_dx.h).
    pub const MAX_VERTEX_BUFFERS: u32 = 32;
    pub const MAX_STREAM_OUTPUT_TARGETS: u32 = 4;
    pub const MAX_SHADER_RESOURCES: u32 = 128;
    pub const MAX_CONSTANT_BUFFERS: u32 = 16;
    pub const MAX_CONSTANT_BUFFER_BYTES: u32 = 4096 * 4 * 4;
    pub const MAX_SAMPLERS: u32 = 16;
    pub const MAX_VIEWPORTS: u32 = 16;
    pub const MAX_SCISSOR_RECTS: u32 = 16;
    pub const MAX_RENDER_TARGETS: u32 = 8;
    pub const MAX_VERTEX_ELEMENTS: u32 = 32;
    pub const MAX_STREAM_OUTPUT_DECLARATIONS: usize = 64;

    /// The layers of a surface, up to shader model 4.
    pub const MAX_LAYERS: u32 = 512;

    /// The size of what the card writes for a query of each type
    /// (SVGA3D_QUERYTYPE_*, up to DX10), after the state of the query. The
    /// disjoint timestamp counts with the padding that a C compiler gives it.
    pub const QUERY_RESULT_BYTES: [u32; 8] = [4, 8, 16, 88, 4, 16, 4, 8];
    /// SVGA3dQueryState.
    pub const QUERY_STATE_BYTES: u32 = 4;

    pub const INVALID_ID: u32 = u32::MAX;

    /// A memory object described by its first page and its size.
    pub const MOBFMT_RANGE: u32 = 3;
    /// By its only page; by a page of the numbers of its pages, 64 bits each;
    /// by a page of the numbers of such pages.
    pub const MOBFMT_PTDEPTH64_0: u32 = 4;
    pub const MOBFMT_PTDEPTH64_1: u32 = 5;
    pub const MOBFMT_PTDEPTH64_2: u32 = 6;

    /// The tables of objects that the card keeps in the guest's memory, by
    /// type.
    pub const OTABLE_TYPES: u32 = 6;
    pub const OTABLE_MOB: u32 = 0;
    pub const OTABLE_SURFACE: u32 = 1;
    pub const OTABLE_DXCONTEXT: u32 = 5;
    /// The size of an entry of each (SVGAOTableMobEntry,
    /// SVGAOTableSurfaceEntry, SVGAOTableDXContextEntry).
    pub const OTABLE_MOB_ENTRY_BYTES: u32 = 16;
    pub const OTABLE_SURFACE_ENTRY_BYTES: u32 = 64;
    pub const OTABLE_DXCONTEXT_ENTRY_BYTES: u32 = 8;
    /// The tables of a DX context, by type (render target views to shaders).
    pub const COTABLE_TYPES: u32 = 11;
    /// The size of a DX context's memory (SVGADXContextMobFormat).
    pub const DX_CONTEXT_BYTES: usize = 8192;

    pub const SURFACE_CUBEMAP: u32 = 1 << 0;
    pub const SURFACE_HINT_STATIC: u32 = 1 << 1;
    pub const SURFACE_HINT_DYNAMIC: u32 = 1 << 2;
    pub const SURFACE_HINT_INDEXBUFFER: u32 = 1 << 3;
    pub const SURFACE_HINT_VERTEXBUFFER: u32 = 1 << 4;
    pub const SURFACE_HINT_TEXTURE: u32 = 1 << 5;
    pub const SURFACE_HINT_RENDERTARGET: u32 = 1 << 6;
    pub const SURFACE_HINT_DEPTHSTENCIL: u32 = 1 << 7;
    pub const SURFACE_HINT_WRITEONLY: u32 = 1 << 8;
    pub const SURFACE_VOLUME: u32 = 1 << 15;
    pub const SURFACE_1D: u32 = 1 << 18;
    pub const SURFACE_ARRAY: u32 = 1 << 19;
    pub const SURFACE_BIND_VERTEX_BUFFER: u32 = 1 << 20;
    pub const SURFACE_BIND_INDEX_BUFFER: u32 = 1 << 21;
    pub const SURFACE_BIND_CONSTANT_BUFFER: u32 = 1 << 22;
    pub const SURFACE_BIND_SHADER_RESOURCE: u32 = 1 << 23;
    pub const SURFACE_BIND_RENDER_TARGET: u32 = 1 << 24;
    pub const SURFACE_BIND_DEPTH_STENCIL: u32 = 1 << 25;
    pub const SURFACE_BIND_STREAM_OUTPUT: u32 = 1 << 26;
    pub const SURFACE_STAGING_UPLOAD: u32 = 1 << 27;
    pub const SURFACE_STAGING_DOWNLOAD: u32 = 1 << 28;
    pub const SURFACE_HINT_INDIRECT_UPDATE: u32 = 1 << 29;
    pub const SURFACE_TRANSFER_FROM_BUFFER: u32 = 1 << 30;

    pub const FORMAT_BUFFER: u32 = 37;
    pub const FORMAT_R32G32B32A32_FLOAT: u32 = 122;
    pub const FORMAT_B8G8R8A8_UNORM: u32 = 141;

    /// The side of a block of each format, in pixels, and its size in bytes
    /// (svga3d_surface_descs, svga3d_surfacedefs.h). 0 bytes: a format that is
    /// not one, or whose planes have sizes of their own (video), that no
    /// surface of a process may have.
    #[rustfmt::skip]
    pub const FORMAT_BLOCKS: [(u8, u8); 145] = [
        (1, 0), (1, 4), (1, 4), (1, 2), (1, 2), (1, 2), (1, 2), (1, 4), (1, 2), (1, 4),
        (1, 2), (1, 1), (1, 1), (1, 2), (1, 2), (4, 8), (4, 16), (4, 16), (4, 16), (4, 16),
        (1, 2), (1, 2), (1, 4), (1, 0), (1, 8), (1, 16), (1, 4), (1, 2), (1, 4), (1, 2),
        (1, 4), (1, 4), (1, 1), (1, 2), (1, 4), (1, 4), (1, 8), (1, 1), (1, 4), (1, 4),
        (1, 4), (1, 8), (1, 0), (1, 0), (1, 0), (1, 0), (1, 16), (1, 16), (1, 16), (1, 12),
        (1, 12), (1, 12), (1, 12), (1, 8), (1, 8), (1, 8), (1, 8), (1, 8), (1, 8), (1, 8),
        (1, 8), (1, 8), (1, 8), (1, 8), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4),
        (1, 4), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4),
        (1, 4), (1, 4), (1, 4), (1, 2), (1, 2), (1, 2), (1, 2), (1, 2), (1, 2), (1, 2),
        (1, 2), (1, 2), (1, 1), (1, 1), (1, 1), (1, 1), (1, 1), (1, 1), (1, 4), (1, 2),
        (1, 2), (4, 8), (4, 8), (4, 16), (4, 16), (4, 16), (4, 16), (4, 8), (4, 8), (4, 8),
        (4, 16), (4, 16), (4, 16), (1, 4), (1, 4), (1, 4), (1, 4), (1, 4), (1, 2), (1, 4),
        (1, 4), (1, 0), (1, 16), (1, 8), (1, 8), (1, 8), (1, 4), (1, 4), (1, 4), (1, 4),
        (1, 4), (1, 4), (1, 2), (1, 2), (1, 2), (1, 1), (4, 8), (4, 16), (4, 16), (1, 2),
        (1, 2), (1, 4), (1, 4), (4, 8), (4, 16),
    ];

    pub const RESOURCE_TEXTURE2D: u32 = 3;
    pub const PRIMITIVE_TRIANGLELIST: u32 = 1;
    pub const INPUT_PER_VERTEX_DATA: u32 = 0;

    pub const SHADERTYPE_VS: u32 = 1;
    pub const SHADERTYPE_PS: u32 = 2;
    pub const SHADERTYPE_GS: u32 = 3;

    pub const FILLMODE_FILL: u8 = 3;
    pub const CULL_NONE: u8 = 1;
    pub const BLENDOP_ZERO: u8 = 1;
    pub const BLENDOP_ONE: u8 = 2;
    pub const BLENDEQ_ADD: u8 = 1;
    pub const COLOR_WRITE_ENABLE_ALL: u8 = 0xF;
    pub const LOGICOP_COPY: u8 = 1;
    pub const DEPTH_WRITE_MASK_ZERO: u8 = 0;
    pub const CMP_ALWAYS: u8 = 8;
    pub const STENCILOP_KEEP: u8 = 1;
}

// ── The shaders' tokens, for the self-test (VGPU10ShaderTokens.h) ───────────

/// The tokens of the two shaders of the self-test.
#[cfg(any(test, feature = "self-test"))]
pub mod vgpu10 {
    pub const PIXEL_SHADER: u32 = 0;
    pub const VERTEX_SHADER: u32 = 1;

    pub const OPCODE_MOV: u32 = 54;
    pub const OPCODE_RET: u32 = 62;
    pub const OPCODE_DCL_INPUT: u32 = 95;
    pub const OPCODE_DCL_INPUT_PS: u32 = 98;
    pub const OPCODE_DCL_OUTPUT: u32 = 101;
    pub const OPCODE_DCL_OUTPUT_SIV: u32 = 103;

    pub const INTERPOLATION_LINEAR: u32 = 2;
    pub const NAME_POSITION: u32 = 1;

    pub const OPERAND_4_COMPONENT: u32 = 2;
    pub const OPERAND_MASK_MODE: u32 = 0;
    pub const OPERAND_SWIZZLE_MODE: u32 = 1;
    pub const OPERAND_TYPE_INPUT: u32 = 1;
    pub const OPERAND_TYPE_OUTPUT: u32 = 2;
    pub const OPERAND_INDEX_1D: u32 = 1;

    /// SVGA3dDXSignatureHeader.headerVersion (svga3d_dx.h).
    pub const SIGNATURE_HEADER_VERSION_0: u32 = 0x08A9_2D12;
    /// The meaning of a register that has none of the fixed ones.
    pub const SEMANTIC_UNDEFINED: u32 = 0;
    pub const SEMANTIC_POSITION: u32 = 1;
}
