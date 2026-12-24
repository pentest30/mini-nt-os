//! Les commandes 3D de l'auto-test, mises en mots : chacune a un en-tête
//! (son numéro, la taille de son corps) puis son corps, dont les structures
//! sont celles de `svga3d_cmd.h` et de `svga3d_dx.h` (voir [`crate::vmware`]).
//! Seules celles du triangle y sont (ADR-006 : la 3D reste hors du noyau).
//!
//! Pas d'IRQL propre : du calcul, qui alloue (`<= DISPATCH_LEVEL`).

use alloc::vec::Vec;

use crate::memory::Memory;
use crate::vmware::d3::*;

/// A piece of a vertex: where it is in the vertex, and the register the
/// vertex shader reads it from.
pub struct Element {
    pub offset: u32,
    pub format: u32,
    pub register: u32,
}

/// Commands to submit together.
#[derive(Default)]
pub struct Commands {
    words: Vec<u32>,
}

/// Four bytes, in memory order.
fn bytes(bytes: [u8; 4]) -> u32 {
    u32::from_le_bytes(bytes)
}

/// The two words of a 64-bit field, in memory order.
fn halves(value: u64) -> [u32; 2] {
    [value as u32, (value >> 32) as u32]
}

impl Commands {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn words(&self) -> &[u32] {
        &self.words
    }

    fn push(&mut self, id: u32, body: &[u32]) -> &mut Self {
        self.words.extend([id, body.len() as u32 * 4]);
        self.words.extend(body);
        self
    }

    pub fn nop(&mut self) -> &mut Self {
        self.push(CMD_NOP, &[])
    }

    // ── Objects in the guest's memory ───────────────────────────────────────

    /// Gives the card the memory of its table of objects of the type `table`,
    /// empty.
    pub fn set_object_table(&mut self, table: u32, memory: &Memory) -> &mut Self {
        let [low, high] = halves(memory.page());
        self.push(CMD_SET_OTABLE_BASE64, &[table, low, high, memory.bytes() as u32, 0, MOBFMT_RANGE])
    }

    /// Defines the memory object `mob`, contiguous.
    pub fn define_mob(&mut self, mob: u32, memory: &Memory) -> &mut Self {
        let [low, high] = halves(memory.page());
        self.push(CMD_DEFINE_GB_MOB64, &[mob, MOBFMT_RANGE, low, high, memory.bytes() as u32])
    }

    /// Defines a surface: one image, one level.
    fn define_surface(&mut self, surface: u32, flags: u32, format: u32, width: u32, height: u32) -> &mut Self {
        // Flags, format, levels, samples, filter, size, array size, padding.
        self.push(CMD_DEFINE_GB_SURFACE_V2, &[surface, flags, format, 1, 0, 0, width, height, 1, 1, 0])
    }

    /// Defines a surface that the card draws in, B8G8R8A8.
    pub fn define_target(&mut self, surface: u32, width: u32, height: u32) -> &mut Self {
        let flags = SURFACE_HINT_RENDERTARGET | SURFACE_BIND_RENDER_TARGET;
        self.define_surface(surface, flags, FORMAT_B8G8R8A8_UNORM, width, height)
    }

    /// Defines a surface of `bytes` bytes of vertices.
    pub fn define_vertices(&mut self, surface: u32, bytes: u32) -> &mut Self {
        let flags = SURFACE_HINT_VERTEXBUFFER | SURFACE_BIND_VERTEX_BUFFER;
        self.define_surface(surface, flags, FORMAT_BUFFER, bytes, 1)
    }

    /// The content of `surface` lives in the memory object `mob`.
    pub fn bind_surface(&mut self, surface: u32, mob: u32) -> &mut Self {
        self.push(CMD_BIND_GB_SURFACE, &[surface, mob])
    }

    /// The card takes the content of `surface` from its memory object.
    pub fn update_surface(&mut self, surface: u32) -> &mut Self {
        self.push(CMD_UPDATE_GB_SURFACE, &[surface])
    }

    /// The card writes the content of `surface` to its memory object.
    pub fn read_back_surface(&mut self, surface: u32) -> &mut Self {
        self.push(CMD_READBACK_GB_SURFACE, &[surface])
    }

    // ── The DX context and its objects ──────────────────────────────────────

    /// Defines the DX context `context`, which keeps its state in `mob`.
    pub fn define_context(&mut self, context: u32, mob: u32) -> &mut Self {
        self.push(CMD_DX_DEFINE_CONTEXT, &[context]).push(CMD_DX_BIND_CONTEXT, &[context, mob, 0])
    }

    /// Gives `context` the memory object of its table of objects of the type
    /// `table`, empty.
    pub fn set_context_table(&mut self, context: u32, table: u32, mob: u32) -> &mut Self {
        self.push(CMD_DX_SET_COTABLE, &[context, mob, table, 0])
    }

    /// Defines the view by which the card draws in `surface`.
    pub fn define_target_view(&mut self, view: u32, surface: u32) -> &mut Self {
        // Its description: level 0, slices from 0, one of them.
        let body = [view, surface, FORMAT_B8G8R8A8_UNORM, RESOURCE_TEXTURE2D, 0, 0, 1];
        self.push(CMD_DX_DEFINE_RENDERTARGET_VIEW, &body)
    }

    /// Defines how the vertex shader reads a vertex of the buffer 0.
    pub fn define_layout(&mut self, layout: u32, elements: &[Element]) -> &mut Self {
        let mut body = Vec::with_capacity(1 + 6 * elements.len());
        body.push(layout);
        for element in elements {
            body.extend([0, element.offset, element.format, INPUT_PER_VERTEX_DATA, 0, element.register]);
        }
        self.push(CMD_DX_DEFINE_ELEMENTLAYOUT, &body)
    }

    /// Defines the state that writes the shader's colour as it is.
    pub fn define_opaque_blend(&mut self, blend: u32) -> &mut Self {
        let mut body = [0; 26];
        body[0] = blend;
        for target in body[2..].chunks_exact_mut(3) {
            target[0] = bytes([0, BLENDOP_ONE, BLENDOP_ZERO, BLENDEQ_ADD]);
            target[1] = bytes([BLENDOP_ONE, BLENDOP_ZERO, BLENDEQ_ADD, COLOR_WRITE_ENABLE_ALL]);
            target[2] = bytes([0, LOGICOP_COPY, 0, 0]);
        }
        self.push(CMD_DX_DEFINE_BLEND_STATE, &body)
    }

    /// Defines the state without a depth or stencil test.
    pub fn define_no_depth(&mut self, state: u32) -> &mut Self {
        let face = bytes([STENCILOP_KEEP, STENCILOP_KEEP, STENCILOP_KEEP, CMP_ALWAYS]);
        let body = [state, bytes([0, DEPTH_WRITE_MASK_ZERO, CMP_ALWAYS, 0]), bytes([0, 0, 0xFF, 0xFF]), face, face];
        self.push(CMD_DX_DEFINE_DEPTHSTENCIL_STATE, &body)
    }

    /// Defines the state that fills the triangles, whichever way they turn.
    pub fn define_fill(&mut self, state: u32) -> &mut Self {
        let body = [
            state,
            bytes([FILLMODE_FILL, CULL_NONE, 0, 0]),
            0,
            0f32.to_bits(),
            0f32.to_bits(),
            // Clipped by depth; no scissor, multisampling or smooth lines.
            bytes([1, 0, 0, 0]),
            1f32.to_bits(),
            0,
        ];
        self.push(CMD_DX_DEFINE_RASTERIZER_STATE, &body)
    }

    /// Defines a shader, whose `bytes` bytes start at `offset` in `mob`.
    pub fn define_shader(
        &mut self,
        context: u32,
        shader: u32,
        kind: u32,
        mob: u32,
        offset: u32,
        bytes: u32,
    ) -> &mut Self {
        self.push(CMD_DX_DEFINE_SHADER, &[shader, kind, bytes])
            .push(CMD_DX_BIND_SHADER, &[context, shader, mob, offset])
    }

    // ── Drawing, in the DX context of the submission ────────────────────────

    pub fn clear_target(&mut self, view: u32, colour: [f32; 4]) -> &mut Self {
        let [red, green, blue, alpha] = colour.map(f32::to_bits);
        self.push(CMD_DX_CLEAR_RENDERTARGET_VIEW, &[view, red, green, blue, alpha])
    }

    /// The states, by number: blend, depth and stencil, rasterizer.
    pub fn set_states(&mut self, blend: u32, depth: u32, rasterizer: u32) -> &mut Self {
        let one = 1f32.to_bits();
        self.push(CMD_DX_SET_BLEND_STATE, &[blend, one, one, one, one, u32::MAX])
            .push(CMD_DX_SET_DEPTHSTENCIL_STATE, &[depth, 0])
            .push(CMD_DX_SET_RASTERIZER_STATE, &[rasterizer])
    }

    pub fn set_shader(&mut self, kind: u32, shader: u32) -> &mut Self {
        self.push(CMD_DX_SET_SHADER, &[shader, kind])
    }

    /// Triangles from the vertices of `surface`, `stride` bytes apart.
    pub fn set_triangles(&mut self, layout: u32, surface: u32, stride: u32) -> &mut Self {
        self.push(CMD_DX_SET_INPUT_LAYOUT, &[layout])
            .push(CMD_DX_SET_VERTEX_BUFFERS, &[0, surface, stride, 0])
            .push(CMD_DX_SET_TOPOLOGY, &[PRIMITIVE_TRIANGLELIST])
    }

    /// Draws in `view`, without a depth buffer, over `width` by `height`.
    pub fn set_target(&mut self, view: u32, width: f32, height: f32) -> &mut Self {
        let (zero, one) = (0f32.to_bits(), 1f32.to_bits());
        self.push(CMD_DX_SET_RENDERTARGETS, &[INVALID_ID, view])
            .push(CMD_DX_SET_VIEWPORTS, &[0, zero, zero, width.to_bits(), height.to_bits(), zero, one])
    }

    pub fn draw(&mut self, vertices: u32) -> &mut Self {
        self.push(CMD_DX_DRAW, &[vertices, 0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::tests::block;

    /// The words that the structures of Mesa 21.3.9's headers give for the
    /// same commands (compiled in C, docs/compat/m8-carte-3d.md).
    const FROM_MESA: &[u32] = &include!("mesa_words.in");

    #[test]
    fn the_commands_are_those_of_the_headers() {
        let memory = block(4);
        let mut commands = Commands::new();
        commands
            .nop()
            .set_object_table(5, &memory)
            .define_mob(7, &memory)
            .define_target(3, 256, 128)
            .define_vertices(4, 96)
            .bind_surface(3, 7)
            .update_surface(3)
            .read_back_surface(3)
            .define_context(2, 7)
            .set_context_table(2, 10, 7)
            .define_target_view(1, 3)
            .define_layout(
                6,
                &[
                    Element { offset: 0, format: FORMAT_R32G32B32A32_FLOAT, register: 0 },
                    Element { offset: 16, format: FORMAT_R32G32B32A32_FLOAT, register: 1 },
                ],
            )
            .define_opaque_blend(8)
            .define_no_depth(9)
            .define_fill(10)
            .define_shader(2, 11, SHADERTYPE_PS, 7, 2048, 164)
            .clear_target(1, [0.25, 0.5, 0.75, 1.0])
            .set_states(8, 9, 10)
            .set_shader(SHADERTYPE_VS, 12)
            .set_triangles(6, 4, 32)
            .set_target(1, 256.0, 128.0)
            .draw(3);
        for (index, (ours, theirs)) in commands.words().iter().zip(FROM_MESA).enumerate() {
            assert_eq!(ours, theirs, "word {index}");
        }
        assert_eq!(commands.words().len(), FROM_MESA.len());
    }
}
