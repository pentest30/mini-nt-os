//! Les deux shaders de l'auto-test, écrits à la main en jetons VGPU10 (ceux
//! de Direct3D 10, `VGPU10ShaderTokens.h`, voir [`crate::vmware`]) : le
//! vertex shader rend la position et la couleur du sommet, le pixel shader la
//! couleur interpolée. Chacun est suivi de ses signatures, qui nomment ses
//! registres d'entrée et de sortie : la carte relie ainsi les sorties de l'un
//! aux entrées de l'autre sans rien deviner.

use crate::vmware::vgpu10::*;

/// The first token of an instruction: `length` tokens, this one included.
const fn instruction(opcode: u32, controls: u32, length: u32) -> u32 {
    opcode | controls << 11 | length << 24
}

/// A register of four components, all written or declared.
const fn whole(kind: u32) -> u32 {
    OPERAND_4_COMPONENT | OPERAND_MASK_MODE << 2 | 0xF << 4 | kind << 12 | OPERAND_INDEX_1D << 20
}

/// A register of four components, read in their order (the swizzle xyzw).
const fn read(kind: u32) -> u32 {
    OPERAND_4_COMPONENT | OPERAND_SWIZZLE_MODE << 2 | 0b11_10_01_00 << 4 | kind << 12 | OPERAND_INDEX_1D << 20
}

/// The version token: shader model 4.0.
const fn version(kind: u32) -> u32 {
    kind << 16 | 4 << 4
}

const IN: u32 = OPERAND_TYPE_INPUT;
const OUT: u32 = OPERAND_TYPE_OUTPUT;

/// `o0 = v0` (the position), `o1 = v1` (the colour).
#[rustfmt::skip]
const VERTEX_PROGRAM: [u32; 26] = [
    version(VERTEX_SHADER), 26,
    instruction(OPCODE_DCL_INPUT, 0, 3), whole(IN), 0,
    instruction(OPCODE_DCL_INPUT, 0, 3), whole(IN), 1,
    instruction(OPCODE_DCL_OUTPUT_SIV, 0, 4), whole(OUT), 0, NAME_POSITION,
    instruction(OPCODE_DCL_OUTPUT, 0, 3), whole(OUT), 1,
    instruction(OPCODE_MOV, 0, 5), whole(OUT), 0, read(IN), 0,
    instruction(OPCODE_MOV, 0, 5), whole(OUT), 1, read(IN), 1,
    instruction(OPCODE_RET, 0, 1),
];

/// `o0 = v1`, interpolated over the triangle.
#[rustfmt::skip]
const PIXEL_PROGRAM: [u32; 14] = [
    version(PIXEL_SHADER), 14,
    instruction(OPCODE_DCL_INPUT_PS, INTERPOLATION_LINEAR, 3), whole(IN), 1,
    instruction(OPCODE_DCL_OUTPUT, 0, 3), whole(OUT), 0,
    instruction(OPCODE_MOV, 0, 5), whole(OUT), 0, read(IN), 1,
    instruction(OPCODE_RET, 0, 1),
];

/// A register of a signature: its number, its meaning, its four components,
/// and the type and precision left to the card.
const fn register(number: u32, semantic: u32) -> [u32; 5] {
    [number, semantic, 0xF, 0, 0]
}

const HEADER_WORDS: usize = 4;
const ENTRY_WORDS: usize = 5;

/// A program followed by its signatures.
const fn with_signatures<const PROGRAM: usize, const INPUTS: usize, const OUTPUTS: usize, const WORDS: usize>(
    program: [u32; PROGRAM],
    inputs: [[u32; 5]; INPUTS],
    outputs: [[u32; 5]; OUTPUTS],
) -> [u32; WORDS] {
    assert!(WORDS == PROGRAM + HEADER_WORDS + ENTRY_WORDS * (INPUTS + OUTPUTS));
    let mut words = [0; WORDS];
    let mut at = 0;
    while at < PROGRAM {
        words[at] = program[at];
        at += 1;
    }
    words[at] = SIGNATURE_HEADER_VERSION_0;
    words[at + 1] = INPUTS as u32;
    words[at + 2] = OUTPUTS as u32;
    at += HEADER_WORDS;
    let mut entry = 0;
    while entry < INPUTS + OUTPUTS {
        let register = if entry < INPUTS { inputs[entry] } else { outputs[entry - INPUTS] };
        let mut word = 0;
        while word < ENTRY_WORDS {
            words[at] = register[word];
            at += 1;
            word += 1;
        }
        entry += 1;
    }
    words
}

/// The vertex shader, with its signatures.
pub const VERTEX: [u32; 50] = with_signatures(
    VERTEX_PROGRAM,
    [register(0, SEMANTIC_UNDEFINED), register(1, SEMANTIC_UNDEFINED)],
    [register(0, SEMANTIC_POSITION), register(1, SEMANTIC_UNDEFINED)],
);

/// The pixel shader, with its signatures: its inputs are the vertex shader's
/// outputs, register for register.
pub const PIXEL: [u32; 33] = with_signatures(
    PIXEL_PROGRAM,
    [register(0, SEMANTIC_POSITION), register(1, SEMANTIC_UNDEFINED)],
    [register(0, SEMANTIC_UNDEFINED)],
);

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// The opcodes of a program, instruction by instruction; the lengths must
    /// lead to its end, as the program's second token gives it.
    fn opcodes(program: &[u32]) -> Vec<u32> {
        let length = program[1] as usize;
        let mut at = 2;
        let mut opcodes = Vec::new();
        while at < length {
            opcodes.push(program[at] & 0x7FF);
            let step = (program[at] >> 24 & 0x7F) as usize;
            assert!(step > 0, "an instruction of no length at {at}");
            at += step;
        }
        assert_eq!(at, length, "the instructions pass the program's end");
        opcodes
    }

    #[test]
    fn the_instructions_fill_the_programs() {
        assert_eq!(opcodes(&VERTEX), [95, 95, 103, 101, 54, 54, 62]);
        assert_eq!(opcodes(&PIXEL), [98, 101, 54, 62]);
    }

    /// The operand tokens, bit by bit (VGPU10OperandToken0).
    #[test]
    fn the_operands_are_whole_registers() {
        assert_eq!((whole(IN), whole(OUT), read(IN)), (0x0010_10F2, 0x0010_20F2, 0x0010_1E46));
        assert_eq!((VERTEX[0], PIXEL[0]), (0x0001_0040, 0x0000_0040));
        assert_eq!(PIXEL[2], 98 | 2 << 11 | 3 << 24);
    }

    #[test]
    fn the_pixel_shader_reads_what_the_vertex_shader_writes() {
        let entries = |shader: &[u32], first: usize, count: usize| -> Vec<[u32; 2]> {
            let at = shader[1] as usize + HEADER_WORDS + first * ENTRY_WORDS;
            (0..count).map(|i| [shader[at + i * ENTRY_WORDS], shader[at + i * ENTRY_WORDS + 1]]).collect()
        };
        assert_eq!((VERTEX[27], VERTEX[28], PIXEL[15], PIXEL[16]), (2, 2, 2, 1));
        assert_eq!(entries(&VERTEX, 2, 2), entries(&PIXEL, 0, 2));
    }
}
