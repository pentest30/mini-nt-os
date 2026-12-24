//! Des tampons hostiles : ce qu'un programme peut donner de faux au
//! vérificateur, commande par commande, tiré de la liste elle-même. Une
//! commande ajoutée à [`ALLOWED`] sans exemple ici fait échouer les tests.

extern crate std;

use alloc::vec;

use super::*;
use crate::commands::{Commands, Element};
use crate::shape::{Description, Shape};

/// The numbers of the card: far from the handles, which start at 1.
const LARGE_MOB: u32 = 501;
const SMALL_MOB: u32 = 502;
const TEXTURE_SID: u32 = 601;
const VERTICES_SID: u32 = 602;
const CONTEXT_CID: u32 = 701;

const LARGE: u32 = 64 * 1024;
const SMALL: u32 = 64;
const VERTICES: u32 = 4000;
const SHADER: u32 = 256;

/// A file with one object of each kind, and one that it gave back.
struct File {
    objects: Objects,
    large: u32,
    small: u32,
    /// 64 × 64 pixels of 4 bytes, 3 levels, 2 layers.
    texture: u32,
    /// [`VERTICES`] bytes.
    vertices: u32,
    /// With a shader of [`SHADER`] bytes and a query, at the place 1.
    context: u32,
    closed: u32,
}

fn shape(format: u32, size: [u32; 3], levels: u32, layers: u32) -> Shape {
    Shape::new(Description { flags: 0, format, size, levels, layers }).expect("a shape")
}

fn file() -> File {
    let mut objects = Objects::new();
    let large = objects.add_buffer(Buffer { id: LARGE_MOB, bytes: LARGE });
    let small = objects.add_buffer(Buffer { id: SMALL_MOB, bytes: SMALL });
    let texture = shape(FORMAT_B8G8R8A8_UNORM, [64, 64, 1], 3, 2);
    let texture = objects.add_surface(Surface::new(TEXTURE_SID, texture));
    let vertices = objects.add_surface(Surface::new(VERTICES_SID, shape(FORMAT_BUFFER, [VERTICES, 1, 1], 1, 1)));
    let context = objects.add_context(Context::new(CONTEXT_CID));
    let closed = objects.add_buffer(Buffer { id: 999, bytes: LARGE });
    objects.remove_buffer(closed);
    let mut file = File { objects, large, small, texture, vertices, context, closed };
    let defined =
        [command(CMD_DX_DEFINE_SHADER, &[1, SHADERTYPE_VS, SHADER]), command(CMD_DX_DEFINE_QUERY, &[1, 0, 0])];
    file.run(&defined.concat()).expect("the shader and the query");
    file
}

impl File {
    fn run(&mut self, words: &[u32]) -> Result<Verified, Refusal> {
        verify(&mut self.objects, Some(self.context), words.to_vec())
    }

    /// Why the command `id` is refused.
    fn refusal(&mut self, id: u32, body: &[u32]) -> Option<Reason> {
        self.run(&command(id, body)).err().map(|refusal| {
            assert_eq!((refusal.command, refusal.offset), (id, 0));
            refusal.reason
        })
    }
}

fn command(id: u32, body: &[u32]) -> Vec<u32> {
    [&[id, body.len() as u32 * 4], body].concat()
}

/// A body of the command `id` that the file may give.
fn example(file: &File, id: u32) -> Vec<u32> {
    let &File { large, texture, vertices, context, .. } = file;
    let image = [0, 0, 0, 64, 64, 1];
    match id {
        CMD_BIND_GB_SURFACE => vec![texture, large],
        CMD_UPDATE_GB_IMAGE => [&[texture, 1, 2][..], &[0, 0, 0, 16, 16, 1]].concat(),
        CMD_READBACK_GB_IMAGE => vec![texture, 1, 2],
        CMD_UPDATE_GB_SURFACE | CMD_READBACK_GB_SURFACE | CMD_INVALIDATE_GB_SURFACE => vec![texture],
        CMD_NOP => vec![],
        CMD_DX_SET_SINGLE_CONSTANT_BUFFER => vec![15, SHADERTYPE_GS, vertices, 256, 1024],
        CMD_DX_SET_SHADER_RESOURCES => vec![126, SHADERTYPE_PS, 5, INVALID_ID],
        CMD_DX_SET_SHADER => vec![1, SHADERTYPE_VS],
        CMD_DX_SET_SAMPLERS => vec![0, SHADERTYPE_PS, 3, 4],
        CMD_DX_DRAW => vec![3, 0],
        CMD_DX_DRAW_INDEXED => vec![3, 0, 0],
        CMD_DX_DRAW_INSTANCED => vec![3, 1, 0, 0],
        CMD_DX_DRAW_INDEXED_INSTANCED => vec![3, 1, 0, 0, 0],
        CMD_DX_DRAW_AUTO | CMD_DX_SET_TOPOLOGY => vec![1],
        CMD_DX_SET_INPUT_LAYOUT
        | CMD_DX_SET_RASTERIZER_STATE
        | CMD_DX_SET_STREAMOUTPUT
        | CMD_DX_GENMIPS
        | CMD_DX_DESTROY_QUERY
        | CMD_DX_BEGIN_QUERY
        | CMD_DX_END_QUERY
        | CMD_DX_READBACK_QUERY
        | CMD_DX_DESTROY_SHADER
        | CMD_DX_DESTROY_SHADERRESOURCE_VIEW
        | CMD_DX_DESTROY_RENDERTARGET_VIEW
        | CMD_DX_DESTROY_DEPTHSTENCIL_VIEW
        | CMD_DX_DESTROY_ELEMENTLAYOUT
        | CMD_DX_DESTROY_BLEND_STATE
        | CMD_DX_DESTROY_DEPTHSTENCIL_STATE
        | CMD_DX_DESTROY_RASTERIZER_STATE
        | CMD_DX_DESTROY_SAMPLER_STATE
        | CMD_DX_DESTROY_STREAMOUTPUT => vec![1],
        CMD_DX_SET_VERTEX_BUFFERS => vec![30, vertices, 32, 0, INVALID_ID, 0, 0],
        CMD_DX_SET_INDEX_BUFFER => vec![vertices, 57, 0],
        CMD_DX_SET_RENDERTARGETS => vec![INVALID_ID, 1, INVALID_ID],
        CMD_DX_SET_BLEND_STATE => vec![1, 0, 0, 0, 0, u32::MAX],
        CMD_DX_SET_DEPTHSTENCIL_STATE => vec![1, 0],
        CMD_DX_DEFINE_QUERY => vec![2, 3, 0],
        CMD_DX_BIND_QUERY => vec![1, large],
        CMD_DX_SET_QUERY_OFFSET => vec![1, 512],
        CMD_DX_SET_PREDICATION => vec![1, 1],
        CMD_DX_SET_SOTARGETS => vec![0, vertices, 0, 64],
        CMD_DX_SET_VIEWPORTS => vec![0; 1 + 2 * 6],
        CMD_DX_SET_SCISSORRECTS => vec![0; 1 + 2 * 4],
        CMD_DX_CLEAR_RENDERTARGET_VIEW => vec![1, 0, 0, 0, 0],
        CMD_DX_CLEAR_DEPTHSTENCIL_VIEW => vec![3, 1, 0],
        CMD_DX_PRED_COPY_REGION => [&[texture, 0, texture, 3][..], &image, &[0, 0, 0]].concat(),
        CMD_DX_UPDATE_SUBRESOURCE => [&[texture, 3][..], &image].concat(),
        CMD_DX_READBACK_SUBRESOURCE => vec![texture, 5],
        CMD_DX_DEFINE_SHADERRESOURCE_VIEW | CMD_DX_DEFINE_DEPTHSTENCIL_VIEW => {
            vec![1, texture, FORMAT_B8G8R8A8_UNORM, RESOURCE_TEXTURE2D, 0, 0, 1, 0]
        }
        CMD_DX_DEFINE_RENDERTARGET_VIEW => vec![1, texture, FORMAT_B8G8R8A8_UNORM, RESOURCE_TEXTURE2D, 0, 0, 1],
        CMD_DX_DEFINE_ELEMENTLAYOUT => [&[1], &[0; 2 * 6][..]].concat(),
        CMD_DX_DEFINE_BLEND_STATE => [&[1], &[0; 25][..]].concat(),
        CMD_DX_DEFINE_DEPTHSTENCIL_STATE => [&[1], &[0; 4][..]].concat(),
        CMD_DX_DEFINE_RASTERIZER_STATE => [&[1], &[0; 7][..]].concat(),
        CMD_DX_DEFINE_SAMPLER_STATE => [&[1], &[0; 10][..]].concat(),
        CMD_DX_DEFINE_SHADER => vec![2, SHADERTYPE_PS, 128],
        CMD_DX_BIND_SHADER => vec![context, 1, large, 1024],
        CMD_DX_DEFINE_STREAMOUTPUT => [&[1, 64], &[0; 4 * 64 + 5][..]].concat(),
        CMD_DX_BUFFER_COPY => vec![vertices, vertices, 0, 2000, 2000],
        CMD_DX_TRANSFER_FROM_BUFFER => [&[vertices, 16, 64, 0, texture, 2][..], &[0, 0, 0, 16, 16, 1]].concat(),
        CMD_DX_SET_VS_CONSTANT_BUFFER_OFFSET
        | CMD_DX_SET_PS_CONSTANT_BUFFER_OFFSET
        | CMD_DX_SET_GS_CONSTANT_BUFFER_OFFSET => vec![15, 256],
        _ => panic!("command {id} is allowed without an example here"),
    }
}

/// The size of the structure of each command, in words, and of what may follow
/// it, as the headers of Mesa 21.3.9 give them (compiled in C,
/// docs/compat/m8-carte-3d.md).
#[rustfmt::skip]
const SIZES_FROM_MESA: &[(u32, usize, usize)] = &[
    (1099, 2, 0), (1101, 9, 0), (1102, 1, 0), (1103, 3, 0), (1104, 1, 0), (1106, 1, 0), (1119, 0, 0), (1148, 5, 0),
    (1149, 2, 1), (1150, 2, 0), (1151, 2, 1), (1152, 2, 0), (1153, 3, 0), (1154, 4, 0), (1155, 5, 0), (1156, 1, 0),
    (1157, 1, 0), (1158, 1, 3), (1159, 3, 0), (1160, 1, 0), (1161, 1, 1), (1162, 6, 0), (1163, 2, 0), (1164, 1, 0),
    (1165, 3, 0), (1166, 1, 0), (1167, 2, 0), (1168, 2, 0), (1169, 1, 0), (1170, 1, 0), (1171, 1, 0), (1172, 2, 0),
    (1173, 1, 3), (1174, 1, 6), (1175, 1, 4), (1176, 5, 0), (1177, 3, 0), (1178, 13, 0), (1181, 1, 0), (1182, 8, 0),
    (1183, 2, 0), (1185, 8, 0), (1186, 1, 0), (1187, 7, 0), (1188, 1, 0), (1189, 8, 0), (1190, 1, 0), (1191, 1, 6),
    (1192, 1, 0), (1193, 26, 0), (1194, 1, 0), (1195, 5, 0), (1196, 1, 0), (1197, 8, 0), (1198, 1, 0),
    (1199, 11, 0), (1200, 1, 0), (1201, 3, 0), (1202, 1, 0), (1203, 4, 0), (1204, 263, 0), (1205, 1, 0),
    (1206, 1, 0), (1209, 5, 0), (1210, 12, 0), (1220, 2, 0), (1221, 2, 0), (1222, 2, 0),
];

/// The words of these structures that name a surface, a buffer or a context,
/// from the same headers.
#[rustfmt::skip]
const OBJECTS_FROM_MESA: &[(u32, usize)] = &[
    (1099, 0), (1099, 1), (1101, 0), (1102, 0), (1103, 0), (1104, 0), (1106, 0), (1148, 2), (1158, 1), (1159, 0),
    (1167, 1), (1173, 1), (1178, 0), (1178, 2), (1182, 0), (1183, 0), (1185, 1), (1187, 1), (1189, 1), (1203, 0),
    (1203, 2), (1209, 0), (1209, 1), (1210, 0), (1210, 4),
];

/// Each word of `body` with its field.
fn fields<'a>(command: &'a Command, body: &'a [u32]) -> impl Iterator<Item = (usize, Field)> + 'a {
    let fields = command.body.iter().chain(command.item.iter().cycle());
    let words = fields.flat_map(|&field| core::iter::repeat_n(field, field.words()));
    (0..body.len()).zip(words)
}

/// `words` hold only numbers of the card that the file of [`file`] has.
fn assert_only_its_own(words: &[u32]) {
    let mut at = 0;
    while at < words.len() {
        let command = ALLOWED.iter().find(|command| command.id == words[at]).expect("an allowed command");
        let body = &words[at + 2..][..words[at + 1] as usize / 4];
        for (index, field) in fields(command, body) {
            let own: &[u32] = match field {
                Field::Surface => &[TEXTURE_SID, VERTICES_SID],
                SurfaceOrNone => &[TEXTURE_SID, VERTICES_SID, INVALID_ID],
                BufferOrNone => &[LARGE_MOB, SMALL_MOB, INVALID_ID],
                Field::Context => &[CONTEXT_CID],
                _ => continue,
            };
            assert!(own.contains(&body[index]), "command {}: the word {index} is {}", command.id, body[index]);
        }
        at += 2 + body.len();
    }
}

#[test]
fn the_list_is_sorted_and_leaves_no_word_unjudged() {
    assert!(ALLOWED.is_sorted_by(|before, after| before.id < after.id));
    for command in ALLOWED {
        let judged = command.body.iter().chain(command.item).any(|field| matches!(field, Checked(_)));
        assert!(!judged || command.check.is_some(), "command {} has words that nothing checks", command.id);
        let places = command.body.iter().any(|field| matches!(field, Place(_) | PlaceOrNone(_) | Field::Context));
        assert!(!places || command.dx, "command {} names the tables of a context", command.id);
    }
}

#[test]
fn the_structures_are_those_of_the_headers() {
    let words = |fields: &[Field]| fields.iter().map(|field| field.words()).sum::<usize>();
    let ours: Vec<_> = ALLOWED.iter().map(|command| (command.id, words(command.body), words(command.item))).collect();
    assert_eq!(ours, SIZES_FROM_MESA);
    let mut objects = Vec::new();
    for command in ALLOWED {
        let one_of_each = vec![0; words(command.body) + words(command.item)];
        for (index, field) in fields(command, &one_of_each) {
            if matches!(field, Field::Surface | SurfaceOrNone | BufferOrNone | Field::Context) {
                objects.push((command.id, index));
            }
        }
    }
    assert_eq!(objects, OBJECTS_FROM_MESA);
}

#[test]
fn each_command_passes_with_the_numbers_of_the_card() {
    for command in ALLOWED {
        let mut file = file();
        let body = example(&file, command.id);
        let words = super::tests::command(command.id, &body);
        let verified = file.run(&words).unwrap_or_else(|refusal| panic!("{refusal:?}"));
        assert_eq!(verified.words().len(), words.len());
        assert_eq!(verified.context(), Some(CONTEXT_CID));
        assert_only_its_own(verified.words());
    }
}

#[test]
fn a_command_of_the_kernel_or_an_unknown_one_refuses_everything() {
    // The tables of objects, the memory objects, the definition of surfaces
    // and contexts, the tables of a context, the screens, the fences in
    // memory, and what neither side knows.
    let kernel = [
        1091, 1092, 1093, 1094, 1096, 1097, 1098, 1100, 1107, 1109, 1115, 1120, 1124, 1126, 1131, 1132, 1133, 1134,
        1135, 1136, 1143, 1144, 1145, 1146, 1147, 1207, 1208, 1211, 1212, 1213, 1214, 1216, 1217, 1219, 1236, 1237,
        1239, 1257, 1265, 1267, 1273, 1275,
    ];
    assert!(kernel.iter().all(|&id| ALLOWED.iter().all(|command| command.id != id)));
    let mut file = file();
    for id in (0..5000).chain([u32::MAX, 1 << 31]) {
        if ALLOWED.iter().any(|command| command.id == id) {
            continue;
        }
        for body in [&[][..], &[0; 4], &[1; 12]] {
            let before = command(CMD_BIND_GB_SURFACE, &[file.texture, file.large]);
            let refusal = file.run(&[&before[..], &command(id, body), &before].concat()).expect_err("refused");
            let offset = before.len() as u32 * 4;
            assert_eq!(refusal, Refusal { command: id, offset, reason: Reason::Forbidden });
        }
    }
    assert!(file.objects.surfaces[&file.texture].backing.is_none(), "nothing before it took effect");
}

#[test]
fn a_wrong_size_is_refused() {
    for command in ALLOWED {
        let mut file = file();
        let body = example(&file, command.id);
        let item: usize = command.item.iter().map(|field| field.words()).sum();
        // A word less, a word more: another command, unless it is a list of
        // words.
        if item != 1 {
            if let Some((_, less)) = body.split_last() {
                assert_eq!(file.refusal(command.id, less), Some(Reason::Size), "command {}", command.id);
            }
            let more = [&body[..], &[0]].concat();
            assert_eq!(file.refusal(command.id, &more), Some(Reason::Size), "command {}", command.id);
        }
        let fixed: usize = command.body.iter().map(|field| field.words()).sum();
        let long = [&body[..fixed], &vec![0; (command.most + 1) * item.max(1)]].concat();
        assert_eq!(file.refusal(command.id, &long), Some(Reason::Size), "command {}", command.id);
        // The size that the header says.
        let words = super::tests::command(command.id, &body);
        for (bytes, reason) in [
            (words[1] + 4, Reason::Truncated),
            (words[1] + 1, Reason::Size),
            (words[1] + 2, Reason::Size),
            (MAX_COMMAND_BYTES, Reason::Truncated),
            (MAX_COMMAND_BYTES + 4, Reason::Size),
            (u32::MAX - 3, Reason::Size),
            (u32::MAX, Reason::Size),
        ] {
            let mut words = words.clone();
            words[1] = bytes;
            let refusal = file.run(&words).expect_err("refused");
            assert_eq!(refusal.reason, reason, "command {} of {bytes} bytes", command.id);
        }
        // The header cut in two.
        assert_eq!(file.run(&words[..1]).expect_err("refused").reason, Reason::Truncated);
    }
}

#[test]
fn a_handle_that_the_file_does_not_have_is_refused() {
    for command in ALLOWED {
        let mut file = file();
        let body = example(&file, command.id);
        let (large, texture, context) = (file.large, file.texture, file.context);
        for (index, field) in fields(command, &body) {
            // Closed, never given, those of the card itself, and those of
            // another kind.
            let mut wrong = vec![0, file.closed, file.closed + 1, LARGE_MOB, TEXTURE_SID, CONTEXT_CID, u32::MAX - 1];
            match field {
                Field::Surface => wrong.extend([large, context, INVALID_ID]),
                SurfaceOrNone => wrong.extend([large, context]),
                BufferOrNone => wrong.extend([texture, context]),
                Field::Context => wrong.extend([large, texture, INVALID_ID]),
                _ => continue,
            }
            let expected = if matches!(field, Field::Context) { Reason::Context } else { Reason::Handle };
            for handle in wrong {
                let mut body = body.clone();
                body[index] = handle;
                assert_eq!(
                    file.refusal(command.id, &body),
                    Some(expected),
                    "command {}: the word {index} is {handle}",
                    command.id
                );
            }
        }
    }
}

#[test]
fn a_place_outside_its_table_is_refused() {
    for command in ALLOWED {
        let mut file = file();
        let body = example(&file, command.id);
        for (index, field) in fields(command, &body) {
            let (limit, none) = match field {
                Place(table) => (table.places(), false),
                PlaceOrNone(table) => (table.places(), true),
                Below(limit) => (limit, false),
                ShaderType => (SHADERTYPE_GS + 1, false),
                _ => continue,
            };
            for value in [limit, u32::MAX - 1, INVALID_ID] {
                let mut body = body.clone();
                body[index] = value;
                let refused = file.refusal(command.id, &body).is_some();
                assert_eq!(refused, !(none && value == INVALID_ID), "command {}: word {index} is {value}", command.id);
            }
        }
    }
    let mut file = file();
    assert_eq!(file.refusal(CMD_DX_SET_SHADER, &[1, 0]), Some(Reason::Value), "no shader type");
}

#[test]
fn the_commands_of_a_context_need_it() {
    for command in ALLOWED {
        let mut file = file();
        let words = super::tests::command(command.id, &example(&file, command.id));
        let result = verify(&mut file.objects, None, words);
        match result {
            Ok(verified) => assert!(!command.dx && verified.context().is_none()),
            Err(refusal) => assert!(command.dx && refusal.reason == Reason::Context),
        }
    }
    let mut file = file();
    let wrong = [0, INVALID_ID, file.texture, file.closed, CONTEXT_CID];
    for handle in wrong {
        let refusal = verify(&mut file.objects, Some(handle), vec![]).expect_err("refused");
        assert_eq!(refusal.reason, Reason::Context);
    }
}

#[test]
fn a_command_does_not_name_another_context_of_the_file() {
    let mut file = file();
    let other = file.objects.add_context(Context::new(702));
    let body = [other, 1, file.large, 0];
    assert_eq!(file.refusal(CMD_DX_BIND_SHADER, &body), Some(Reason::Context));
}

#[test]
fn two_files_with_the_same_handles_get_their_own_numbers() {
    let mut mine = file();
    let mut other = Objects::new();
    // The same handle, given by both files.
    let handle = other.add_buffer(Buffer { id: 77, bytes: LARGE });
    let surface = other.add_surface(Surface::new(88, shape(FORMAT_BUFFER, [16, 1, 1], 1, 1)));
    assert_eq!(handle, mine.large);
    let theirs = verify(&mut other, None, command(CMD_BIND_GB_SURFACE, &[surface, handle])).expect("its own");
    assert_eq!(theirs.words()[2..], [88, 77]);
    let ours = mine.run(&command(CMD_BIND_GB_SURFACE, &[mine.texture, mine.large])).expect("its own");
    assert_eq!(ours.words()[2..], [TEXTURE_SID, LARGE_MOB]);
    // A handle that only the other file has.
    let theirs = (0..100).fold(0, |_, id| other.add_buffer(Buffer { id: 1000 + id, bytes: LARGE }));
    assert_eq!(mine.refusal(CMD_BIND_GB_SURFACE, &[mine.texture, theirs]), Some(Reason::Handle));
}

#[test]
fn a_surface_goes_in_a_buffer_that_holds_all_of_it() {
    let mut file = file();
    assert_eq!(file.refusal(CMD_BIND_GB_SURFACE, &[file.texture, file.small]), Some(Reason::Bounds));
    let bytes = file.objects.surfaces[&file.texture].shape.bytes();
    let short = file.objects.add_buffer(Buffer { id: 503, bytes: bytes - 1 });
    let exact = file.objects.add_buffer(Buffer { id: 504, bytes });
    assert_eq!(file.refusal(CMD_BIND_GB_SURFACE, &[file.texture, short]), Some(Reason::Bounds));
    assert_eq!(file.refusal(CMD_BIND_GB_SURFACE, &[file.texture, exact]), None);
    assert_eq!(file.refusal(CMD_BIND_GB_SURFACE, &[file.texture, INVALID_ID]), None);
}

#[test]
fn a_box_stays_in_the_image_it_names() {
    let mut file = file();
    let (texture, vertices) = (file.texture, file.vertices);
    for body in [
        // The layer 2, the level 3, then boxes too large, empty or far.
        [texture, 2, 0, 0, 0, 0, 1, 1, 1],
        [texture, 0, 3, 0, 0, 0, 1, 1, 1],
        [texture, u32::MAX, 0, 0, 0, 0, 1, 1, 1],
        [texture, 0, 0, 0, 0, 0, 65, 64, 1],
        [texture, 0, 1, 0, 0, 0, 64, 64, 1],
        [texture, 0, 0, 0, 0, 1, 1, 1, 1],
        [texture, 0, 0, 0, 0, 0, 0, 64, 1],
        [texture, 0, 0, 1, 0, 0, u32::MAX, 1, 1],
        [vertices, 0, 0, 1, 0, 0, VERTICES, 1, 1],
        [vertices, 0, 0, 0, 1, 0, 1, 1, 1],
    ] {
        assert_eq!(file.refusal(CMD_UPDATE_GB_IMAGE, &body), Some(Reason::Bounds), "{body:?}");
        let &[surface, layer, level, ref region @ ..] = &body;
        if let Some(image) = layer.checked_mul(3).and_then(|first| first.checked_add(level)) {
            let image = if level == 3 { 6 } else { image };
            let body = [&[surface, image][..], region].concat();
            assert_eq!(file.refusal(CMD_DX_UPDATE_SUBRESOURCE, &body), Some(Reason::Bounds), "{body:?}");
        }
    }
    for image in [[2, 0], [0, 3], [u32::MAX, u32::MAX]] {
        let body = [texture, image[0], image[1]];
        assert_eq!(file.refusal(CMD_READBACK_GB_IMAGE, &body), Some(Reason::Bounds));
    }
    for image in [6, u32::MAX] {
        assert_eq!(file.refusal(CMD_DX_READBACK_SUBRESOURCE, &[texture, image]), Some(Reason::Bounds));
    }
}

#[test]
fn a_copy_stays_in_both_its_surfaces() {
    let mut file = file();
    let (texture, vertices) = (file.texture, file.vertices);
    for body in [
        // Out of the destination, of the source, and images that are not.
        [texture, 0, texture, 3, 1, 0, 0, 64, 64, 1, 0, 0, 0],
        [texture, 0, texture, 3, 0, 0, 0, 64, 64, 1, 0, 1, 0],
        [texture, 0, texture, 1, 0, 0, 0, 64, 64, 1, 0, 0, 0],
        [texture, 6, texture, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0],
        [texture, 0, texture, 6, 0, 0, 0, 1, 1, 1, 0, 0, 0],
        [texture, 0, texture, 3, 0, 0, 0, 1, 1, 1, u32::MAX, 0, 0],
    ] {
        assert_eq!(file.refusal(CMD_DX_PRED_COPY_REGION, &body), Some(Reason::Bounds), "{body:?}");
    }
    for (body, reason) in [
        ([vertices, vertices, 1, 0, VERTICES], Reason::Bounds),
        ([vertices, vertices, 0, 1, VERTICES], Reason::Bounds),
        ([vertices, vertices, 0, u32::MAX, 2], Reason::Bounds),
        ([texture, vertices, 0, 0, 4], Reason::Value),
        ([vertices, texture, 0, 0, 4], Reason::Value),
    ] {
        assert_eq!(file.refusal(CMD_DX_BUFFER_COPY, &body), Some(reason), "{body:?}");
    }
}

#[test]
fn a_transfer_reads_inside_its_buffer() {
    let mut file = file();
    let (texture, vertices) = (file.texture, file.vertices);
    // 8 lines of 16 pixels: 7 pitches and 64 bytes.
    let body = |source, offset, pitch, image, lines| {
        [&[source, offset, pitch, 0, texture, image][..], &[0, 0, 0, 16, lines, 1]].concat()
    };
    let last = VERTICES - 7 * 256 - 64;
    assert_eq!(file.refusal(CMD_DX_TRANSFER_FROM_BUFFER, &body(vertices, last, 256, 0, 8)), None);
    for (body, reason) in [
        (body(vertices, last + 1, 256, 0, 8), Reason::Bounds),
        (body(vertices, last, 257, 0, 8), Reason::Bounds),
        (body(vertices, u32::MAX, 0, 0, 8), Reason::Bounds),
        (body(vertices, 0, u32::MAX, 0, 8), Reason::Bounds),
        (body(vertices, 0, 0, 0, 65), Reason::Bounds),
        (body(vertices, 0, 0, 6, 8), Reason::Bounds),
        (body(texture, 0, 0, 0, 8), Reason::Value),
    ] {
        assert_eq!(file.refusal(CMD_DX_TRANSFER_FROM_BUFFER, &body), Some(reason), "{body:?}");
    }
}

#[test]
fn slots_and_constants_stay_in_their_bounds() {
    let mut file = file();
    let vertices = file.vertices;
    for (id, body) in [
        (CMD_DX_SET_SHADER_RESOURCES, vec![127, SHADERTYPE_PS, 0, 0]),
        (CMD_DX_SET_SHADER_RESOURCES, vec![u32::MAX, SHADERTYPE_PS, 0]),
        (CMD_DX_SET_SAMPLERS, vec![15, SHADERTYPE_PS, 0, 0]),
        (CMD_DX_SET_VERTEX_BUFFERS, vec![31, vertices, 0, 0, vertices, 0, 0]),
        (CMD_DX_SET_VERTEX_BUFFERS, vec![u32::MAX, vertices, 0, 0]),
        (CMD_DX_SET_SINGLE_CONSTANT_BUFFER, vec![0, 1, vertices, 0, MAX_CONSTANT_BUFFER_BYTES + 1]),
        (CMD_DX_SET_SINGLE_CONSTANT_BUFFER, vec![0, 1, file.texture, 0, 16]),
    ] {
        assert_eq!(file.refusal(id, &body), Some(Reason::Value), "command {id}: {body:?}");
    }
    // A buffer of 4000 bytes ends at a multiple of 16; one of 4001 has 4016.
    let odd = file.objects.add_surface(Surface::new(603, shape(FORMAT_BUFFER, [VERTICES + 1, 1, 1], 1, 1)));
    for (surface, offset, bytes, passes) in [
        (vertices, 0, VERTICES, true),
        (vertices, 16, VERTICES, false),
        (vertices, u32::MAX, 16, false),
        (odd, 0, VERTICES + 16, true),
        (odd, 0, VERTICES + 32, false),
    ] {
        let refusal = file.refusal(CMD_DX_SET_SINGLE_CONSTANT_BUFFER, &[0, 1, surface, offset, bytes]);
        assert_eq!(refusal, (!passes).then_some(Reason::Bounds), "{offset} {bytes}");
    }
}

#[test]
fn a_shader_is_read_inside_its_buffer() {
    let mut file = file();
    let bind = |file: &File, place, buffer, offset| command(CMD_DX_BIND_SHADER, &[file.context, place, buffer, offset]);
    let reason = |file: &mut File, words: &[u32]| file.run(words).err().map(|refusal| refusal.reason);
    let (large, small) = (file.large, file.small);
    let end = LARGE - SHADER;
    for (place, buffer, offset, expected) in [
        (1, large, end, None),
        (1, large, end + 1, Some(Reason::Bounds)),
        (1, large, u32::MAX, Some(Reason::Bounds)),
        (1, small, 0, Some(Reason::Bounds)),
        (1, INVALID_ID, 0, None),
        (2, large, 0, Some(Reason::Undefined)),
    ] {
        let words = bind(&file, place, buffer, offset);
        assert_eq!(reason(&mut file, &words), expected, "{place} {buffer} {offset}");
    }
    for bytes in [0, 3, u32::MAX] {
        assert_eq!(file.refusal(CMD_DX_DEFINE_SHADER, &[1, SHADERTYPE_VS, bytes]), Some(Reason::Value));
    }
    // Defined larger in the same buffer, then bound: the new size counts.
    let larger = command(CMD_DX_DEFINE_SHADER, &[1, SHADERTYPE_VS, SHADER + 4]);
    let words = [larger, bind(&file, 1, large, end)].concat();
    assert_eq!(reason(&mut file, &words), Some(Reason::Bounds));
    // Destroyed in the same buffer, or before.
    let destroy = command(CMD_DX_DESTROY_SHADER, &[1]);
    let words = [&destroy[..], &bind(&file, 1, large, 0)].concat();
    assert_eq!(reason(&mut file, &words), Some(Reason::Undefined));
    assert_eq!(reason(&mut file, &destroy), None);
    assert_eq!(reason(&mut file, &destroy), Some(Reason::Undefined));
}

#[test]
fn a_query_writes_inside_its_buffer() {
    let mut file = file();
    let (large, small) = (file.large, file.small);
    // Occlusion: the state and 4 bytes.
    assert_eq!(file.refusal(CMD_DX_BIND_QUERY, &[1, small]), None);
    assert_eq!(file.refusal(CMD_DX_SET_QUERY_OFFSET, &[1, SMALL - 8]), None);
    assert_eq!(file.refusal(CMD_DX_SET_QUERY_OFFSET, &[1, SMALL - 7]), Some(Reason::Bounds));
    assert_eq!(file.refusal(CMD_DX_SET_QUERY_OFFSET, &[1, u32::MAX]), Some(Reason::Bounds));
    // The place kept from a larger buffer counts in a smaller one.
    assert_eq!(file.refusal(CMD_DX_BIND_QUERY, &[1, large]), None);
    assert_eq!(file.refusal(CMD_DX_SET_QUERY_OFFSET, &[1, 1024]), None);
    assert_eq!(file.refusal(CMD_DX_BIND_QUERY, &[1, small]), Some(Reason::Bounds));
    // Placed first, bound next.
    assert_eq!(file.refusal(CMD_DX_DEFINE_QUERY, &[1, 0, 0]), None);
    assert_eq!(file.refusal(CMD_DX_SET_QUERY_OFFSET, &[1, SMALL]), None);
    assert_eq!(file.refusal(CMD_DX_BIND_QUERY, &[1, small]), Some(Reason::Bounds));
    // The statistics of the pipeline: 92 bytes.
    assert_eq!(file.refusal(CMD_DX_DEFINE_QUERY, &[2, 3, 0]), None);
    assert_eq!(file.refusal(CMD_DX_BIND_QUERY, &[2, small]), Some(Reason::Bounds));
    for kind in [8, u32::MAX] {
        assert_eq!(file.refusal(CMD_DX_DEFINE_QUERY, &[3, kind, 0]), Some(Reason::Value));
    }
    for id in [CMD_DX_BEGIN_QUERY, CMD_DX_END_QUERY, CMD_DX_READBACK_QUERY, CMD_DX_DESTROY_QUERY] {
        assert_eq!(file.refusal(id, &[3]), Some(Reason::Undefined));
    }
}

#[test]
fn a_buffer_lives_as_long_as_the_card_uses_it() {
    let mut file = file();
    let (large, texture, context) = (file.large, file.texture, file.context);
    let bound = [
        command(CMD_BIND_GB_SURFACE, &[texture, large]),
        command(CMD_DX_BIND_SHADER, &[context, 1, large, 0]),
        command(CMD_DX_BIND_QUERY, &[1, large]),
    ];
    assert!(file.run(&bound.concat()).expect("bound").released().is_empty());
    // The process gives it back: the surface, the shader and the query stay.
    let weak = Arc::downgrade(&file.objects.remove_buffer(large).expect("its buffer"));
    assert_eq!(weak.strong_count(), 3);
    assert_eq!(file.refusal(CMD_BIND_GB_SURFACE, &[texture, large]), Some(Reason::Handle));
    let unbound = [
        command(CMD_BIND_GB_SURFACE, &[texture, INVALID_ID]),
        command(CMD_DX_DESTROY_SHADER, &[1]),
        command(CMD_DX_DEFINE_QUERY, &[1, 0, 0]),
    ];
    // Refused at the end: nothing changed.
    file.run(&[&unbound.concat()[..], &[0, 0]].concat()).expect_err("refused");
    assert_eq!(weak.strong_count(), 3);
    let verified = file.run(&unbound.concat()).expect("unbound");
    assert_eq!((verified.released().len(), weak.strong_count()), (3, 3), "until the card has gone through them");
    drop(verified);
    assert_eq!(weak.strong_count(), 0);
}

#[test]
fn too_many_commands_are_refused() {
    let mut file = file();
    let most = MAX_BYTES / 8;
    assert!(file.run(&command(CMD_NOP, &[]).repeat(most)).is_ok());
    let refusal = file.run(&command(CMD_NOP, &[]).repeat(most + 1)).expect_err("refused");
    assert_eq!(refusal.reason, Reason::TooLong);
    assert!(file.run(&[]).expect("nothing to do").words().is_empty());
}

#[test]
fn the_triangle_of_the_self_test_passes() {
    let mut file = file();
    let (large, context) = (file.large, file.context);
    let image = shape(FORMAT_B8G8R8A8_UNORM, [128, 128, 1], 1, 1);
    let target = file.objects.add_surface(Surface::new(604, image));
    let mut commands = Commands::new();
    commands
        .nop()
        .bind_surface(target, large)
        .bind_surface(file.vertices, large)
        .update_surface(file.vertices)
        .define_target_view(1, target)
        .define_layout(6, &[Element { offset: 0, format: FORMAT_R32G32B32A32_FLOAT, register: 0 }])
        .define_opaque_blend(8)
        .define_no_depth(9)
        .define_fill(10)
        .define_shader(context, 11, SHADERTYPE_PS, large, 2048, 164)
        .clear_target(1, [0.25, 0.5, 0.75, 1.0])
        .set_states(8, 9, 10)
        .set_shader(SHADERTYPE_VS, 12)
        .set_triangles(6, file.vertices, 32)
        .set_target(1, 128.0, 128.0)
        .draw(3)
        .read_back_surface(target);
    let verified = file.run(commands.words()).expect("the triangle");
    assert_eq!(verified.words().len(), commands.words().len());
    // What the kernel composes for itself does not come from a process.
    let mut commands = Commands::new();
    commands.define_target(5, 16, 16);
    assert_eq!(file.run(commands.words()).expect_err("refused").reason, Reason::Forbidden);
}

/// Examples with words changed at random: whatever passes names only objects
/// of the file, and each surface keeps a buffer that holds it.
#[test]
fn whatever_passes_stays_in_the_file() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut random = move |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 16) as usize % limit
    };
    let mut file = file();
    let mut passed = 0;
    for _ in 0..100_000 {
        let mut words = Vec::new();
        for _ in 0..=random(3) {
            let id = ALLOWED[random(ALLOWED.len())].id;
            words.extend(command(id, &example(&file, id)));
        }
        for _ in 0..random(4) {
            let at = random(words.len());
            words[at] = match random(6) {
                0 => random(12) as u32,
                1 => INVALID_ID - random(3) as u32,
                2 => 1 << random(32),
                3 => 1090 + random(190) as u32,
                4 => words[random(words.len())],
                _ => words[at].wrapping_add(4),
            };
        }
        let Ok(verified) = file.run(&words) else { continue };
        passed += 1;
        assert_only_its_own(verified.words());
        for surface in file.objects.surfaces.values() {
            assert!(surface.backing.as_ref().is_none_or(|buffer| buffer.bytes >= surface.shape.bytes()));
        }
        let context = &file.objects.contexts[&file.context];
        for query in context.queries.values() {
            let end = u64::from(query.offset) + u64::from(query.bytes);
            assert!(query.result.as_ref().is_none_or(|buffer| u64::from(buffer.bytes) >= end));
        }
        // The examples need them.
        let defined =
            [command(CMD_DX_DEFINE_SHADER, &[1, SHADERTYPE_VS, SHADER]), command(CMD_DX_DEFINE_QUERY, &[1, 0, 0])];
        file.run(&defined.concat()).expect("defined again");
    }
    assert!((20_000..90_000).contains(&passed), "{passed} of 100000 passed");
}
