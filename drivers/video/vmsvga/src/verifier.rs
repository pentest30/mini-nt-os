//! Le vérificateur des commandes d'un processus (ADR-033). La carte lit et
//! écrit la mémoire physique qu'on lui nomme : ce module est ce qui empêche un
//! programme de lui nommer celle d'un autre.
//!
//! [`verify`] reçoit la **copie** que le noyau a faite des commandes, la
//! contrôle, y remplace les handles du fichier par les numéros de la carte, et
//! rend un [`Verified`] : le seul type que la file des soumissions accepte, et
//! que rien d'autre ne construit. Le processus ne peut plus rien y changer.
//!
//! # Ce qui passe
//! Une liste fermée ([`ALLOWED`]), celle des commandes que le pilote `svga` de
//! Mesa émet pour Direct3D 10. Une commande qui n'y est pas refuse le tampon
//! entier : les tables d'objets, les tampons de mémoire (MOB), la création des
//! surfaces et des contextes sont au noyau, qui les compose lui-même.
//!
//! Chaque mot d'une commande permise a son [`Field`], sans cas par défaut : un
//! handle, une place dans une table du contexte, un nombre borné, un nombre
//! que la fonction `check` de la commande contrôle ([`Field::Checked`]), ou un
//! nombre qui ne mène à aucune mémoire de l'invité ([`Field::Plain`] : une
//! couleur, un compte de sommets, une position dans un tampon que l'hôte
//! tient).
//!
//! # Ce qui mène à la mémoire de l'invité
//! - Une surface vit dans un tampon : [`bind_surface`] le veut aussi grand que
//!   toute la surface, et chaque image et chaque boîte nommées ensuite
//!   tiennent dans la surface.
//! - Un shader est lu dans un tampon, une requête y écrit son résultat : la
//!   place et la taille tiennent dans le tampon.
//!
//! Les shaders vont à l'hôte sans être jugés (ADR-033) : ce sont des
//! programmes de sa carte, qui n'ont que les objets du contexte.
//!
//! # Tout ou rien
//! Ce que les commandes changent à l'état suivi par [`Objects`] va dans un
//! calque ([`Changes`]), que les commandes suivantes du même tampon voient et
//! qui n'est appliqué que si tout passe.
//!
//! # IRQL
//! <= APC_LEVEL (alloue) ; l'appelant sérialise l'accès à l'[`Objects`].

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::objects::{Buffer, Context, Objects, Query, Shader, Surface, Table};
use crate::shape::Region;
use crate::vmware::d3::*;

/// The most commands a process may give at once, in bytes: what Mesa's
/// winsys gives (VMW_COMMAND_SIZE), less the header that shares their block
/// ([`crate::command_buffer`]).
pub const MAX_BYTES: usize = 64 * 1024 - 64;

/// Why commands were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// More than [`MAX_BYTES`].
    TooLong,
    /// The commands end in the middle of this one.
    Truncated,
    /// Not in [`ALLOWED`].
    Forbidden,
    /// Not the size of this command.
    Size,
    /// It needs a DX context, or names another than the one of the execution.
    Context,
    /// It names an object that the file does not have.
    Handle,
    /// A place outside the table of the context.
    Place,
    /// A shader or a query that the context has not defined.
    Undefined,
    /// A number outside its bounds.
    Value,
    /// It would reach outside a buffer or an image.
    Bounds,
}

/// A refusal: the command, where it starts (in bytes), and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub command: u32,
    pub offset: u32,
    pub reason: Reason,
}

/// Commands that may go to the card. Only [`verify`] makes one.
#[derive(Debug)]
pub struct Verified {
    words: Vec<u32>,
    context: Option<u32>,
    released: Vec<Arc<Buffer>>,
}

impl Verified {
    /// The commands, with the numbers of the card.
    pub fn words(&self) -> &[u32] {
        &self.words
    }

    /// The number of their DX context on the card.
    pub fn context(&self) -> Option<u32> {
        self.context
    }

    /// The buffers that these commands put out of use: they stay in life
    /// until the card has gone through the commands.
    pub fn released(&self) -> &[Arc<Buffer>] {
        &self.released
    }

    /// The commands, the number of their DX context, the buffers they put out
    /// of use.
    pub(crate) fn into_parts(self) -> (Vec<u32>, Option<u32>, Vec<Arc<Buffer>>) {
        (self.words, self.context, self.released)
    }
}

/// What a word of a command is.
#[derive(Clone, Copy, Debug)]
enum Field {
    /// Words that lead to no memory of the guest.
    Plain(usize),
    /// Words that the `check` of the command judges.
    Checked(usize),
    /// A number below this one.
    Below(u32),
    /// SVGA3dShaderType, up to DX10.
    ShaderType,
    /// The handle of a surface.
    Surface,
    SurfaceOrNone,
    /// The handle of a buffer.
    BufferOrNone,
    /// The handle of the context of the execution, and no other.
    Context,
    /// A place in a table of the context.
    Place(Table),
    PlaceOrNone(Table),
}

impl Field {
    const fn words(self) -> usize {
        match self {
            Self::Plain(words) | Self::Checked(words) => words,
            _ => 1,
        }
    }
}

/// Judges a command from the words of its body, as the process gave them.
type Check = fn(&mut Checker<'_>, &[u32]) -> Result<(), Reason>;

/// A command that a process may give.
struct Command {
    id: u32,
    /// It is about the DX context of the execution.
    dx: bool,
    body: &'static [Field],
    /// What may follow the body, as many times as `most`.
    item: &'static [Field],
    most: usize,
    check: Option<Check>,
}

const fn plain(id: u32, body: &'static [Field]) -> Command {
    Command { id, dx: false, body, item: &[], most: 0, check: None }
}

const fn dx(id: u32, body: &'static [Field]) -> Command {
    Command { dx: true, ..plain(id, body) }
}

impl Command {
    const fn list(self, item: &'static [Field], most: u32) -> Self {
        Self { item, most: most as usize, ..self }
    }

    const fn check(self, check: Check) -> Self {
        Self { check: Some(check), ..self }
    }
}

use Field::{Below, BufferOrNone, Checked, Place, PlaceOrNone, Plain, ShaderType, SurfaceOrNone};

/// The commands that a process may give, by number. The structures are those of
/// `svga3d_cmd.h` and `svga3d_dx.h` (see [`crate::vmware`]).
static ALLOWED: &[Command] = &[
    plain(CMD_BIND_GB_SURFACE, &[Field::Surface, BufferOrNone]).check(bind_surface),
    // The image (surface, layer, level), then a box.
    plain(CMD_UPDATE_GB_IMAGE, &[Field::Surface, Checked(8)]).check(update_image),
    plain(CMD_UPDATE_GB_SURFACE, &[Field::Surface]),
    plain(CMD_READBACK_GB_IMAGE, &[Field::Surface, Checked(2)]).check(read_back_image),
    plain(CMD_READBACK_GB_SURFACE, &[Field::Surface]),
    plain(CMD_INVALIDATE_GB_SURFACE, &[Field::Surface]),
    plain(CMD_NOP, &[]),
    // Slot, shader type, surface, offset, size.
    dx(CMD_DX_SET_SINGLE_CONSTANT_BUFFER, &[Below(MAX_CONSTANT_BUFFERS), ShaderType, SurfaceOrNone, Checked(2)])
        .check(set_constant_buffer),
    dx(CMD_DX_SET_SHADER_RESOURCES, &[Checked(1), ShaderType])
        .list(&[PlaceOrNone(Table::ShaderResourceViews)], MAX_SHADER_RESOURCES)
        .check(set_shader_resources),
    dx(CMD_DX_SET_SHADER, &[PlaceOrNone(Table::Shaders), ShaderType]),
    dx(CMD_DX_SET_SAMPLERS, &[Checked(1), ShaderType])
        .list(&[PlaceOrNone(Table::Samplers)], MAX_SAMPLERS)
        .check(set_samplers),
    dx(CMD_DX_DRAW, &[Plain(2)]),
    dx(CMD_DX_DRAW_INDEXED, &[Plain(3)]),
    dx(CMD_DX_DRAW_INSTANCED, &[Plain(4)]),
    dx(CMD_DX_DRAW_INDEXED_INSTANCED, &[Plain(5)]),
    dx(CMD_DX_DRAW_AUTO, &[Plain(1)]),
    dx(CMD_DX_SET_INPUT_LAYOUT, &[PlaceOrNone(Table::ElementLayouts)]),
    // Surface, stride, offset.
    dx(CMD_DX_SET_VERTEX_BUFFERS, &[Checked(1)])
        .list(&[SurfaceOrNone, Plain(2)], MAX_VERTEX_BUFFERS)
        .check(set_vertex_buffers),
    // Surface, format, offset.
    dx(CMD_DX_SET_INDEX_BUFFER, &[SurfaceOrNone, Plain(2)]),
    dx(CMD_DX_SET_TOPOLOGY, &[Plain(1)]),
    dx(CMD_DX_SET_RENDERTARGETS, &[PlaceOrNone(Table::DepthStencilViews)])
        .list(&[PlaceOrNone(Table::RenderTargetViews)], MAX_RENDER_TARGETS),
    // The factors, the mask of samples.
    dx(CMD_DX_SET_BLEND_STATE, &[PlaceOrNone(Table::BlendStates), Plain(5)]),
    dx(CMD_DX_SET_DEPTHSTENCIL_STATE, &[PlaceOrNone(Table::DepthStencilStates), Plain(1)]),
    dx(CMD_DX_SET_RASTERIZER_STATE, &[PlaceOrNone(Table::RasterizerStates)]),
    // Type, flags.
    dx(CMD_DX_DEFINE_QUERY, &[Place(Table::Queries), Checked(1), Plain(1)]).check(define_query),
    dx(CMD_DX_DESTROY_QUERY, &[Place(Table::Queries)]).check(destroy_query),
    dx(CMD_DX_BIND_QUERY, &[Place(Table::Queries), BufferOrNone]).check(bind_query),
    dx(CMD_DX_SET_QUERY_OFFSET, &[Place(Table::Queries), Checked(1)]).check(set_query_offset),
    dx(CMD_DX_BEGIN_QUERY, &[Place(Table::Queries)]).check(use_query),
    dx(CMD_DX_END_QUERY, &[Place(Table::Queries)]).check(use_query),
    dx(CMD_DX_READBACK_QUERY, &[Place(Table::Queries)]).check(use_query),
    dx(CMD_DX_SET_PREDICATION, &[PlaceOrNone(Table::Queries), Plain(1)]),
    // Padding; surface, offset, size.
    dx(CMD_DX_SET_SOTARGETS, &[Plain(1)]).list(&[SurfaceOrNone, Plain(2)], MAX_STREAM_OUTPUT_TARGETS),
    dx(CMD_DX_SET_VIEWPORTS, &[Plain(1)]).list(&[Plain(6)], MAX_VIEWPORTS),
    dx(CMD_DX_SET_SCISSORRECTS, &[Plain(1)]).list(&[Plain(4)], MAX_SCISSOR_RECTS),
    dx(CMD_DX_CLEAR_RENDERTARGET_VIEW, &[Place(Table::RenderTargetViews), Plain(4)]),
    // Flags and stencil, view, depth.
    dx(CMD_DX_CLEAR_DEPTHSTENCIL_VIEW, &[Plain(1), Place(Table::DepthStencilViews), Plain(1)]),
    // Destination and its image, source and its image, then the two boxes.
    dx(CMD_DX_PRED_COPY_REGION, &[Field::Surface, Checked(1), Field::Surface, Checked(10)]).check(copy_region),
    dx(CMD_DX_GENMIPS, &[Place(Table::ShaderResourceViews)]),
    plain(CMD_DX_UPDATE_SUBRESOURCE, &[Field::Surface, Checked(7)]).check(update_subresource),
    plain(CMD_DX_READBACK_SUBRESOURCE, &[Field::Surface, Checked(1)]).check(read_back_subresource),
    // Surface, format, dimension, then the images.
    dx(CMD_DX_DEFINE_SHADERRESOURCE_VIEW, &[Place(Table::ShaderResourceViews), Field::Surface, Plain(6)]),
    dx(CMD_DX_DESTROY_SHADERRESOURCE_VIEW, &[Place(Table::ShaderResourceViews)]),
    dx(CMD_DX_DEFINE_RENDERTARGET_VIEW, &[Place(Table::RenderTargetViews), Field::Surface, Plain(5)]),
    dx(CMD_DX_DESTROY_RENDERTARGET_VIEW, &[Place(Table::RenderTargetViews)]),
    dx(CMD_DX_DEFINE_DEPTHSTENCIL_VIEW, &[Place(Table::DepthStencilViews), Field::Surface, Plain(6)]),
    dx(CMD_DX_DESTROY_DEPTHSTENCIL_VIEW, &[Place(Table::DepthStencilViews)]),
    dx(CMD_DX_DEFINE_ELEMENTLAYOUT, &[Place(Table::ElementLayouts)]).list(&[Plain(6)], MAX_VERTEX_ELEMENTS),
    dx(CMD_DX_DESTROY_ELEMENTLAYOUT, &[Place(Table::ElementLayouts)]),
    dx(CMD_DX_DEFINE_BLEND_STATE, &[Place(Table::BlendStates), Plain(25)]),
    dx(CMD_DX_DESTROY_BLEND_STATE, &[Place(Table::BlendStates)]),
    dx(CMD_DX_DEFINE_DEPTHSTENCIL_STATE, &[Place(Table::DepthStencilStates), Plain(4)]),
    dx(CMD_DX_DESTROY_DEPTHSTENCIL_STATE, &[Place(Table::DepthStencilStates)]),
    dx(CMD_DX_DEFINE_RASTERIZER_STATE, &[Place(Table::RasterizerStates), Plain(7)]),
    dx(CMD_DX_DESTROY_RASTERIZER_STATE, &[Place(Table::RasterizerStates)]),
    dx(CMD_DX_DEFINE_SAMPLER_STATE, &[Place(Table::Samplers), Plain(10)]),
    dx(CMD_DX_DESTROY_SAMPLER_STATE, &[Place(Table::Samplers)]),
    // Its size.
    dx(CMD_DX_DEFINE_SHADER, &[Place(Table::Shaders), ShaderType, Checked(1)]).check(define_shader),
    dx(CMD_DX_DESTROY_SHADER, &[Place(Table::Shaders)]).check(destroy_shader),
    // Where it starts in the buffer.
    dx(CMD_DX_BIND_SHADER, &[Field::Context, Place(Table::Shaders), BufferOrNone, Checked(1)]).check(bind_shader),
    // How many declarations, all of them, the strides, the stream.
    dx(
        CMD_DX_DEFINE_STREAMOUTPUT,
        &[
            Place(Table::StreamOutputs),
            Below(MAX_STREAM_OUTPUT_DECLARATIONS as u32 + 1),
            Plain(4 * MAX_STREAM_OUTPUT_DECLARATIONS + 5),
        ],
    ),
    dx(CMD_DX_DESTROY_STREAMOUTPUT, &[Place(Table::StreamOutputs)]),
    dx(CMD_DX_SET_STREAMOUTPUT, &[PlaceOrNone(Table::StreamOutputs)]),
    // Destination, source, where in each, how much.
    plain(CMD_DX_BUFFER_COPY, &[Field::Surface, Field::Surface, Checked(3)]).check(copy_buffer),
    // The buffer, where in it, its pitches; the image, a box.
    plain(CMD_DX_TRANSFER_FROM_BUFFER, &[Field::Surface, Checked(3), Field::Surface, Checked(7)])
        .check(transfer_from_buffer),
    // Slot, offset in the buffer that the slot has.
    dx(CMD_DX_SET_VS_CONSTANT_BUFFER_OFFSET, &[Below(MAX_CONSTANT_BUFFERS), Plain(1)]),
    dx(CMD_DX_SET_PS_CONSTANT_BUFFER_OFFSET, &[Below(MAX_CONSTANT_BUFFERS), Plain(1)]),
    dx(CMD_DX_SET_GS_CONSTANT_BUFFER_OFFSET, &[Below(MAX_CONSTANT_BUFFERS), Plain(1)]),
];

/// What the commands seen so far change: `None` for what they destroy.
#[derive(Default)]
struct Changes {
    /// By handle of a surface.
    backings: BTreeMap<u32, Option<Arc<Buffer>>>,
    shaders: BTreeMap<u32, Option<Shader>>,
    queries: BTreeMap<u32, Option<Query>>,
}

/// The objects as the next command of the buffer finds them.
struct Checker<'a> {
    objects: &'a Objects,
    /// The handle of the context of the execution, and the context.
    context: Option<(u32, &'a Context)>,
    changes: Changes,
}

impl<'a> Checker<'a> {
    fn surface(&self, handle: u32) -> Result<&'a Surface, Reason> {
        self.objects.surfaces.get(&handle).ok_or(Reason::Handle)
    }

    fn buffer(&self, handle: u32) -> Result<&'a Arc<Buffer>, Reason> {
        self.objects.buffers.get(&handle).ok_or(Reason::Handle)
    }

    fn buffer_or_none(&self, handle: u32) -> Result<Option<&'a Arc<Buffer>>, Reason> {
        if handle == INVALID_ID {
            Ok(None)
        } else {
            self.buffer(handle).map(Some)
        }
    }

    fn shader(&self, place: u32) -> Result<Shader, Reason> {
        let changed = self.changes.shaders.get(&place).cloned();
        let shader = changed.unwrap_or_else(|| self.context?.1.shaders.get(&place).cloned());
        shader.ok_or(Reason::Undefined)
    }

    fn query(&self, place: u32) -> Result<Query, Reason> {
        let changed = self.changes.queries.get(&place).cloned();
        let query = changed.unwrap_or_else(|| self.context?.1.queries.get(&place).cloned());
        query.ok_or(Reason::Undefined)
    }

    /// The word that the card gets for `word`, which must be what `field` says.
    fn translate(&self, field: Field, word: u32) -> Result<u32, Reason> {
        let below = |limit, reason| if word < limit { Ok(word) } else { Err(reason) };
        match field {
            Plain(_) | Checked(_) => Ok(word),
            Below(limit) => below(limit, Reason::Value),
            ShaderType if (SHADERTYPE_VS..=SHADERTYPE_GS).contains(&word) => Ok(word),
            ShaderType => Err(Reason::Value),
            SurfaceOrNone | BufferOrNone | PlaceOrNone(_) if word == INVALID_ID => Ok(INVALID_ID),
            Field::Surface | SurfaceOrNone => self.surface(word).map(|surface| surface.id),
            BufferOrNone => self.buffer(word).map(|buffer| buffer.id),
            Place(table) | PlaceOrNone(table) => below(table.places(), Reason::Place),
            Field::Context => match self.context {
                Some((handle, context)) if handle == word => Ok(context.id),
                _ => Err(Reason::Context),
            },
        }
    }

    /// Judges the command `id` and puts the numbers of the card in its body.
    fn command(&mut self, id: u32, body: &mut [u32]) -> Result<(), Reason> {
        let index = ALLOWED.binary_search_by_key(&id, |command| command.id).map_err(|_| Reason::Forbidden)?;
        let command = &ALLOWED[index];
        if command.dx && self.context.is_none() {
            return Err(Reason::Context);
        }
        let words = |fields: &[Field]| fields.iter().map(|field| field.words()).sum::<usize>();
        let items = body.len().checked_sub(words(command.body)).ok_or(Reason::Size)?;
        let item = words(command.item);
        if if item == 0 { items != 0 } else { items % item != 0 || items / item > command.most } {
            return Err(Reason::Size);
        }
        // On the words of the process: `check` finds the objects by handle.
        if let Some(check) = command.check {
            check(self, body)?;
        }
        let mut at = 0;
        for &field in command.body.iter().chain(command.item.iter().cycle()) {
            if at == body.len() {
                break;
            }
            for word in &mut body[at..at + field.words()] {
                *word = self.translate(field, *word)?;
            }
            at += field.words();
        }
        Ok(())
    }
}

/// `bytes` bytes from `offset` on fit in `limit` bytes.
fn fits(offset: u32, bytes: u32, limit: u32) -> Result<(), Reason> {
    match offset.checked_add(bytes) {
        Some(end) if end <= limit => Ok(()),
        _ => Err(Reason::Bounds),
    }
}

/// `body` starts with the first of the slots that its items fill, after
/// `words_before` words.
fn slots(body: &[u32], words_before: usize, item: usize, most: u32) -> Result<(), Reason> {
    let count = ((body.len() - words_before) / item) as u32;
    if body[0].checked_add(count).is_some_and(|end| end <= most) {
        Ok(())
    } else {
        Err(Reason::Value)
    }
}

/// `region` lies in the image `image` of `surface`.
fn in_image(surface: &Surface, image: u32, region: Option<Region>) -> Result<(), Reason> {
    let level = surface.shape.level_of(image).ok_or(Reason::Bounds)?;
    match region {
        Some(region) if surface.shape.contains(level, &region) => Ok(()),
        _ => Err(Reason::Bounds),
    }
}

/// The image of `surface` that a layer and a level name.
fn image_of(surface: &Surface, layer: u32, level: u32) -> Result<u32, Reason> {
    let description = surface.shape.description();
    if layer < description.layers && level < description.levels {
        Ok(layer * description.levels + level)
    } else {
        Err(Reason::Bounds)
    }
}

// ── The commands on surfaces ────────────────────────────────────────────────

/// The content of the surface goes to the buffer, or nowhere: all of it must
/// fit, since the card copies whole surfaces.
fn bind_surface(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let surface = checker.surface(body[0])?;
    let backing = checker.buffer_or_none(body[1])?;
    if let Some(buffer) = backing {
        fits(0, surface.shape.bytes(), buffer.bytes)?;
    }
    checker.changes.backings.insert(body[0], backing.cloned());
    Ok(())
}

fn update_image(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let surface = checker.surface(body[0])?;
    in_image(surface, image_of(surface, body[1], body[2])?, Region::from_words(&body[3..]))
}

fn read_back_image(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    image_of(checker.surface(body[0])?, body[1], body[2]).map(drop)
}

fn update_subresource(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    in_image(checker.surface(body[0])?, body[1], Region::from_words(&body[2..]))
}

fn read_back_subresource(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    checker.surface(body[0])?.shape.level_of(body[1]).map(drop).ok_or(Reason::Bounds)
}

/// An SVGA3dCopyBox: where in the destination, the size, where in the source.
fn copy_region(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let to = Region::from_words(&body[4..]).ok_or(Reason::Size)?;
    let from = Region { origin: [body[10], body[11], body[12]], size: to.size };
    in_image(checker.surface(body[0])?, body[1], Some(to))?;
    in_image(checker.surface(body[2])?, body[3], Some(from))
}

fn copy_buffer(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let [to, from] = [checker.surface(body[0])?, checker.surface(body[1])?];
    if !to.shape.is_buffer() || !from.shape.is_buffer() {
        return Err(Reason::Value);
    }
    fits(body[2], body[4], to.shape.bytes())?;
    fits(body[3], body[4], from.shape.bytes())
}

fn transfer_from_buffer(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let [from, to] = [checker.surface(body[0])?, checker.surface(body[4])?];
    if !from.shape.is_buffer() {
        return Err(Reason::Value);
    }
    let region = Region::from_words(&body[6..]).ok_or(Reason::Size)?;
    in_image(to, body[5], Some(region))?;
    let span = to.shape.span(&region, body[2], body[3]).ok_or(Reason::Bounds)?;
    fits(body[1], u32::try_from(span).map_err(|_| Reason::Bounds)?, from.shape.bytes())
}

// ── The slots of a context ──────────────────────────────────────────────────

/// The card takes constants by 16 bytes: the last ones of a buffer may be cut.
fn set_constant_buffer(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    if body[2] == INVALID_ID {
        return Ok(());
    }
    let surface = checker.surface(body[2])?;
    if !surface.shape.is_buffer() || body[4] > MAX_CONSTANT_BUFFER_BYTES {
        return Err(Reason::Value);
    }
    let bytes = surface.shape.bytes();
    fits(body[3], body[4], bytes.checked_next_multiple_of(16).unwrap_or(bytes))
}

fn set_shader_resources(_: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    slots(body, 2, 1, MAX_SHADER_RESOURCES)
}

fn set_samplers(_: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    slots(body, 2, 1, MAX_SAMPLERS)
}

fn set_vertex_buffers(_: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    slots(body, 1, 3, MAX_VERTEX_BUFFERS)
}

// ── The shaders and the queries, which live in buffers ──────────────────────

fn define_shader(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let bytes = body[2];
    if bytes == 0 || !bytes.is_multiple_of(4) {
        return Err(Reason::Value);
    }
    checker.changes.shaders.insert(body[0], Some(Shader { bytes, code: None }));
    Ok(())
}

fn destroy_shader(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    checker.shader(body[0])?;
    checker.changes.shaders.insert(body[0], None);
    Ok(())
}

fn bind_shader(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let mut shader = checker.shader(body[1])?;
    let code = checker.buffer_or_none(body[2])?;
    if let Some(buffer) = code {
        fits(body[3], shader.bytes, buffer.bytes)?;
    }
    shader.code = code.cloned();
    checker.changes.shaders.insert(body[1], Some(shader));
    Ok(())
}

fn define_query(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let result = usize::try_from(body[1]).ok().and_then(|kind| QUERY_RESULT_BYTES.get(kind)).ok_or(Reason::Value)?;
    let query = Query { bytes: QUERY_STATE_BYTES + result, offset: 0, result: None };
    checker.changes.queries.insert(body[0], Some(query));
    Ok(())
}

fn destroy_query(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    checker.query(body[0])?;
    checker.changes.queries.insert(body[0], None);
    Ok(())
}

/// The result of `query`, as changed, stays in its buffer.
fn change_query(checker: &mut Checker<'_>, place: u32, query: Query) -> Result<(), Reason> {
    if let Some(buffer) = &query.result {
        fits(query.offset, query.bytes, buffer.bytes)?;
    }
    checker.changes.queries.insert(place, Some(query));
    Ok(())
}

fn bind_query(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let result = checker.buffer_or_none(body[1])?.cloned();
    let query = Query { result, ..checker.query(body[0])? };
    change_query(checker, body[0], query)
}

fn set_query_offset(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    let query = Query { offset: body[1], ..checker.query(body[0])? };
    change_query(checker, body[0], query)
}

fn use_query(checker: &mut Checker<'_>, body: &[u32]) -> Result<(), Reason> {
    checker.query(body[0]).map(drop)
}

/// Judges `words`, the kernel's copy of the commands of a process, for the
/// file that has `objects`; `context` is the handle of their DX context. If
/// all pass, `objects` follows what they change; if one does not, nothing
/// changes.
///
/// # IRQL
/// <= APC_LEVEL.
pub fn verify(objects: &mut Objects, context: Option<u32>, mut words: Vec<u32>) -> Result<Verified, Refusal> {
    let refuse = |command, at: usize, reason| Refusal { command, offset: at as u32 * 4, reason };
    if words.len() * 4 > MAX_BYTES {
        return Err(refuse(0, 0, Reason::TooLong));
    }
    let named = match context {
        None => None,
        Some(handle) => Some((handle, objects.contexts.get(&handle).ok_or(refuse(0, 0, Reason::Context))?)),
    };
    let mut checker = Checker { objects, context: named, changes: Changes::default() };
    let mut at = 0;
    while at < words.len() {
        let &[id, bytes, ref rest @ ..] = &words[at..] else {
            return Err(refuse(words[at], at, Reason::Truncated));
        };
        if bytes % 4 != 0 || bytes > MAX_COMMAND_BYTES {
            return Err(refuse(id, at, Reason::Size));
        }
        let length = (bytes / 4) as usize;
        if length > rest.len() {
            return Err(refuse(id, at, Reason::Truncated));
        }
        let body = at + 2..at + 2 + length;
        checker.command(id, &mut words[body.clone()]).map_err(|reason| refuse(id, at, reason))?;
        at = body.end;
    }
    let context_id = named.map(|(_, context)| context.id);
    let changes = checker.changes;
    let released = apply(objects, context, changes);
    Ok(Verified { words, context: context_id, released })
}

/// Makes `changes` the state of `objects`; the buffers they put out of use.
fn apply(objects: &mut Objects, context: Option<u32>, changes: Changes) -> Vec<Arc<Buffer>> {
    let mut released = Vec::new();
    for (handle, backing) in changes.backings {
        if let Some(surface) = objects.surfaces.get_mut(&handle) {
            released.extend(core::mem::replace(&mut surface.backing, backing));
        }
    }
    if let Some(context) = context.and_then(|handle| objects.contexts.get_mut(&handle)) {
        for (place, shader) in changes.shaders {
            let before = match shader {
                Some(shader) => context.shaders.insert(place, shader),
                None => context.shaders.remove(&place),
            };
            released.extend(before.and_then(|shader| shader.code));
        }
        for (place, query) in changes.queries {
            let before = match query {
                Some(query) => context.queries.insert(place, query),
                None => context.queries.remove(&place),
            };
            released.extend(before.and_then(|query| query.result));
        }
    }
    released
}

#[cfg(test)]
mod tests;
