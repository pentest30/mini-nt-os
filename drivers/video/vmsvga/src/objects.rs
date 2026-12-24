//! Les objets de la carte qu'un fichier de `\Device\Svga0` possède : ses
//! tampons, ses surfaces et ses contextes, connus du processus par des
//! numéros propres au fichier, les *handles* ; ceux de la carte ne sortent
//! jamais du noyau (ADR-033).
//!
//! Le noyau tient aussi l'état de la carte dont dépend la mémoire de
//! l'invité : le tampon où vit chaque surface, chaque shader et chaque requête
//! d'un contexte. Un tampon reste donc en vie ([`Arc`]) tant que la carte peut
//! s'en servir, même après que le processus l'a rendu.
//!
//! Le reste de l'état d'un contexte (ses vues, ce qu'il a de lié) n'est pas
//! suivi : il ne nomme que des surfaces du même fichier, et les numéros que la
//! carte connaît restent à ce fichier jusqu'à sa fermeture. Une vue oubliée ne
//! peut donc mener à l'objet d'un autre.
//!
//! # IRQL
//! <= APC_LEVEL (alloue) ; l'appelant sérialise l'accès à un [`Objects`].

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use crate::shape::Shape;

/// A piece of the guest's memory that the card knows (a MOB).
#[derive(Debug)]
pub struct Buffer {
    /// Its number on the card.
    pub id: u32,
    pub bytes: u32,
}

/// An image, or the content of a buffer of vertices, indices or constants.
#[derive(Debug)]
pub struct Surface {
    /// Its number on the card.
    pub id: u32,
    pub shape: Shape,
    /// Where its content lives in the guest's memory: at least as large as
    /// its shape (the verifier checked it).
    pub(crate) backing: Option<Arc<Buffer>>,
}

impl Surface {
    pub fn new(id: u32, shape: Shape) -> Self {
        Self { id, shape, backing: None }
    }
}

/// A shader that a context defined: its size, and where its code lives.
#[derive(Clone, Debug)]
pub(crate) struct Shader {
    pub bytes: u32,
    pub code: Option<Arc<Buffer>>,
}

/// A query that a context defined, and where its result goes.
#[derive(Clone, Debug)]
pub(crate) struct Query {
    /// The state and the result, in bytes.
    pub bytes: u32,
    pub offset: u32,
    pub result: Option<Arc<Buffer>>,
}

/// A DX context.
#[derive(Debug, Default)]
pub struct Context {
    /// Its number on the card.
    pub id: u32,
    pub(crate) shaders: BTreeMap<u32, Shader>,
    pub(crate) queries: BTreeMap<u32, Query>,
}

impl Context {
    pub fn new(id: u32) -> Self {
        Self { id, ..Self::default() }
    }
}

/// The tables of a DX context, in the order of the card (SVGACOTableType).
/// The kernel gives them their memory with the context, empty; the commands of
/// the context name what is in them by its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Table {
    RenderTargetViews,
    DepthStencilViews,
    ShaderResourceViews,
    ElementLayouts,
    BlendStates,
    DepthStencilStates,
    RasterizerStates,
    Samplers,
    StreamOutputs,
    Queries,
    Shaders,
}

impl Table {
    /// All of them, by type.
    pub const ALL: [Self; 11] = [
        Self::RenderTargetViews,
        Self::DepthStencilViews,
        Self::ShaderResourceViews,
        Self::ElementLayouts,
        Self::BlendStates,
        Self::DepthStencilStates,
        Self::RasterizerStates,
        Self::Samplers,
        Self::StreamOutputs,
        Self::Queries,
        Self::Shaders,
    ];

    /// The size of an entry (SVGACOTable*Entry), and how many there are. The
    /// tables do not grow: 1.1 MiB for a context, which its largest user, the
    /// `svga` driver of Mesa, fills from the first place on.
    const fn layout(self) -> (u32, u32) {
        match self {
            Self::RenderTargetViews => (32, 2048),
            Self::DepthStencilViews => (32, 512),
            Self::ShaderResourceViews => (32, 8192),
            Self::ElementLayouts => (1024, 256),
            Self::BlendStates => (128, 512),
            Self::DepthStencilStates => (16, 1024),
            Self::RasterizerStates => (32, 1024),
            Self::Samplers => (64, 1024),
            Self::StreamOutputs => (2048, 64),
            Self::Queries => (16, 1024),
            Self::Shaders => (32, 8192),
        }
    }

    /// How many objects it holds: a place is below.
    pub const fn places(self) -> u32 {
        self.layout().1
    }

    /// What it takes in memory.
    pub const fn bytes(self) -> u32 {
        self.layout().0 * self.layout().1
    }
}

/// The objects of a file.
#[derive(Debug, Default)]
pub struct Objects {
    /// The last handle given.
    last: u32,
    pub(crate) buffers: BTreeMap<u32, Arc<Buffer>>,
    pub(crate) surfaces: BTreeMap<u32, Surface>,
    pub(crate) contexts: BTreeMap<u32, Context>,
}

impl Objects {
    pub fn new() -> Self {
        Self::default()
    }

    /// A handle that names nothing in this file: neither 0 nor the "no
    /// object" of the commands, and not one that was just given back.
    fn fresh(&mut self) -> u32 {
        loop {
            self.last = self.last.wrapping_add(1);
            let handle = self.last;
            let taken = handle == 0
                || handle == crate::vmware::d3::INVALID_ID
                || self.buffers.contains_key(&handle)
                || self.surfaces.contains_key(&handle)
                || self.contexts.contains_key(&handle);
            if !taken {
                return handle;
            }
        }
    }

    pub fn add_buffer(&mut self, buffer: Buffer) -> u32 {
        let handle = self.fresh();
        self.buffers.insert(handle, Arc::new(buffer));
        handle
    }

    pub fn add_surface(&mut self, surface: Surface) -> u32 {
        let handle = self.fresh();
        self.surfaces.insert(handle, surface);
        handle
    }

    pub fn add_context(&mut self, context: Context) -> u32 {
        let handle = self.fresh();
        self.contexts.insert(handle, context);
        handle
    }

    /// Takes the buffer back from the process; it lives on while a surface, a
    /// shader or a query has its content there.
    pub fn remove_buffer(&mut self, handle: u32) -> Option<Arc<Buffer>> {
        self.buffers.remove(&handle)
    }

    pub fn remove_surface(&mut self, handle: u32) -> Option<Surface> {
        self.surfaces.remove(&handle)
    }

    pub fn remove_context(&mut self, handle: u32) -> Option<Context> {
        self.contexts.remove(&handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handle_names_one_object_of_one_kind() {
        let mut objects = Objects::new();
        let buffer = objects.add_buffer(Buffer { id: 9, bytes: 4096 });
        let context = objects.add_context(Context::new(3));
        assert_ne!(buffer, context);
        assert!(objects.remove_context(buffer).is_none());
        assert!(objects.remove_buffer(context).is_none());
        assert!(objects.remove_buffer(buffer).is_some());
        assert!(objects.remove_buffer(buffer).is_none(), "given back once");
    }

    #[test]
    fn a_handle_is_never_zero_nor_no_object() {
        let mut objects = Objects::new();
        let first = objects.add_buffer(Buffer { id: 1, bytes: 1 });
        // Every handle was given once: back to the first ones, those in use
        // left out.
        objects.last = u32::MAX - 2;
        let handles = [2, 3, 4].map(|id| objects.add_buffer(Buffer { id, bytes: 1 }));
        assert_eq!((first, handles), (1, [u32::MAX - 1, 2, 3]));
    }

    #[test]
    fn the_tables_are_in_the_order_of_the_card() {
        for (index, table) in Table::ALL.into_iter().enumerate() {
            assert_eq!(table as usize, index);
        }
        assert_eq!(Table::ALL.len(), crate::vmware::d3::COTABLE_TYPES as usize);
        let bytes: u32 = Table::ALL.into_iter().map(Table::bytes).sum();
        assert!(bytes < 1200 * 1024, "{bytes} bytes for a context");
    }
}
