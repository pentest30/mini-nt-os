//! Les pinceaux (`brush.cpp`, `stockobj.c` de ReactOS, comme
//! spécification) : pleins ou nuls. Les pinceaux de stock (GetStockObject)
//! et ceux des couleurs du système (GetSysColorBrush, `ahbrSystem` du
//! `SERVERINFO`, où `user32` les lit) sont créés au démarrage, publics.
//!
//! Les polices de stock sont créées avec eux (`super::fontobj`).
//!
//! Le bitmap par défaut des DC en mémoire (DEFAULT_BITMAP, `super::surface`)
//! est créé avec eux.
//!
//! Le pinceau gris (`hbrGray` du `SERVERINFO`, [`gray_brush`]) aussi : un
//! motif monochrome de 8 × 8 pixels ([`MonoPattern`]), un pixel sur deux,
//! peint de la couleur du texte et du fond du DC. DrawFocusRect le prend
//! (PATINVERT : les pointillés d'un rectangle de focus), et le fond d'une
//! barre de défilement quand COLOR_3DHILIGHT est COLOR_WINDOW.
//!
//! Un client crée ses pinceaux pleins (CreateSolidBrush, [`create_solid`]) :
//! à lui, avec leurs attributs (`BRUSH_ATTR`) chez lui ; `gdi32` met alors
//! leur suppression en lot. Ceux à motif aussi (CreatePatternBrush,
//! [`create_pattern`]) : le motif d'un bitmap monochrome de 8 × 8 pixels est
//! lu à la création, et se peint comme le pinceau gris (Firefox y fait le fond
//! de ses barres de défilement).
//!
//! Pas encore : les pinceaux hachurés, le motif d'un bitmap en couleurs ou
//! d'une autre taille (journalisé une fois, peint en noir), le pinceau du DC
//! (`DC_BRUSH`), le cache de pinceaux du PEB, les autres objets de stock
//! (palette, `DC_PEN`), un changement des couleurs du système (SetSysColors).
//! Les stylos de stock sont créés avec eux (`super::pen::STOCK_PENS`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::gdi::{objt, stock, BrushAttr32, LO_BRUSH_TYPE};
use abi::ntstatus::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_UNSUCCESSFUL};
use abi::user::{ServerInfo32, NUM_SYSCOLORS};
use hal::sync::Once;

use super::dib::ColorRef;
use super::handles::{self, Object, OWNER_PUBLIC};

/// Un motif monochrome de 8 × 8 pixels, une ligne par octet, le bit 7 à
/// gauche : comme le bitmap monochrome d'un pinceau à motif, un bit à 0 se
/// peint de la couleur du texte du DC, un bit à 1 de celle de son fond.
pub type MonoPattern = [u8; 8];

/// Le motif du pinceau gris (`wPattern55AA` de ReactOS, un bitmap de 8 × 8
/// pixels dont les lignes sont des WORD 0x5555 et 0xAAAA) : un pixel sur
/// deux, en damier.
pub const GRAY_PATTERN: MonoPattern = [0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA, 0x55, 0xAA];

/// Un pinceau : plein, d'une couleur, à motif monochrome, ou nul (il ne
/// peint rien).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Brush {
    pub color: ColorRef,
    /// BS_NULL (`BR_IS_NULL`).
    pub null: bool,
    /// BS_PATTERN : le handle du bitmap dont le motif vient ; 0 pour un
    /// pinceau sans motif. Sans `mono`, sa couleur de repli (`color`) sert en
    /// attendant.
    pub pattern: u32,
    /// Un motif monochrome (celui du pinceau gris, ou du bitmap `pattern`) ;
    /// il se peint à la place de `color`.
    pub mono: Option<MonoPattern>,
}

impl Brush {
    /// Un pinceau plein de `color`.
    pub const fn solid(color: ColorRef) -> Self {
        Self { color, null: false, pattern: 0, mono: None }
    }

    /// Un pinceau à motif, du bitmap GDI `bitmap`, dont le motif monochrome
    /// est `mono` ([`pattern_of`]).
    pub const fn pattern(bitmap: u32, mono: Option<MonoPattern>) -> Self {
        Self { color: ColorRef(0), null: false, pattern: bitmap, mono }
    }

    /// Un pinceau du motif monochrome `rows`.
    pub const fn mono(rows: MonoPattern) -> Self {
        Self { color: ColorRef(0), null: false, pattern: 0, mono: Some(rows) }
    }
}

/// Le motif d'un bitmap monochrome de `size` pixels : un pixel blanc y est un
/// bit à 1 ; `None` s'il n'a pas 8 × 8 pixels. `pixels` lit ses pixels de 32
/// bits, de la ligne du haut à celle du bas ; il n'est appelé que pour un
/// bitmap de cette taille : le programme choisit celle du bitmap, et en lire un
/// grand prendrait de la mémoire du noyau pour rien.
pub fn pattern_of(size: (u32, u32), pixels: impl FnOnce() -> Option<Vec<u32>>) -> Option<MonoPattern> {
    if size != (8, 8) {
        return None;
    }
    let pixels = pixels().filter(|pixels| pixels.len() == 64)?;
    let mut rows = [0; 8];
    for (row, line) in rows.iter_mut().zip(pixels.chunks_exact(8)) {
        *row = line.iter().fold(0, |bits, pixel| bits << 1 | u8::from(pixel & 0x00FF_FFFF != 0));
    }
    Some(rows)
}

/// Les pinceaux de stock, de WHITE_BRUSH à NULL_BRUSH (CreateStockObjects).
pub const STOCK_BRUSHES: [Brush; stock::NULL_BRUSH + 1] = [
    Brush::solid(ColorRef::rgb(255, 255, 255)),
    Brush::solid(ColorRef::rgb(192, 192, 192)),
    Brush::solid(ColorRef::rgb(128, 128, 128)),
    Brush::solid(ColorRef::rgb(64, 64, 64)),
    Brush::solid(ColorRef::rgb(0, 0, 0)),
    Brush { color: ColorRef(0), null: true, pattern: 0, mono: None },
];

/// Les handles des objets de stock (0 : pas encore créé).
static STOCK: Once<[u32; stock::COUNT]> = Once::new();
/// Les pinceaux des couleurs du système (`ahbrSystem`), une fois créés.
static SYSTEM: Once<[u32; NUM_SYSCOLORS]> = Once::new();
/// Le pinceau gris (`hbrGray`), une fois créé.
static GRAY: Once<u32> = Once::new();

/// Le handle de l'objet de stock `index` ; 0 avant [`init`] ou pour un
/// objet pas encore créé.
///
/// # IRQL
/// Tout niveau.
pub fn stock_object(index: usize) -> u32 {
    STOCK.get().and_then(|objects| objects.get(index).copied()).unwrap_or(0)
}

/// IntGetSysColorBrush : le pinceau public de la couleur du système `index`
/// (`ahbrSystem`) ; 0 avant [`init`] ou hors de la table.
///
/// # IRQL
/// Tout niveau.
pub fn sys_color_brush(index: usize) -> u32 {
    SYSTEM.get().and_then(|brushes| brushes.get(index).copied()).unwrap_or(0)
}

/// Le pinceau de la couleur du système `index` devient plein de `color`
/// (IntGdiSetSolidBrushColor) : son handle, que `user32` a donné aux
/// programmes, reste. Rien avant [`init`] ni hors de la table.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn recolor_system_brush(index: usize, color: ColorRef) {
    let handle = sys_color_brush(index);
    if handle != 0 {
        handles::replace(handle, Object::Brush(Arc::new(Brush::solid(color))));
    }
}

/// Le pinceau gris (`hbrGray`, [`GRAY_PATTERN`]), public ; 0 avant
/// [`init`].
///
/// # IRQL
/// Tout niveau.
pub fn gray_brush() -> u32 {
    GRAY.get().copied().unwrap_or(0)
}

/// Un pinceau de stock, public.
fn create_stock(brush: Brush) -> Result<u32, NtStatus> {
    let handle = handles::insert(Object::Brush(Arc::new(brush)), LO_BRUSH_TYPE, objt::BRUSH, OWNER_PUBLIC)?;
    handles::make_stock(handle)
}

/// CreateStockObjects puis CreateSysColorObjects : les pinceaux de stock,
/// puis ceux des couleurs du système (`colors`), écrits dans `ahbrSystem`,
/// et le pinceau gris, dans `hbrGray` (UserInitialize).
///
/// # Panics
/// Au second appel.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, après la table des handles et la section
/// partagée de USER.
pub fn init(colors: &[u32; NUM_SYSCOLORS]) -> Result<(), NtStatus> {
    assert!(STOCK.get().is_none(), "the stock objects created twice");
    let mut objects = [0; stock::COUNT];
    for (slot, brush) in objects.iter_mut().zip(STOCK_BRUSHES) {
        *slot = create_stock(brush)?;
    }
    for (index, pen) in super::pen::STOCK_PENS {
        objects[index] = super::pen::create_stock(pen)?;
    }
    for (index, logfont) in super::fontobj::stock_fonts() {
        objects[index] = super::fontobj::create_stock(logfont)?;
    }
    objects[stock::DEFAULT_BITMAP] = handles::make_stock(super::surface::create_default_bitmap()?)?;
    STOCK.call_once(|| objects);
    let mut handles = [0; NUM_SYSCOLORS];
    let mut system = [0u8; NUM_SYSCOLORS * 4];
    for ((slot, handle), &color) in system.chunks_exact_mut(4).zip(handles.iter_mut()).zip(colors) {
        *handle = create_stock(Brush::solid(ColorRef(color)))?;
        slot.copy_from_slice(&handle.to_le_bytes());
    }
    SYSTEM.call_once(|| handles);
    let gray = create_stock(Brush::mono(GRAY_PATTERN))?;
    GRAY.call_once(|| gray);
    let section = crate::shared::section().ok_or(STATUS_UNSUCCESSFUL)?;
    let at = |field: usize| u64::from(crate::shared::SERVER_INFO) + field as u64;
    section.write_kernel(at(offset_of!(ServerInfo32, ahbr_system)), &system)?;
    section.write_kernel(at(offset_of!(ServerInfo32, hbr_gray)), &gray.to_le_bytes())
}

/// IntGdiCreateSolidBrush (CreateBrushInternal) : un pinceau plein de
/// `color`, au processus courant, avec ses attributs chez lui ; rend son
/// handle.
///
/// # Errors
/// Celles de l'allocation et de l'écriture des attributs, de la table.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn create_solid(color: u32) -> Result<u32, NtStatus> {
    use super::dc::{allocate_attr, free_attr, AttrKind};
    let (pid, attr) = allocate_attr(AttrKind::Brush)?;
    let attrs = BrushAttr32 { attr_flags: 0, color };
    let brush = Object::Brush(Arc::new(Brush::solid(ColorRef(color & 0x00FF_FFFF))));
    let inserted = ke::usermem::copy_to_user(u64::from(attr), attrs.as_bytes())
        .and_then(|()| handles::insert_with_user_data(brush, LO_BRUSH_TYPE, objt::BRUSH, pid, attr));
    if inserted.is_err() {
        free_attr(AttrKind::Brush, attr);
    }
    inserted
}

/// `CreatePatternBrush` : un pinceau à motif, du bitmap GDI `hbmp` ; rend
/// son handle GDI, au processus courant. Le motif est celui qu'a le bitmap
/// maintenant (NtGdiCreatePatternBrushInternal le copie) : un programme le
/// supprime souvent avant de peindre. Un motif que Mino ne peint pas encore
/// ([`pattern_of`]) est journalisé une fois.
///
/// # Errors
/// `STATUS_INVALID_PARAMETER` sans bitmap du processus ; `STATUS_NO_MEMORY`
/// sans place pour ses attributs.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn create_pattern(hbmp: u32) -> Result<u32, NtStatus> {
    use super::dc::{allocate_attr, current_pid, free_attr, AttrKind};
    static REPORTED: AtomicBool = AtomicBool::new(false);
    let bitmap = super::surface::lock(hbmp, current_pid()).ok_or(STATUS_INVALID_PARAMETER)?;
    let mono = if bitmap.is_monochrome() { pattern_of(bitmap.size(), || bitmap.raw_pixels()) } else { None };
    if mono.is_none() && !REPORTED.swap(true, Ordering::Relaxed) {
        let ((width, height), bits) = (bitmap.size(), bitmap.bit_count());
        log::warn!("win32k: a brush of a {width}x{height} bitmap of {bits} bits: its pattern is not painted yet");
    }
    let (pid, attr) = allocate_attr(AttrKind::Brush)?;
    let attrs = BrushAttr32 { attr_flags: 0, color: 0 };
    let brush = Object::Brush(Arc::new(Brush::pattern(hbmp, mono)));
    let inserted = ke::usermem::copy_to_user(u64::from(attr), attrs.as_bytes())
        .and_then(|()| handles::insert_with_user_data(brush, LO_BRUSH_TYPE, objt::BRUSH, pid, attr));
    if inserted.is_err() {
        free_attr(AttrKind::Brush, attr);
    }
    inserted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_is_read_from_a_monochrome_bitmap_its_left_pixel_first() {
        // An F, and a dot in the bottom right corner.
        let rows: MonoPattern = [0xF0, 0x80, 0xE0, 0x80, 0x80, 0, 0, 0x01];
        let pixels: Vec<u32> = rows
            .iter()
            .flat_map(|row| (0..8).map(move |x| if row >> (7 - x) & 1 == 1 { 0x00FF_FFFF } else { 0 }))
            .collect();
        assert_eq!(pattern_of((8, 8), || Some(pixels.clone())), Some(rows));
        assert_eq!(pattern_of((8, 8), || Some(pixels[..63].to_vec())), None, "its pixels missing");
        assert_eq!(pattern_of((8, 8), || None), None, "no pixels at all");
    }

    #[test]
    fn the_pixels_of_a_bitmap_of_another_size_are_not_read() {
        for size in [(4, 16), (16, 4), (4096, 4096)] {
            assert_eq!(pattern_of(size, || panic!("{size:?}: read for nothing")), None);
        }
    }
}
