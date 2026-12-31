//! Les contextes de périphérique de l'écran (`dclife.c`, `dcattr.c`,
//! `dcobjs.c`, `bitblt.c`, `cliprgn.c` de ReactOS, comme spécification).
//!
//! Un DC peint dans sa région visible (à l'écran, déjà coupée à ce que
//! demande USER : [`crate::dce`]), à partir de son origine (le coin de la
//! zone cliente d'une fenêtre). Ses attributs (`DC_ATTR`) sont dans la
//! mémoire de son propriétaire, où `gdi32` les lit et les écrit sans appel
//! au noyau (GdiSelectBrush change `hbrush` et le marque `DC_BRUSH_DIRTY`) ;
//! le noyau les reprend quand il dessine (DC_vUpdateFillBrush). Un DC au
//! repos n'est à personne et n'a pas d'attributs ; celui qui le prend
//! ([`take`]) en reçoit de neufs, ceux d'un DC créé (DC_vSetOwner puis
//! IntGdiCleanDC : rien ne reste d'une prise à l'autre).
//!
//! Les attributs d'un processus sont pris dans des blocs de sa mémoire de
//! 64 Kio ([`AttrPool`], GdiPoolAllocate), rendus à sa fin avec elle.
//!
//! Un client coupe encore où le DC peint par une région de découpage
//! (SelectClipRgn, ExtSelectClipRgn : `dclevel.prgnClip`, depuis l'origine
//! du DC ; [`select_clip`]) : le DC peint dans sa région visible coupée par
//! elle (`prgnRao`, [`DcState::rao`]). Les attributs disent la région
//! visible (`VisRectRegion` : sa complexité, le rectangle qui la tient,
//! depuis l'origine), dont `gdi32` tire ce que rend un SelectClipRgn qu'il
//! met en lot.
//!
//! Un DC en mémoire (CreateCompatibleDC, [`create_memory_dc`]) peint dans
//! le bitmap qu'on y choisit (SelectObject, [`select_bitmap`] ; d'abord le
//! bitmap par défaut, 1 × 1, où rien ne se dessine), son origine en (0, 0),
//! sa région visible tout le bitmap ([`DcState::draw`]). Ses attributs
//! disent `DC_DIBSECTION` quand une DIB section y est choisie : `gdi32` y
//! dessine alors sans mettre en lot.
//!
//! Son stylo est celui de ses attributs (`hpen`, que `gdi32` y choisit
//! sans appeler le noyau : [`line_pen`], DC_vUpdateLineBrush), BLACK_PEN
//! pour un DC neuf ; ses traits et ses polygones (`super::shape`) suivent
//! son mode de mélange (`jROP2`) et de remplissage (`lFillMode`).
//!
//! Pas encore : les régions de méta
//! (SetMetaRgn), ExcludeClipRect, IntersectClipRect, OffsetClipRgn,
//! GetClipRgn, les transformations autres qu'une translation (le DC est en
//! MM_TEXT ; les matrices de ses attributs restent à zéro : `gdi32` demande les
//! siennes au noyau), les DC d'un autre propriétaire que le processus courant.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::gdi::dirty::{DC_BRUSH_DIRTY, DC_DIBSECTION, DC_PEN_DIRTY, DIRTY_FILL, DIRTY_LINE};
use abi::gdi::{
    objt, rgn, stock, BrushAttr32, DcAttr32, RgnAttr32, ATTR_RGN_VALID, COMPLEXREGION, ERROR, GDI_HANDLE_STOCK_MASK,
    LO_BITMAP_TYPE, LO_DC_TYPE, SIMPLEREGION,
};
use abi::ntstatus::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_UNSUCCESSFUL};
use abi::user::Rect32;
use hal::sync::KSpinLock;
use ke::usermem::{copy_from_user, copy_to_user};
use mm::vad::PageProtect;
use mm::virtual_alloc::AllocType;

use super::brush::{Brush, STOCK_BRUSHES};
use super::dib::{Bitmap, ColorRef, MonoFill, Rect, TileFill};
use super::handles::{self, Object, OWNER_NONE};
use super::region::{combine, Region};
use super::rgnobj;
use super::surface::{self, Surface};

/// Le bitmap choisi dans un DC en mémoire : son handle, et lui.
#[derive(Clone)]
pub struct Selected {
    pub handle: u32,
    pub surface: Arc<Surface>,
}

impl PartialEq for Selected {
    fn eq(&self, other: &Self) -> bool {
        self.handle == other.handle && Arc::ptr_eq(&self.surface, &other.surface)
    }
}

impl Eq for Selected {}

impl core::fmt::Debug for Selected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Selected({:#x}, {:?})", self.handle, self.surface)
    }
}

/// L'état d'un DC.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DcState {
    /// Son propriétaire : son PID, et l'adresse de ses attributs chez lui.
    pub owner: Option<(u32, u32)>,
    /// L'origine de ses coordonnées, à l'écran (`ptlDCOrig`).
    pub origin: (i32, i32),
    /// Ce qu'il peut peindre, à l'écran (`prgnVis`).
    pub vis: Region,
    /// Sa région de découpage, depuis son origine (`dclevel.prgnClip`).
    pub clip: Option<Region>,
    /// Son pinceau de remplissage (`dclevel.pbrFill`) : son handle, et lui.
    pub fill: Option<(u32, Brush)>,
    /// Son stylo (`dclevel.pbrLine`) : son handle, et lui ; le stylo
    /// implicite (noir, un pixel) sans handle.
    pub pen: Option<(u32, super::pen::Pen)>,
    /// Sa position courante (`dclevel.ptlCurrent`), d'où LineTo part.
    pub position: (i32, i32),
    /// La translation du monde vers la page (`mxWorldToPage` : eDx, eDy),
    /// que donne SetWorldTransform ([`modified_world`]).
    pub world: (f32, f32),
    /// L'origine de ses pinceaux à motif (`dclevel.ptlBrushOrigin`), depuis la
    /// sienne ([`set_brush_origin`]). Pas lue dans ses attributs : `gdi32` y
    /// écrit la nouvelle avant que les PatBlt mis en lot plus tôt ne soient
    /// peints, et chacun prend celle d'alors.
    pub brush_origin: (i32, i32),
    /// Le bitmap où il peint (`dclevel.pSurface`) : aucun pour un DC de
    /// l'écran, qui peint sur l'écran.
    pub bitmap: Option<Selected>,
}

impl DcState {
    /// Appelle `draw` avec la surface où il peint : l'écran ou son bitmap ;
    /// faux sans pilote d'affichage, ou avec le bitmap par défaut.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (`draw` y tourne).
    pub fn draw(&self, draw: impl FnMut(&mut Bitmap<'_>)) -> bool {
        match &self.bitmap {
            None => crate::display::draw(draw),
            Some(selected) => selected.surface.draw(draw),
        }
    }

    /// [`draw`](Self::draw) de ce qui tombe dans `area` (sur sa surface) : un
    /// bitmap n'y décode que cette partie (`Surface::draw_in`, qui dit ce que
    /// `draw` doit être).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (`draw` y tourne).
    pub fn draw_in(&self, area: Rect, draw: impl FnMut(&mut Bitmap<'_>)) -> bool {
        match &self.bitmap {
            None => crate::display::draw(draw),
            Some(selected) => selected.surface.draw_in(area, draw),
        }
    }

    /// Où il peint, à l'écran (`prgnRao`) : sa région visible, coupée par sa
    /// région de découpage.
    pub fn rao(&self) -> Region {
        match &self.clip {
            Some(clip) => self.vis.intersect(&clip.offset_by(self.origin.0, self.origin.1)),
            None => self.vis.clone(),
        }
    }

    /// Le rectangle qui tient sa région visible, depuis son origine.
    fn vis_bounds(&self) -> Rect {
        let bounds = self.vis.bounds();
        let (dx, dy) = self.origin;
        if bounds.is_empty() {
            return bounds;
        }
        Rect::new(bounds.left - dx, bounds.top - dy, bounds.right - dx, bounds.bottom - dy)
    }

    /// `VisRectRegion` (UpdateVisRgn) : la complexité de sa région visible
    /// et le rectangle qui la tient, depuis son origine.
    pub fn vis_rect_region(&self) -> RgnAttr32 {
        let bounds = self.vis_bounds();
        RgnAttr32 {
            attr_flags: ATTR_RGN_VALID,
            complexity: self.vis.complexity() as u32,
            rect: Rect32 { left: bounds.left, top: bounds.top, right: bounds.right, bottom: bounds.bottom },
        }
    }
}

/// IntGdiExtSelectClipRgn : la région de découpage de `state` devient
/// `region` (`RGN_COPY` ; aucune : plus de région), ou sa combinaison avec
/// elle selon `mode` (sans région de découpage, avec le rectangle qui tient
/// la région visible ; `RGN_AND` la prend telle quelle). Rend la complexité
/// de là où le DC peint désormais (de sa région visible sans région de
/// découpage), ou ERROR, sans rien changer (un autre mode sans région, un mode
/// inconnu, une combinaison de trop de rectangles : [`combine`] ; plus de quoi
/// garder ce qu'elle deviendrait : [`rgnobj::room_for`]. Deux petites régions
/// qui se croisent en font une de 1 Mio).
pub fn select_clip(state: &mut DcState, region: Option<&Region>, mode: i32) -> i32 {
    let Some(region) = region else {
        if mode != rgn::COPY {
            return ERROR;
        }
        state.clip = None;
        return state.vis.complexity();
    };
    let clip = if mode != rgn::COPY && (mode != rgn::AND || state.clip.is_some()) {
        let combined = match &state.clip {
            Some(clip) => combine(clip, Some(region), mode),
            None => combine(&Region::from_rect(state.vis_bounds()), Some(region), mode),
        };
        match combined {
            Ok(combined) if rgnobj::room_for(&combined) => combined,
            _ => return ERROR,
        }
    } else if rgnobj::room_for(region) {
        region.clone()
    } else {
        return ERROR;
    };
    state.clip = Some(clip);
    state.rao().complexity()
}

/// IntGdiExtSelectClipRect, un SelectClipRgn mis en lot : la région de
/// découpage devient le rectangle `rect` (aucun : plus de région) ; rien ne
/// change si elle est déjà ce rectangle.
pub fn select_clip_rect(state: &mut DcState, rect: Option<Rect>, mode: i32) -> i32 {
    let Some(rect) = rect else { return select_clip(state, None, mode) };
    let region = Region::from_corners(rect.left, rect.top, rect.right, rect.bottom);
    if state.clip.as_ref().is_some_and(|clip| clip.complexity() == SIMPLEREGION && clip.bounds() == region.bounds()) {
        return state.rao().complexity();
    }
    select_clip(state, Some(&region), mode)
}

/// NtGdiExcludeClipRect, les coordonnées déjà celles du DC : le rectangle
/// `rect`, ses coins dans n'importe quel ordre, quitte la région de découpage
/// (sans elle, la boîte de la région visible). Rend la complexité de la région
/// où le DC peint ; jamais SIMPLEREGION, même pour un rectangle : Windows rend
/// alors COMPLEXREGION (mesuré le 2026-12-30), et ReactOS aussi.
pub fn exclude_clip_rect(state: &mut DcState, rect: Rect) -> i32 {
    let region = Region::from_corners(rect.left, rect.top, rect.right, rect.bottom);
    match select_clip(state, Some(&region), rgn::DIFF) {
        SIMPLEREGION => COMPLEXREGION,
        complexity => complexity,
    }
}

/// NtGdiExtSelectClipRgn, une fois la région lue : sur le DC `hdc`, voir
/// [`select_clip`]. `Err` : l'erreur de Win32 (`ERROR_INVALID_PARAMETER`
/// pour un mode inconnu, `ERROR_INVALID_HANDLE` pour un DC qui n'est pas au
/// processus, `ERROR_NOT_ENOUGH_MEMORY` pour une région de découpage de trop
/// de rectangles, ou quand la mémoire manque : elle reste ce qu'elle était).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn ext_select_clip_rgn(hdc: u32, region: Option<&Region>, mode: i32) -> Result<i32, u32> {
    if !(rgn::AND..=rgn::COPY).contains(&mode) {
        return Err(abi::winerror::ERROR_INVALID_PARAMETER);
    }
    let dc = lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    if region.is_none() && mode != rgn::COPY {
        return Ok(ERROR);
    }
    match dc.change(|state| select_clip(state, region, mode)) {
        // The mode is known and the region is there: too many rectangles, or no
        // room.
        ERROR => Err(abi::winerror::ERROR_NOT_ENOUGH_MEMORY),
        complexity => Ok(complexity),
    }
}

/// Un DC.
pub struct Dc {
    state: KSpinLock<DcState>,
    /// Les états que [`save_dc`] a posés, du plus récent au plus ancien
    /// (`dclevel.hdcSave` et `dclevel.lSaveDepth` de ReactOS).
    saves: KSpinLock<Vec<SavedState>>,
    /// Un DC en mémoire (DCTYPE_MEMORY).
    memory: bool,
}

impl Default for Dc {
    /// Un DC de l'écran à personne, qui ne peint rien.
    fn default() -> Self {
        Self { state: KSpinLock::new(DcState::default()), saves: KSpinLock::new(Vec::new()), memory: false }
    }
}

impl Dc {
    /// Une copie de son état.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn state(&self) -> DcState {
        self.state.lock().clone()
    }

    /// Change son état.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn change<R>(&self, change: impl FnOnce(&mut DcState) -> R) -> R {
        change(&mut self.state.lock())
    }

    /// NtGdiSaveDC (DC_AllocDcWithHandle + DC_vCopyState de ReactOS, sur une
    /// pile du DC au lieu d'un DC sauvegardé alloué) : l'état courant posé
    /// sur la pile, avec les attributs du propriétaire (DC_vCopyState copie
    /// tout le `pdcattr` : la position courante et les origines se lisent
    /// chez lui) ; rend son identifiant (1 : la première pose, 2 : la
    /// deuxième…).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn save_state(&self) -> i32 {
        let state = self.state.lock().clone();
        let attrs = state.owner.and_then(|(_, attr)| {
            let mut bytes = alloc::vec![0; size_of::<DcAttr32>()];
            copy_from_user(&mut bytes, u64::from(attr)).ok().map(|()| bytes)
        });
        let mut saves = self.saves.lock();
        saves.push(SavedState { state, attrs });
        saves.len() as i32
    }

    /// La pile de sauvegardes vide : un DC repris du cache ( [`take`] ) ou
    /// rendu à personne ([`disown`]) repart sans celle de qui l'a tenu.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn clear_saves(&self) {
        self.saves.lock().clear();
    }

    /// NtGdiRestoreDC (DC_vRestoreDC de ReactOS) : l'état courant remis
    /// comme à l'identifiant `level` — négatif, depuis le haut de la pile
    /// (-1 : la dernière pose), les poses d'après dépilées. La région
    /// visible ne fait pas partie de l'état sauvé (« Get/SetDCState() don't
    /// change hVisRgn field », DC_vCopyState : le champ revient à ce qu'il
    /// est), les attributs du propriétaire reviennent entiers, et le bitmap
    /// d'un DC en mémoire par la sélection ([`select_bitmap`] : la surface
    /// reprend sa place, la région visible sa taille). Faux si `level` ne
    /// désigne rien de la pile.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL (écrit chez le propriétaire).
    pub fn restore_state(&self, hdc: u32, mut level: i32) -> bool {
        let saved = {
            let mut saves = self.saves.lock();
            if level < 0 {
                level += saves.len() as i32 + 1;
            }
            if level <= 0 || level as usize > saves.len() {
                return false;
            }
            let index = level as usize - 1;
            let saved = saves[index].clone();
            saves.truncate(index);
            saved
        };
        let memory = self.memory;
        self.change(|current| {
            // Le bitmap d'un DC en mémoire revient par la sélection : la
            // surface marquée choisie, l'ancienne libérée, la région visible
            // à sa taille — pas une affectation directe, qui laisserait la
            // surface d'un côté et les comptes de l'autre.
            if memory
                && current.bitmap.as_ref().map(|old| old.handle) != saved.state.bitmap.as_ref().map(|new| new.handle)
            {
                if let Some(new) = &saved.state.bitmap {
                    if new.surface.select(hdc) {
                        if let Some(old) = &current.bitmap {
                            old.surface.deselect(hdc);
                        }
                        let (width, height) = new.surface.size();
                        current.vis = Region::from_rect(Rect::new(0, 0, width as i32, height as i32));
                        current.bitmap = Some(new.clone());
                    }
                }
            }
            current.origin = saved.state.origin;
            current.clip = saved.state.clip;
            current.fill = saved.state.fill;
            current.pen = saved.state.pen;
            current.position = saved.state.position;
            current.world = saved.state.world;
            current.brush_origin = saved.state.brush_origin;
        });
        // Les attributs du propriétaire reviennent entiers, sauf la région
        // visible, qui reste celle d'aujourd'hui. Le propriétaire et la région
        // se lisent sous le verrou de l'état, dans leur propre instruction :
        // un `if let` sur `self.state.lock()` garde le verrou dans son bloc, où
        // le second `lock()` tournait pour toujours à DISPATCH_LEVEL (tout le
        // système figé au premier RestoreDC d'un DC à attributs : Notepad++),
        // et la mémoire du propriétaire s'y écrivait verrou tenu.
        let (owner, vis_rect_region) = {
            let state = self.state.lock();
            (state.owner, state.vis_rect_region())
        };
        if let (Some(bytes), Some((_, attr))) = (&saved.attrs, owner) {
            let written = copy_to_user(u64::from(attr), bytes).and_then(|()| {
                let at = u64::from(attr) + offset_of!(DcAttr32, vis_rect_region) as u64;
                copy_to_user(at, vis_rect_region.as_bytes())
            });
            if written.is_err() {
                return false;
            }
        }
        true
    }
}

/// Une pose de la pile de sauvegardes d'un DC : son état du noyau, et les
/// octets des attributs de son propriétaire (`DcAttr32`), sans attributs
/// pour un DC à personne.
#[derive(Clone, Debug)]
struct SavedState {
    state: DcState,
    attrs: Option<alloc::vec::Vec<u8>>,
}

/// Les octets d'un bloc d'attributs.
pub const ATTR_BLOCK: u32 = 0x1_0000;

/// Les attributs libres d'un processus, dans ses blocs.
#[derive(Debug, Default)]
pub struct AttrPool {
    free: Vec<u32>,
}

impl AttrPool {
    /// Une place libre ; `None` s'il n'y en a plus.
    pub fn take(&mut self) -> Option<u32> {
        self.free.pop()
    }

    /// Les places de `size` octets d'un bloc neuf, en `base` : la plus basse
    /// sera prise la première.
    pub fn add_block(&mut self, base: u32, size: u32) {
        self.free.extend((0..ATTR_BLOCK / size).rev().map(|i| base + i * size));
    }

    /// Rend une place.
    pub fn give_back(&mut self, attr: u32) {
        self.free.push(attr);
    }
}

/// Ce dont les attributs sont chez le propriétaire : un DC (`DC_ATTR`,
/// `pPoolDcAttr`), une région (`RGN_ATTR`, `pPoolRgnAttr`) ou un pinceau
/// (`BRUSH_ATTR`, `pPoolBrushAttr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttrKind {
    Dc,
    Region,
    Brush,
}

impl AttrKind {
    /// La place de ses attributs dans un bloc.
    pub const fn size(self) -> u32 {
        match self {
            Self::Dc => size_of::<DcAttr32>() as u32,
            Self::Region => size_of::<RgnAttr32>() as u32,
            Self::Brush => size_of::<BrushAttr32>() as u32,
        }
    }

    fn pool(self, info: &crate::gui::ProcessInfo) -> &KSpinLock<AttrPool> {
        match self {
            Self::Dc => &info.dc_attrs,
            Self::Region => &info.rgn_attrs,
            Self::Brush => &info.brush_attrs,
        }
    }
}

/// GdiPoolAllocate : une place pour des attributs `kind` dans la mémoire du
/// processus courant, dans un bloc neuf s'il le faut. Rend le PID et
/// l'adresse.
///
/// # Errors
/// Hors d'un thread de Ps ou d'un processus GUI ; celles de l'allocation.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn allocate_attr(kind: AttrKind) -> Result<(u32, u32), NtStatus> {
    let thread = ps::ethread::current_thread().ok_or(STATUS_INVALID_PARAMETER)?;
    let process = thread.process().clone();
    let info = crate::gui::process_info(&process)?;
    if let Some(attr) = kind.pool(&info).lock().take() {
        return Ok((process.pid(), attr));
    }
    let alloc_type = AllocType::MEM_RESERVE | AllocType::MEM_COMMIT;
    let base =
        process.with_space(|space| space.allocate(0, u64::from(ATTR_BLOCK), alloc_type, PageProtect::READWRITE))??;
    let mut pool = kind.pool(&info).lock();
    pool.add_block(base as u32, kind.size());
    let attr = pool.take().expect("a new block has room");
    Ok((process.pid(), attr))
}

/// GdiPoolFree : rend la place `attr` des attributs `kind` au processus
/// courant.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn free_attr(kind: AttrKind, attr: u32) {
    let Some(thread) = ps::ethread::current_thread() else { return };
    if let Ok(info) = crate::gui::process_info(thread.process()) {
        kind.pool(&info).lock().give_back(attr);
    }
}

/// Le PID du processus courant (0 hors d'un thread de Ps).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn current_pid() -> u32 {
    ps::ethread::current_thread().map_or(0, |thread| thread.pid())
}

/// IntGdiCreateDC pour l'écran : un DC neuf, à personne ; rend son handle.
///
/// # Errors
/// Ceux de la table des handles.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn create_display_dc() -> Result<(u32, Arc<Dc>), NtStatus> {
    let dc = Arc::new(Dc::default());
    let handle = handles::insert(Object::Dc(dc.clone()), LO_DC_TYPE, objt::DC, OWNER_NONE)?;
    Ok((handle, dc))
}

/// DC_vSetOwner(GDI_OBJ_HMGR_POWNED) : le DC `handle` devient au processus
/// courant, avec les attributs d'un DC neuf chez lui (WHITE_BRUSH), sa
/// région visible `vis` et son origine `origin`.
///
/// # Errors
/// Ceux de l'allocation et de l'écriture des attributs, de la table.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn take(handle: u32, dc: &Dc, vis: Region, origin: (i32, i32)) -> Result<(), NtStatus> {
    let (pid, attr) = allocate_attr(AttrKind::Dc)?;
    let white = super::brush::stock_object(stock::WHITE_BRUSH);
    let (width, height) = crate::display::mode().map_or((0, 0), |mode| (mode.width as i32, mode.height as i32));
    let state = DcState {
        owner: Some((pid, attr)),
        origin,
        vis,
        clip: None,
        fill: Some((white, STOCK_BRUSHES[stock::WHITE_BRUSH].clone())),
        pen: None,
        position: (0, 0),
        world: (0.0, 0.0),
        brush_origin: (0, 0),
        bitmap: None,
    };
    let attrs = DcAttr32 {
        vis_rect_region: state.vis_rect_region(),
        lfnt_new: super::brush::stock_object(stock::SYSTEM_FONT),
        ..DcAttr32::initial(white, super::brush::stock_object(stock::BLACK_PEN), width, height)
    };
    let written = copy_to_user(u64::from(attr), attrs.as_bytes()).and_then(|()| handles::set_owner(handle, pid, attr));
    if let Err(status) = written {
        free_attr(AttrKind::Dc, attr);
        return Err(status);
    }
    dc.change(|current| *current = state);
    // A DC taken again starts without a save: the saves of the one before
    // would leak into it (RestoreDC(-1) of the previous borrower).
    dc.clear_saves();
    Ok(())
}

/// GreOpenDCW d'un client (CreateDC("DISPLAY")) : un DC de l'écran entier
/// au processus courant, avec ses attributs chez lui, à lui jusqu'à
/// DeleteDC ; rend son handle. `user32` en fait l'écran dont il tire les
/// bitmaps d'un curseur (CreateCompatibleDC, CreateCompatibleBitmap).
///
/// # Errors
/// Celles de [`create_display_dc`] et de [`take`] (rien ne reste alors).
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn open_display_dc() -> Result<u32, NtStatus> {
    let (handle, dc) = create_display_dc()?;
    let (width, height) = crate::display::mode().map_or((0, 0), |mode| (mode.width as i32, mode.height as i32));
    if let Err(status) = take(handle, &dc, Region::from_rect(Rect::new(0, 0, width, height)), (0, 0)) {
        let _ = handles::delete(handle, OWNER_NONE, |_| true);
        return Err(status);
    }
    let mut opened = OPENED_DISPLAY_DCS.lock();
    opened.retain(|dc| dc.strong_count() > 0);
    opened.push(Arc::downgrade(&dc));
    Ok(handle)
}

/// Les DC de tout l'écran que des clients ont ouverts ([`open_display_dc`]),
/// tant qu'ils existent.
static OPENED_DISPLAY_DCS: KSpinLock<Vec<alloc::sync::Weak<Dc>>> = KSpinLock::new(Vec::new());

/// L'écran est passé à `screen` (un changement de mode) : chaque DC de tout
/// l'écran qu'un client a ouvert, encore à lui, voit tout le nouvel écran.
/// Les attributs chez le client (`VisRectRegion`) gardent l'ancien
/// rectangle jusqu'à ce que le DC soit repris.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn resize_display_dcs(screen: Rect) {
    let opened: Vec<Arc<Dc>> = OPENED_DISPLAY_DCS.lock().iter().filter_map(alloc::sync::Weak::upgrade).collect();
    for dc in opened {
        dc.change(|state| {
            if state.owner.is_some() {
                state.vis = Region::from_rect(screen);
            }
        });
    }
}

/// DC_vSetOwner(GDI_OBJ_HMGR_NONE) : le DC `handle` n'est plus à personne ;
/// ses attributs retournent au processus courant, son propriétaire.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn give_back(handle: u32, dc: &Dc) {
    if let Some((_, attr)) = disown(handle, dc) {
        free_attr(AttrKind::Dc, attr);
    }
}

/// Le DC `handle` n'est plus à personne, sans rendre ses attributs à son
/// processus (un autre que le processus courant, ou qui se termine) ; rend
/// son ancien propriétaire et l'adresse de ses attributs chez lui.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn disown(handle: u32, dc: &Dc) -> Option<(u32, u32)> {
    let old = dc.change(core::mem::take);
    // The DC goes back to the cache: its saves go with its state, or the
    // next borrower inherits them.
    dc.clear_saves();
    let _ = handles::set_owner(handle, OWNER_NONE, 0);
    old.owner
}

/// GreCreateCompatibleDC : un DC en mémoire, au processus courant, avec ses
/// attributs chez lui (ceux d'un DC neuf : WHITE_BRUSH, SYSTEM_FONT) et le
/// bitmap par défaut ; rend son handle.
///
/// # Errors
/// `STATUS_UNSUCCESSFUL` avant les objets de stock ; celles de
/// l'allocation et de l'écriture des attributs, de la table.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn create_memory_dc() -> Result<u32, NtStatus> {
    let default = super::brush::stock_object(stock::DEFAULT_BITMAP);
    let surface = surface::lock(default, handles::OWNER_PUBLIC).ok_or(STATUS_UNSUCCESSFUL)?;
    let (pid, attr) = allocate_attr(AttrKind::Dc)?;
    let white = super::brush::stock_object(stock::WHITE_BRUSH);
    let state = DcState {
        owner: Some((pid, attr)),
        origin: (0, 0),
        vis: Region::from_rect(Rect::new(0, 0, 1, 1)),
        clip: None,
        fill: Some((white, STOCK_BRUSHES[stock::WHITE_BRUSH].clone())),
        pen: None,
        position: (0, 0),
        world: (0.0, 0.0),
        brush_origin: (0, 0),
        bitmap: Some(Selected { handle: default, surface }),
    };
    let (width, height) = crate::display::mode().map_or((0, 0), |mode| (mode.width as i32, mode.height as i32));
    let attrs = DcAttr32 {
        vis_rect_region: state.vis_rect_region(),
        lfnt_new: super::brush::stock_object(stock::SYSTEM_FONT),
        ..DcAttr32::initial(white, super::brush::stock_object(stock::BLACK_PEN), width, height)
    };
    let dc = Arc::new(Dc { state: KSpinLock::new(state), saves: KSpinLock::new(Vec::new()), memory: true });
    let inserted = copy_to_user(u64::from(attr), attrs.as_bytes())
        .and_then(|()| handles::insert_with_user_data(Object::Dc(dc), LO_DC_TYPE, objt::DC, pid, attr));
    if inserted.is_err() {
        free_attr(AttrKind::Dc, attr);
    }
    inserted
}

/// IntGdiDeleteDC : le DC `hdc` du processus courant (en mémoire, ou de
/// l'écran que CreateDC lui a donné) quitte la table, rend ses attributs,
/// et son bitmap le quitte. Faux pour un DC d'un autre processus. Un DC du
/// cache se rend au cache avant (`crate::dce::release_dc`).
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn delete_dc(hdc: u32) -> bool {
    let is_dc = |object: &Object| matches!(object, Object::Dc(_));
    let Some((Object::Dc(dc), attr)) = handles::delete(hdc, current_pid(), is_dc) else { return false };
    let old = dc.change(core::mem::take);
    if let Some(selected) = &old.bitmap {
        selected.surface.deselect(hdc);
    }
    if attr != 0 {
        free_attr(AttrKind::Dc, attr);
    }
    true
}

/// NtGdiSelectBitmap : le bitmap `hbmp` (du processus courant, ou le bitmap
/// par défaut) devient celui du DC en mémoire `hdc`, dont la région visible
/// devient tout le bitmap ; ses attributs disent qu'il faut reprendre son
/// pinceau et son stylo, et s'il peint dans une DIB section. Rend l'ancien
/// bitmap ; `None` pour un handle nul, un DC de l'écran, un bitmap déjà
/// choisi dans un autre DC.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn select_bitmap(hdc: u32, hbmp: u32) -> Option<u32> {
    if hdc == 0 || hbmp & abi::gdi::GDI_HANDLE_TYPE_MASK != LO_BITMAP_TYPE {
        return None;
    }
    let dc = lock(hdc).filter(|dc| dc.memory)?;
    let surface = surface::lock(hbmp, current_pid())?;
    let (width, height) = surface.size();
    let dib = surface.is_dib_section();
    let new = Selected { handle: hbmp, surface };
    let old = dc.change(|state| {
        let old = state.bitmap.clone()?;
        if old.handle == hbmp {
            return Some((old, false));
        }
        if !new.surface.select(hdc) {
            return None;
        }
        state.vis = Region::from_rect(Rect::new(0, 0, width as i32, height as i32));
        state.bitmap = Some(new.clone());
        Some((old, true))
    });
    let (old, changed) = old?;
    if !changed {
        return Some(old.handle);
    }
    old.surface.deselect(hdc);
    let state = dc.state();
    if let Some((_, attr)) = state.owner {
        let (set, clear) = if dib { (DC_DIBSECTION, 0) } else { (0, DC_DIBSECTION) };
        let _ = change_dirty(attr, DIRTY_FILL | DIRTY_LINE | set, clear).and_then(|()| {
            let at = u64::from(attr) + offset_of!(DcAttr32, vis_rect_region) as u64;
            copy_to_user(at, state.vis_rect_region().as_bytes())
        });
    }
    Some(old.handle)
}

/// Met les bits `set` et retire les bits `clear` de `ulDirty_` des
/// attributs en `attr`, chez le processus courant.
fn change_dirty(attr: u32, set: u32, clear: u32) -> Result<(), NtStatus> {
    let at = u64::from(attr) + offset_of!(DcAttr32, dirty) as u64;
    let mut dirty = [0u8; 4];
    copy_from_user(&mut dirty, at)?;
    let dirty = (u32::from_le_bytes(dirty) | set) & !clear;
    copy_to_user(at, &dirty.to_le_bytes())
}

/// DC_LockDc : le DC de `hdc`, s'il est au processus courant.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn lock(hdc: u32) -> Option<Arc<Dc>> {
    match handles::get(hdc, current_pid())? {
        Object::Dc(dc) => Some(dc),
        _ => None,
    }
}

/// NtGdiGetDCDword(GdiGetIsMemDc) : le type du DC `hdc` du processus
/// (`dctype` de ReactOS : 0 DCTYPE_DIRECT, 1 DCTYPE_MEMORY), et sa
/// profondeur de sauvegardes (GdiGetEMFRestorDc, `dclevel.lSaveDepth`) ;
/// `None` pour un DC qui n'est pas au processus.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn kind_and_save_depth(hdc: u32) -> Option<(u32, u32)> {
    let dc = lock(hdc)?;
    let depth = dc.saves.lock().len() as u32;
    Some((u32::from(dc.memory), depth))
}

/// NtGdiSaveDC : l'état du DC `hdc` posé sur sa pile de sauvegardes ; rend
/// son identifiant (1 : la première pose). `Err` : l'erreur de Win32
/// (`ERROR_INVALID_HANDLE` pour un DC qui n'est pas au processus,
/// `ERROR_NOT_ENOUGH_MEMORY` quand la mémoire manque pour une région de
/// découpage de plus : la pile n'a pas de fond).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn save_dc(hdc: u32) -> Result<i32, u32> {
    let dc = lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    if !dc.state.lock().clip.as_ref().is_none_or(rgnobj::room_for) {
        return Err(abi::winerror::ERROR_NOT_ENOUGH_MEMORY);
    }
    Ok(dc.save_state())
}

/// NtGdiRestoreDC : l'état du DC `hdc` remis comme à l'identifiant `level`
/// (négatif : depuis le haut de la pile, -1 la dernière pose), les poses
/// d'après effacées ; `Ok(false)` si `level` ne désigne rien de la pile
/// (`ERROR_INVALID_PARAMETER`), `Err` pour un DC qui n'est pas au
/// processus.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn restore_dc(hdc: u32, level: i32) -> Result<bool, u32> {
    let dc = lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    Ok(dc.restore_state(hdc, level))
}

/// Les octets du début des attributs : `pvLDC`, `ulDirty_`, `hbrush`.
const ATTR_HEAD: usize = offset_of!(DcAttr32, hbrush) + 4;

/// `ulDirty_` et `hbrush` des attributs en `attr`, chez le processus
/// courant.
fn read_attr(attr: u32) -> Result<(u32, u32), NtStatus> {
    let mut head = [0u8; ATTR_HEAD];
    copy_from_user(&mut head, u64::from(attr))?;
    let word = |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
    Ok((word(offset_of!(DcAttr32, dirty)), word(offset_of!(DcAttr32, hbrush))))
}

/// Écrit `ulDirty_` et `hbrush` dans les attributs en `attr`.
fn write_attr(attr: u32, dirty: u32, hbrush: u32) -> Result<(), NtStatus> {
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&dirty.to_le_bytes());
    bytes[4..].copy_from_slice(&hbrush.to_le_bytes());
    copy_to_user(u64::from(attr) + offset_of!(DcAttr32, dirty) as u64, &bytes)
}

/// DC_vUpdateFillBrush : le pinceau `hbrush` des attributs devient celui du
/// DC (`resolve` le trouve) ; un handle sans pinceau laisse l'ancien, que
/// les attributs reprennent. Rend le pinceau du DC, le `hbrush` des
/// attributs, et `dirty` sans `DIRTY_FILL | DC_BRUSH_DIRTY`.
pub fn updated_fill(
    fill: Option<(u32, Brush)>,
    hbrush: u32,
    dirty: u32,
    resolve: impl Fn(u32) -> Option<Brush>,
) -> (Option<(u32, Brush)>, u32, u32) {
    let clean = dirty & !(DIRTY_FILL | DC_BRUSH_DIRTY);
    if fill.as_ref().is_some_and(|(handle, _)| *handle == hbrush) {
        return (fill, hbrush, clean);
    }
    match (resolve(hbrush), fill) {
        (Some(brush), _) => (Some((hbrush, brush)), hbrush, clean),
        (None, Some((handle, brush))) => (Some((handle, brush)), handle, clean),
        (None, None) => (None, hbrush, clean),
    }
}

/// Le pinceau `handle`, s'il est au processus courant ou public.
fn resolve_brush(handle: u32) -> Option<Brush> {
    handles::brush(handle, current_pid()).map(|brush| (*brush).clone())
}

/// Le pinceau du DC après DC_vUpdateFillBrush, si ses attributs le
/// demandent (`DIRTY_FILL | DC_BRUSH_DIRTY`) : ceux-ci sont alors réécrits
/// sans ces bits. `hbrush` remplace celui des attributs (un appel en lot
/// apporte le sien) ; `restore` : les attributs restent ce qu'ils étaient
/// (GdiFlushUserBatch les rétablit après l'appel).
///
/// # Errors
/// Celles de la lecture et de l'écriture des attributs.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn fill_brush(dc: &Dc, attr: u32, hbrush: Option<u32>, restore: bool) -> Result<Option<Brush>, NtStatus> {
    let (dirty, current) = read_attr(attr)?;
    if dirty & (DIRTY_FILL | DC_BRUSH_DIRTY) != 0 {
        let fill = dc.state().fill;
        let (fill, kept, clean) = updated_fill(fill, hbrush.unwrap_or(current), dirty, resolve_brush);
        dc.change(|state| state.fill = fill);
        if !restore {
            write_attr(attr, clean, kept)?;
        }
    }
    // A brush of the system changes under its handle (SetSysColors).
    let now = |handle: u32| (handle & GDI_HANDLE_STOCK_MASK != 0).then(|| resolve_brush(handle)).flatten();
    Ok(dc.state().fill.map(|(handle, brush)| now(handle).unwrap_or(brush)))
}

/// Les attributs de texte du DC (`crForegroundClr`, `crBackgroundClr`,
/// `lBkMode`, `flTextAlign`, `hlfntNew`), lus dans ses attributs chez son
/// propriétaire ; `None` pour un DC sans propriétaire ou des attributs
/// illisibles.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn text_attrs(dc: &Dc) -> Option<super::text::TextAttrs> {
    let (_, attr) = dc.state().owner?;
    let mut bytes = [0u8; offset_of!(DcAttr32, lfnt_new) + 4];
    copy_from_user(&mut bytes, u64::from(attr)).ok()?;
    let word = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    Some(super::text::TextAttrs {
        font: word(offset_of!(DcAttr32, lfnt_new)),
        color: ColorRef(word(offset_of!(DcAttr32, cr_foreground_clr))),
        background: ColorRef(word(offset_of!(DcAttr32, cr_background_clr))),
        bk_mode: word(offset_of!(DcAttr32, bk_mode)) as i32,
        align: word(offset_of!(DcAttr32, fl_text_align)),
    })
}

/// IntGdiSetTextColor et IntGdiSetBkColor : `text` et `background`
/// (COLORREF) deviennent les couleurs du texte et du fond du DC, dans ses
/// attributs chez son propriétaire (les deux formes, et leurs bits de
/// changement, comme `gdi32` les écrit) ; `None` pour un DC sans
/// propriétaire ou des attributs qu'on ne peut écrire.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn set_text_colors(dc: &Dc, text: u32, background: u32) -> Option<()> {
    let (_, attr) = dc.state().owner?;
    let at = |field: usize| u64::from(attr) + field as u64;
    for (field, value) in [
        (offset_of!(DcAttr32, cr_foreground_clr), text),
        (offset_of!(DcAttr32, ul_foreground_clr), text),
        (offset_of!(DcAttr32, cr_background_clr), background),
        (offset_of!(DcAttr32, ul_background_clr), background),
    ] {
        copy_to_user(at(field), &value.to_le_bytes()).ok()?;
    }
    let mut dirty = [0u8; 4];
    copy_from_user(&mut dirty, at(offset_of!(DcAttr32, dirty))).ok()?;
    let dirty = u32::from_le_bytes(dirty) | abi::gdi::dirty::DIRTY_TEXT | abi::gdi::dirty::DIRTY_BACKGROUND;
    copy_to_user(at(offset_of!(DcAttr32, dirty)), &dirty.to_le_bytes()).ok()
}

/// DC_hSelectFont (NtGdiSelectFont) : la police `hfont` devient celle du DC
/// (`hlfntNew` de ses attributs) ; rend l'ancienne, ou `None` si `hfont`
/// n'est pas une police du processus ou publique, ou sans attributs.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn select_font(dc: &Dc, hfont: u32) -> Option<u32> {
    let (pid, attr) = dc.state().owner?;
    super::fontobj::get(hfont, pid)?;
    let at = u64::from(attr) + offset_of!(DcAttr32, lfnt_new) as u64;
    let mut old = [0u8; 4];
    copy_from_user(&mut old, at).ok()?;
    copy_to_user(at, &hfont.to_le_bytes()).ok()?;
    Some(u32::from_le_bytes(old))
}

/// SelectObject(hpen) : le stylo du DC devient `hpen` (son type GDI doit
/// être un stylo, au processus du DC) ; rend l'ancien handle, 0 sans.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn select_pen(dc: &Dc, hpen: u32) -> Option<u32> {
    if hpen & abi::gdi::GDI_HANDLE_TYPE_MASK != abi::gdi::LO_PEN_TYPE {
        return None;
    }
    let (pid, _) = dc.state().owner?;
    let object = super::handles::get(hpen, pid)?;
    let pen = match object {
        super::handles::Object::Pen(pen) => pen,
        _ => return None,
    };
    Some(dc.change(|state| state.pen.replace((hpen, *pen)).map_or(0, |(old, _)| old)))
}

/// Le stylo `handle`, s'il est au processus courant ou public.
fn resolve_pen(handle: u32) -> Option<super::pen::Pen> {
    handles::pen(handle, current_pid()).map(|pen| *pen)
}

/// DC_vUpdateLineBrush : le stylo du DC. Quand ses attributs le demandent
/// (`DIRTY_LINE | DC_PEN_DIRTY` : SelectObject de `gdi32` y a écrit un
/// autre `hpen` sans appeler le noyau), leur stylo devient celui du DC — un
/// handle qui n'est pas un stylo du processus ou public laisse l'ancien —,
/// et ces bits sont retirés. Sans stylo, le noir d'un pixel. DC_PEN a la
/// couleur que SetDCPenColor a écrite dans les attributs (`crPenClr`).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC, sans rien tenir.
pub fn line_pen(dc: &Dc) -> super::pen::Pen {
    let mut dc_color = None;
    if let Some((_, attr)) = dc.state().owner {
        let mut head = [0u8; offset_of!(DcAttr32, cr_pen_clr) + 4];
        if copy_from_user(&mut head, u64::from(attr)).is_ok() {
            let word = |at: usize| u32::from_le_bytes([head[at], head[at + 1], head[at + 2], head[at + 3]]);
            let (dirty, hpen) = (word(offset_of!(DcAttr32, dirty)), word(offset_of!(DcAttr32, hpen)));
            if dirty & (DIRTY_LINE | DC_PEN_DIRTY) != 0 {
                if let Some(pen) = resolve_pen(hpen) {
                    dc.change(|state| state.pen = Some((hpen, pen)));
                }
                let _ = change_dirty(attr, 0, DIRTY_LINE | DC_PEN_DIRTY);
            }
            dc_color = Some(word(offset_of!(DcAttr32, cr_pen_clr)));
        }
    }
    colored_pen(dc.state().pen, super::brush::stock_object(stock::DC_PEN), dc_color)
}

/// Le stylo choisi, `selected` (son handle et lui ; sans lui, le noir d'un
/// pixel) ; `dc_pen`, le handle de DC_PEN, y prend la couleur du DC,
/// `dc_color`.
fn colored_pen(selected: Option<(u32, super::pen::Pen)>, dc_pen: u32, dc_color: Option<u32>) -> super::pen::Pen {
    match (selected, dc_color) {
        (Some((handle, pen)), Some(color)) if handle == dc_pen => {
            super::pen::Pen { color: ColorRef(color & 0x00FF_FFFF), ..pen }
        }
        (Some((_, pen)), _) => pen,
        (None, _) => super::pen::Pen::BLACK,
    }
}

/// Le mode de mélange (`jROP2`, SetROP2 ; R2_COPYPEN sans attributs) et le
/// mode de remplissage des polygones (`lFillMode`, SetPolyFillMode : ce que
/// `gdi32` écrit ; le noyau de ReactOS lit `jFillMode`, que personne n'y
/// change) du DC d'état `state`, lus dans ses attributs.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn draw_modes(state: &DcState) -> (u8, super::polyfill::FillMode) {
    use super::polyfill::FillMode;
    let read = |field: usize, bytes: &mut [u8]| {
        let (_, attr) = state.owner?;
        copy_from_user(bytes, u64::from(attr) + field as u64).ok()
    };
    let mut rop2 = [abi::gdi::R2_COPYPEN];
    let _ = read(offset_of!(DcAttr32, rop2), &mut rop2);
    let mut mode = abi::gdi::ALTERNATE.to_le_bytes();
    let _ = read(offset_of!(DcAttr32, fill_mode), &mut mode);
    (rop2[0], FillMode::from_mode(i32::from_le_bytes(mode)))
}

/// La position courante du DC `state` (`ptlCurrent`, en coordonnées
/// logiques) : dans ses attributs chez son propriétaire, où MoveToEx de
/// `gdi32` l'écrit sans appeler le noyau ; celle du noyau sans attributs.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn current_position(state: &DcState) -> (i32, i32) {
    let Some((_, attr)) = state.owner else { return state.position };
    let mut bytes = [0u8; 8];
    if copy_from_user(&mut bytes, u64::from(attr) + offset_of!(DcAttr32, current) as u64).is_err() {
        return state.position;
    }
    let word = |at: usize| i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    (word(0), word(4))
}

/// IntGdiMoveToEx, sa fin : `(x, y)` devient la position courante du DC,
/// dans le noyau et dans ses attributs (`ptlCurrent` et `ptfxCurrent`,
/// pareils sans transformation, leurs bits de changement retirés).
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn set_current_position(dc: &Dc, (x, y): (i32, i32)) {
    use abi::gdi::dirty::{DIRTY_PTFXCURRENT, DIRTY_PTLCURRENT, DIRTY_STYLESTATE};
    let owner = dc.change(|state| {
        state.position = (x, y);
        state.owner
    });
    let Some((_, attr)) = owner else { return };
    let at = |field: usize| u64::from(attr) + field as u64;
    let point = [x.to_le_bytes(), y.to_le_bytes()].concat();
    let _ = copy_to_user(at(offset_of!(DcAttr32, current)), &point);
    let _ = copy_to_user(at(offset_of!(DcAttr32, fx_current)), &point);
    let mut dirty = [0u8; 4];
    if copy_from_user(&mut dirty, at(offset_of!(DcAttr32, dirty))).is_ok() {
        let dirty = u32::from_le_bytes(dirty) & !(DIRTY_PTLCURRENT | DIRTY_PTFXCURRENT | DIRTY_STYLESTATE);
        let _ = copy_to_user(at(offset_of!(DcAttr32, dirty)), &dirty.to_le_bytes());
    }
}

/// MoveToEx : la position courante du DC devient `(x, y)` (coordonnées
/// logiques, [`set_current_position`]) ; rend l'ancienne en `out` s'il n'est
/// pas nul, et en valeur.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn move_to(dc: &Dc, x: i32, y: i32, out: u32) -> Option<(i32, i32)> {
    let old = current_position(&dc.state());
    set_current_position(dc, (x, y));
    if out != 0 {
        copy_to_user(u64::from(out), &[old.0.to_le_bytes(), old.1.to_le_bytes()].concat()).ok()?;
    }
    Some(old)
}

/// LineTo (IntGdiLineTo) : le trait de la position courante
/// ([`current_position`] : celle que MoveToEx de `gdi32` a écrite dans les
/// attributs du DC) à `(x, y)` (coordonnées logiques), sans son dernier
/// pixel (IntEngLineTo), du stylo du DC ([`line_pen`]) par son mode de
/// mélange ([`draw_modes`]), où il peut peindre (`prgnRao`, comme
/// [`paint`]) ; la position devient `(x, y)`. `false` sans DC ou sans où
/// dessiner.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn line_to(dc: &Dc, x: i32, y: i32) -> bool {
    let pen = line_pen(dc);
    let state = dc.state();
    let (dx, dy) = logical_origin(&state, None);
    let position = current_position(&state);
    // Any coordinates the caller gives (see Bitmap::draw_line).
    let from = (position.0.saturating_add(dx), position.1.saturating_add(dy));
    let to = (x.saturating_add(dx), y.saturating_add(dy));
    let (rop2, _) = draw_modes(&state);
    let rao = state.rao();
    if rao.is_empty() {
        return false;
    }
    let parts: alloc::vec::Vec<Rect> = rao.rects().to_vec();
    let area = Rect::around([from, to], pen.width);
    let drew = state.draw_in(area, |surface| surface.draw_segment(from, to, &pen, rop2, &parts));
    drop(state);
    set_current_position(dc, (x, y));
    drew
}

/// ROP3 qui se sert d'une source (WIN32_ROP4_USES_SOURCE) : PatBlt n'en a
/// pas.
pub const fn uses_source(rop: u32) -> bool {
    let rop3 = (rop >> 16) & 0xFF;
    (rop3 & 0xCC) >> 2 != rop3 & 0x33
}

/// Le rectangle de IntPatBlt : (`x`, `y`) et des étendues signées (une
/// négative va vers la gauche ou le haut), à l'écran depuis `origin`.
pub fn pat_rect(x: i32, y: i32, width: i32, height: i32, origin: (i32, i32)) -> Rect {
    let (left, right) = if width >= 0 { (x, x.saturating_add(width)) } else { (x.saturating_add(width), x) };
    let (top, bottom) = if height >= 0 { (y, y.saturating_add(height)) } else { (y.saturating_add(height), y) };
    Rect::new(
        left.saturating_add(origin.0),
        top.saturating_add(origin.1),
        right.saturating_add(origin.0),
        bottom.saturating_add(origin.1),
    )
}

/// SetBrushOrgEx mis en lot (GdiBCSetBrushOrg) : l'origine des pinceaux à
/// motif de `dc` devient `origin` ; `gdi32` l'a déjà écrite dans ses
/// attributs.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn batched_brush_origin(dc: &Dc, origin: (i32, i32)) {
    dc.change(|state| state.brush_origin = origin);
}

/// NtGdiSetBrushOrg (GreSetBrushOrg), que SetBrushOrgEx appelle quand il ne
/// peut rien mettre en lot : l'origine des pinceaux à motif de `dc` devient
/// `origin`, dans ses attributs aussi ; rend l'ancienne, ou `None` sans
/// attributs qu'on puisse écrire.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn set_brush_origin(dc: &Dc, origin: (i32, i32)) -> Option<(i32, i32)> {
    let (_, attr) = dc.state().owner?;
    let bytes = [origin.0.to_le_bytes(), origin.1.to_le_bytes()].concat();
    copy_to_user(u64::from(attr) + offset_of!(DcAttr32, brush_origin) as u64, &bytes).ok()?;
    let mut old = (0, 0);
    dc.change(|state| old = core::mem::replace(&mut state.brush_origin, origin));
    Some(old)
}

/// Ce qu'un pinceau peint sur un DC ([`fill_of`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fill {
    /// Rien : un pinceau nul (BS_NULL).
    Nothing,
    /// Une couleur.
    Solid(ColorRef),
    /// Un motif monochrome, posé sur la surface du DC.
    Mono(MonoFill),
    /// Un motif en couleurs ou d'une autre taille, posé de même.
    Tile(TileFill),
}

impl Fill {
    /// PatBlt : `rect` de `surface` prend ce remplissage par le ROP3 `rop3`.
    pub fn apply(&self, surface: &mut Bitmap<'_>, rect: Rect, rop3: u8) {
        match self {
            Fill::Nothing => {}
            Fill::Solid(color) => surface.pat_blt(rect, *color, rop3),
            Fill::Mono(pattern) => surface.pat_blt_mono(rect, pattern, rop3),
            Fill::Tile(pattern) => surface.pat_blt_tile(rect, pattern, rop3),
        }
    }
}

/// Ce que `brush` peint sur le DC d'état `state`. Un motif monochrome
/// prend les couleurs du texte et du fond `colors` (un lot apporte celles
/// qu'avait le DC) ou, sans elles, celles des attributs du DC (noir sur
/// blanc, celles d'un nouveau DC, sans attributs) ; son coin tombe à
/// l'origine du DC plus celle de ses pinceaux (`brush_origin`, SetBrushOrgEx :
/// ptlFillOrigin de ReactOS).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn fill_of(state: &DcState, brush: &Brush, colors: Option<(u32, u32)>) -> Fill {
    if brush.null {
        return Fill::Nothing;
    }
    if brush.mono.is_none() && brush.tile.is_none() {
        return Fill::Solid(brush.color);
    }
    let (bx, by) = state.brush_origin;
    let origin = (state.origin.0.wrapping_add(bx), state.origin.1.wrapping_add(by));
    if let Some(tile) = brush.tile.as_ref().filter(|tile| !tile.monochrome) {
        return Fill::Tile(TileFill { size: tile.size, pixels: tile.pixels.clone(), colors: None, origin });
    }
    let word = |field: usize| {
        let (_, attr) = state.owner?;
        let mut bytes = [0u8; 4];
        copy_from_user(&mut bytes, u64::from(attr) + field as u64).ok()?;
        Some(u32::from_le_bytes(bytes))
    };
    let (text, background) = colors
        .or_else(|| {
            Some((word(offset_of!(DcAttr32, cr_foreground_clr))?, word(offset_of!(DcAttr32, cr_background_clr))?))
        })
        .unwrap_or((0, 0x00FF_FFFF));
    let (zero, one) = (ColorRef(text & 0x00FF_FFFF), ColorRef(background & 0x00FF_FFFF));
    match (&brush.mono, &brush.tile) {
        (Some(rows), _) => Fill::Mono(MonoFill { rows: *rows, zero, one, origin }),
        (None, Some(tile)) => {
            Fill::Tile(TileFill { size: tile.size, pixels: tile.pixels.clone(), colors: Some((zero, one)), origin })
        }
        (None, None) => Fill::Solid(brush.color),
    }
}

/// IntPatBlt : `rect` (sur la surface du DC d'état `state`), là où il peint,
/// prend `fill` ([`fill_of`]) par le ROP3 `rop`.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn paint(state: &DcState, rect: Rect, rop: u32, fill: &Fill) {
    let rop3 = (rop >> 16) as u8;
    let rao = state.rao();
    if *fill == Fill::Nothing {
        return;
    }
    state.draw_in(rao.bounds().intersect(&rect), |surface| {
        for part in rao.rects() {
            fill.apply(surface, part.intersect(&rect), rop3);
        }
    });
}

/// Un trait, de son premier point à son dernier (exclu).
pub type Segment = ((i32, i32), (i32, i32));

/// Les parties d'un Rectangle de (`left`, `top`) à (`right`, `bottom`)
/// (bords en tout ordre), comme IntRectangle en GM_COMPATIBLE : le
/// rectangle sans sa colonne de droite ni sa ligne du bas, que le pinceau
/// remplit, et les quatre traits de son contour, du coin en haut à gauche
/// dans le sens des aiguilles d'une montre (chacun sans son dernier pixel :
/// ensemble, le bord du rectangle entier, droite et bas compris).
pub fn rectangle_parts(left: i32, top: i32, right: i32, bottom: i32) -> (Rect, [Segment; 4]) {
    let (left, right) = (left.min(right), left.max(right));
    let (top, bottom) = (top.min(bottom), top.max(bottom));
    let (right, bottom) = (right.saturating_sub(1), bottom.saturating_sub(1));
    let outline = [
        ((left, top), (right, top)),
        ((right, top), (right, bottom)),
        ((right, bottom), (left, bottom)),
        ((left, bottom), (left, top)),
    ];
    (Rect::new(left, top, right, bottom), outline)
}

/// NtGdiRectangle (IntRectangle) : sur le DC `hdc`, le rectangle de
/// (`left`, `top`) à (`right`, `bottom`) (coordonnées logiques,
/// [`rectangle_parts`]) : il prend le pinceau du DC (PATCOPY), son contour
/// le stylo du DC ([`line_pen`]) par son mode de mélange ; un stylo nul ne
/// trace rien, et le rectangle rempli s'arrête alors avant sa droite et son
/// bas. `Err` : l'erreur de Win32.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn rectangle(hdc: u32, left: i32, top: i32, right: i32, bottom: i32) -> Result<bool, u32> {
    let dc = lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    let Some((_, attr)) = dc.state().owner else { return Ok(false) };
    let brush = fill_brush(&dc, attr, None, false).ok().flatten();
    let pen = line_pen(&dc);
    let state = dc.state();
    let (dx, dy) = logical_origin(&state, None);
    let moved = |(x, y): (i32, i32)| (x.saturating_add(dx), y.saturating_add(dy));
    let (inside, outline) = rectangle_parts(left, top, right, bottom);
    let (corner, far) = (moved((inside.left, inside.top)), moved((inside.right, inside.bottom)));
    if let Some(brush) = brush {
        let inside = Rect::new(corner.0, corner.1, far.0, far.1);
        paint(&state, inside, abi::gdi::rop::PATCOPY, &fill_of(&state, &brush, None));
    }
    if !pen.is_null() {
        let (rop2, _) = draw_modes(&state);
        let parts: alloc::vec::Vec<Rect> = state.rao().rects().to_vec();
        let area = Rect::around(outline.map(|(from, _)| moved(from)), pen.width);
        state.draw_in(area, |surface| {
            for (from, to) in outline {
                surface.draw_segment(moved(from), moved(to), &pen, rop2, &parts);
            }
        });
    }
    Ok(true)
}

/// Ce que NtGdiGetDCObject rend d'un DC dont les attributs ont pour pinceau
/// `hbrush`, pour stylo `hpen` et pour police `font`, et qui peint dans le
/// bitmap `bitmap` : l'objet du type `kind` (GDI_OBJECT_TYPE_*), la police
/// du système pour une police pas encore choisie, le bitmap par défaut pour
/// un DC de l'écran ; `None` pour un autre type (pas encore de palettes).
pub fn current_object(kind: u32, hbrush: u32, hpen: u32, font: u32, bitmap: Option<u32>) -> Option<u32> {
    use abi::gdi::object_type::{BITMAP, BRUSH, EXTPEN, FONT, PEN};
    match kind {
        BRUSH => Some(hbrush),
        PEN | EXTPEN => Some(hpen),
        FONT if font == 0 => Some(super::brush::stock_object(abi::gdi::stock::SYSTEM_FONT)),
        FONT => Some(font),
        BITMAP => Some(bitmap.unwrap_or_else(|| super::brush::stock_object(abi::gdi::stock::DEFAULT_BITMAP))),
        _ => None,
    }
}

/// NtGdiGetDCObject (GetCurrentObject) : l'objet du type `kind` choisi dans
/// le DC `hdc` ([`current_object`]), lu dans ses attributs chez son
/// propriétaire. `Err` : l'erreur de Win32.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn get_dc_object(hdc: u32, kind: u32) -> Result<u32, u32> {
    use abi::winerror::{ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER};
    let dc = lock(hdc).ok_or(ERROR_INVALID_HANDLE)?;
    let state = dc.state();
    let (_, attr) = state.owner.ok_or(ERROR_INVALID_HANDLE)?;
    let mut bytes = [0u8; offset_of!(DcAttr32, lfnt_new) + 4];
    copy_from_user(&mut bytes, u64::from(attr)).map_err(|_| ERROR_INVALID_HANDLE)?;
    let word = |at: usize| u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let bitmap = state.bitmap.as_ref().map(|selected| selected.handle);
    current_object(
        kind,
        word(offset_of!(DcAttr32, hbrush)),
        word(offset_of!(DcAttr32, hpen)),
        word(offset_of!(DcAttr32, lfnt_new)),
        bitmap,
    )
    .ok_or(ERROR_INVALID_PARAMETER)
}

/// NtGdiPatBlt : sur le DC `hdc`, le rectangle (`x`, `y`, `width`,
/// `height`) prend son pinceau par `rop`. `Err` : l'erreur de Win32.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn pat_blt(hdc: u32, x: i32, y: i32, width: i32, height: i32, rop: u32) -> Result<bool, u32> {
    if uses_source(rop) {
        return Ok(false);
    }
    let dc = lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    let Some((_, attr)) = dc.state().owner else { return Ok(false) };
    let Ok(Some(brush)) = fill_brush(&dc, attr, None, false) else { return Ok(false) };
    let state = dc.state();
    paint(&state, pat_rect(x, y, width, height, logical_origin(&state, None)), rop, &fill_of(&state, &brush, None));
    Ok(true)
}

/// Le remplissage d'IntPaintDesktop sans papier peint (avec un :
/// `crate::wallpaper::paint_dc`) : sur le DC `hdc`,
/// sa boîte de découpage ([`clip_box`]) prend le pinceau `brush` (celui de
/// la classe du bureau) par PATCOPY, comme NtGdiSelectBrush, NtGdiPatBlt
/// puis le pinceau d'avant rendu : celui que le DC a choisi ne change pas.
/// Comme ReactOS, le PatBlt part du coin de la boîte avec sa droite et son
/// bas pour largeur et hauteur ; la région de découpage le borne. FALSE
/// sans erreur pour un pinceau qui n'en est pas un. `Err` : l'erreur de
/// Win32 (`ERROR_INVALID_HANDLE` pour un DC qui n'est pas au processus).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn fill_with_brush(hdc: u32, brush: u32) -> Result<bool, u32> {
    let dc = lock(hdc).ok_or(abi::winerror::ERROR_INVALID_HANDLE)?;
    let Some(brush) = resolve_brush(brush) else { return Ok(false) };
    let state = dc.state();
    let (_, bounds) = clip_box(&state);
    let rect = pat_rect(bounds.left, bounds.top, bounds.right, bounds.bottom, logical_origin(&state, None));
    paint(&state, rect, abi::gdi::rop::PATCOPY, &fill_of(&state, &brush, None));
    Ok(true)
}

/// `region` (sur la surface du DC d'état `state`) prend le pinceau `brush`,
/// par PATCOPY, sans autre coupe : le bureau autour de son papier peint
/// (`crate::wallpaper`). Faux pour un pinceau qui n'en est pas un.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn fill_region(state: &DcState, region: Region, brush: u32) -> bool {
    let Some(brush) = resolve_brush(brush) else { return false };
    let fill = fill_of(state, &brush, None);
    let bounds = region.bounds();
    paint(&DcState { vis: region, clip: None, ..state.clone() }, bounds, abi::gdi::rop::PATCOPY, &fill);
    true
}

/// Un PatBlt mis en lot (GdiBCPatBlt, `call`) sur `dc`, avec le pinceau et
/// les couleurs du texte et du fond qu'il apporte (celles d'un motif
/// monochrome). Son origine est celle des attributs du DC quand le lot
/// part, pas le `ptlViewportOrg` du lot : le PatBlt de `gdi32` ne le
/// remplit pas (il reste ce qu'avait le TEB), mais il marque le DC
/// (DC_MODE_DIRTY) pour que SetViewportOrgEx et ses voisins vident le lot
/// avant de changer l'origine.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn batched_pat_blt(dc: &Dc, call: &abi::gdi::GdiBsPatBlt32) {
    let (x, y, width, height, rop) = (call.x, call.y, call.width, call.height, call.rop);
    if uses_source(rop) {
        return;
    }
    let Some((_, attr)) = dc.state().owner else { return };
    let Ok(Some(brush)) = fill_brush(dc, attr, Some(call.hbrush), true) else {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("win32k: a batched PatBlt without a brush or attributes dropped");
        }
        return;
    };
    let state = dc.state();
    let fill = fill_of(&state, &brush, Some((call.cr_foreground_clr, call.cr_background_clr)));
    paint(&state, pat_rect(x, y, width, height, logical_origin(&state, None)), rop, &fill);
}

/// GdiGetClipBox : le rectangle qui tient là où le DC peint (`prgnRao`),
/// en coordonnées logiques ([`logical_origin`]), et sa complexité
/// (NULLREGION, SIMPLEREGION : un seul rectangle, COMPLEXREGION).
pub fn clip_box(state: &DcState) -> (i32, Rect) {
    let rao = state.rao();
    if rao.is_empty() {
        return (rao.complexity(), Rect::default());
    }
    let bounds = rao.bounds();
    let (dx, dy) = logical_origin(state, None);
    (rao.complexity(), Rect::new(bounds.left - dx, bounds.top - dy, bounds.right - dx, bounds.bottom - dy))
}

/// La translation MM_TEXT des coordonnées logiques d'un DC vers ses
/// coordonnées de périphérique : l'origine de sa vue (`viewport`) moins
/// celle de sa fenêtre (`window`), comme les pose SetViewportOrgEx,
/// OffsetViewportOrgEx, SetWindowOrgEx (DrawState décale la vue pour
/// dessiner le libellé d'un bouton).
pub const fn translation(window: (i32, i32), viewport: (i32, i32)) -> (i32, i32) {
    (viewport.0.wrapping_sub(window.0), viewport.1.wrapping_sub(window.1))
}

/// Les origines de la fenêtre et de la vue du DC, lues dans ses attributs
/// chez son propriétaire ; `None` sans attributs ou s'ils sont illisibles.
fn attr_origins(state: &DcState) -> Option<((i32, i32), (i32, i32))> {
    let (_, attr) = state.owner?;
    let point = |field: usize| {
        let mut bytes = [0u8; 8];
        copy_from_user(&mut bytes, u64::from(attr) + field as u64).ok()?;
        let word = |at: usize| i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        Some((word(0), word(4)))
    };
    Some((point(offset_of!(DcAttr32, window_org))?, point(offset_of!(DcAttr32, viewport_org))?))
}

/// Où tombe, à l'écran, le point logique (0, 0) du DC : son origine plus la
/// translation du monde ([`DcState::world`]) et celle de ses attributs
/// ([`translation`]) ; un appel en lot apporte l'origine de la vue qu'il avait
/// (`viewport`). Pas encore les étendues (seul MM_TEXT, sans mise à l'échelle).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn logical_origin(state: &DcState, viewport: Option<(i32, i32)>) -> (i32, i32) {
    let (window, attr_viewport) = attr_origins(state).unwrap_or_default();
    let (dx, dy) = in_world(state.world, translation(window, viewport.unwrap_or(attr_viewport)));
    (state.origin.0.wrapping_add(dx), state.origin.1.wrapping_add(dy))
}

/// La translation des coordonnées logiques du DC vers ses coordonnées de
/// périphérique : celle du monde, puis celle de la page ([`page_offset`]).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn logical_offset(state: &DcState) -> (i32, i32) {
    in_world(state.world, page_offset(state))
}

/// La translation de la page du DC vers ses coordonnées de périphérique
/// ([`translation`] de ses attributs).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn page_offset(state: &DcState) -> (i32, i32) {
    let (window, viewport) = attr_origins(state).unwrap_or_default();
    translation(window, viewport)
}

/// `offset`, une translation en pixels, après celle du monde `world`, au pixel
/// le plus proche.
fn in_world(world: (f32, f32), offset: (i32, i32)) -> (i32, i32) {
    (offset.0.wrapping_add(nearest(world.0)), offset.1.wrapping_add(nearest(world.1)))
}

/// L'entier le plus proche de `value`, une moitié vers le haut (⌊value + ½⌋,
/// que `core` n'a pas).
fn nearest(value: f32) -> i32 {
    let whole = value as i32;
    match value - whole as f32 {
        rest if rest >= 0.5 => whole.saturating_add(1),
        rest if rest < -0.5 => whole.saturating_sub(1),
        _ => whole,
    }
}

/// NtGdiGetTransform : la matrice (`XFORM` : eM11, eM12, eM21, eM22, eDx,
/// eDy) de la transformation `spaces` (`abi::gdi::transform_space`) d'un DC
/// dont le monde est décalé de `world` ([`DcState::world`]) et la page de `page`
/// ([`page_offset`]) ; `None` pour une autre. Pas encore d'étendues.
pub fn transform(spaces: u32, world: (f32, f32), page: (i32, i32)) -> Option<[f32; 6]> {
    use abi::gdi::transform_space;
    let page = (page.0 as f32, page.1 as f32);
    let both = (world.0 + page.0, world.1 + page.1);
    let (dx, dy) = match spaces {
        transform_space::WORLD_TO_PAGE => world,
        transform_space::WORLD_TO_DEVICE => both,
        transform_space::PAGE_TO_DEVICE => page,
        // Not -0.0 for a DC without an offset.
        transform_space::DEVICE_TO_WORLD => (0.0 - both.0, 0.0 - both.1),
        _ => return None,
    };
    Some([1.0, 0.0, 0.0, 1.0, dx, dy])
}

/// Les translations du monde qu'un DC accepte : ce que tiennent les
/// coordonnées de périphérique de GDI (28 bits entiers, 4 de fraction).
const WORLD_LIMIT: f32 = 134_217_728.0;

/// GreModifyWorldTransform : la translation que le monde d'un DC, décalé de
/// `world`, prend quand `mode` (`abi::gdi::world_transform`) le change de la
/// matrice `xform` ; `None`, et il reste ce qu'il est, sans matrice (sauf
/// MWT_IDENTITY), pour un mode inconnu et pour ce qui n'est pas encore fait :
/// une échelle, une rotation, une translation démesurée. Refusées (journalisé
/// une fois), plutôt que de dessiner ailleurs que demandé.
///
/// Deux clients de Firefox s'en servent : `cairo` (3.6) pose l'identité avant
/// chaque texte, et ne dessine rien sans elle ; `Skia` (52) décale chaque glyphe
/// pour qu'il tombe dans son bitmap, et ne regarde pas s'il a été écouté.
///
/// # IRQL
/// Tout niveau.
pub fn modified_world(world: (f32, f32), mode: u32, xform: Option<&[f32; 6]>) -> Option<(f32, f32)> {
    use abi::gdi::world_transform::{IDENTITY, LEFT_MULTIPLY, RIGHT_MULTIPLY, SET};
    let from = match mode {
        IDENTITY => return Some((0.0, 0.0)),
        SET => (0.0, 0.0),
        // Translations alone: they add up in either order.
        LEFT_MULTIPLY | RIGHT_MULTIPLY => world,
        _ => return None,
    };
    let xform = xform?;
    let [scale @ .., dx, dy] = *xform;
    let to = (from.0 + dx, from.1 + dy);
    let held = |value: f32| (-WORLD_LIMIT..=WORLD_LIMIT).contains(&value);
    if scale == [1.0, 0.0, 0.0, 1.0] && held(to.0) && held(to.1) {
        return Some(to);
    }
    static REPORTED: AtomicBool = AtomicBool::new(false);
    if !REPORTED.swap(true, Ordering::Relaxed) {
        log::warn!("win32k: world transforms are translations alone so far: {xform:?} refused");
    }
    None
}

/// NtGdiRectVisible : une partie de `rect` (coordonnées logiques,
/// [`logical_origin`] ; ses bords dans n'importe quel ordre) tombe là où le
/// DC peint (`prgnRao`).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn rect_visible(state: &DcState, rect: Rect) -> bool {
    let (dx, dy) = logical_origin(state, None);
    let (left, right) = (rect.left.min(rect.right), rect.left.max(rect.right));
    let (top, bottom) = (rect.top.min(rect.bottom), rect.top.max(rect.bottom));
    let mut rao = state.rao();
    rao.intersect_rect(Rect::new(left + dx, top + dy, right + dx, bottom + dy));
    !rao.is_empty()
}

/// CLR_INVALID : GetPixel hors de là où le DC peint.
pub const CLR_INVALID: u32 = 0xFFFF_FFFF;

/// NtGdiGetPixel : la couleur du point logique (`x`, `y`) du DC
/// ([`logical_origin`]) sur sa surface (l'écran ou son bitmap), s'il tombe là
/// où le DC peint (`prgnRao`) ; [`CLR_INVALID`] sinon.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn get_pixel(state: &DcState, x: i32, y: i32) -> u32 {
    let Some((column, row)) = pixel_of(state, x, y) else { return CLR_INVALID };
    let mut color = CLR_INVALID;
    state.draw_in(Rect::around([(column as i32, row as i32)], 0), |surface| {
        if let Some(pixel) = surface.pixel(column, row) {
            color = surface.layout().color(pixel).0;
        }
    });
    color
}

/// NtGdiSetPixel : le point logique (`x`, `y`) du DC ([`logical_origin`])
/// prend la couleur `color` sur sa surface (l'écran ou son bitmap), s'il
/// tombe là où le DC peint (`prgnRao`) ; rend cette couleur (sans son octet
/// haut) — aussi quand le point tombe ailleurs, comme ReactOS, dont
/// IntPatBlt réussit sur un rectangle coupé —, ou [`CLR_INVALID`] pour un DC
/// sans surface (le bitmap par défaut d'un DC en mémoire).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le processus du DC.
pub fn set_pixel(state: &DcState, x: i32, y: i32, color: u32) -> u32 {
    let color = ColorRef(color & 0x00FF_FFFF);
    let target = pixel_of(state, x, y);
    let area = Rect::around(target.map(|(column, row)| (column as i32, row as i32)), 0);
    let drew = state.draw_in(area, |surface| {
        if let Some((column, row)) = target {
            let pixel = surface.layout().pixel(color);
            surface.mix_pixel(column, row, pixel, super::dib::PATCOPY);
        }
    });
    if drew {
        color.0
    } else {
        CLR_INVALID
    }
}

/// Le pixel de la surface du point logique (`x`, `y`) du DC, s'il tombe là
/// où le DC peint.
fn pixel_of(state: &DcState, x: i32, y: i32) -> Option<(u32, u32)> {
    let (dx, dy) = logical_origin(state, None);
    let (x, y) = (x.wrapping_add(dx), y.wrapping_add(dy));
    if !state.rao().contains(x, y) {
        return None;
    }
    Some((u32::try_from(x).ok()?, u32::try_from(y).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gdi::dib::ColorRef;
    use abi::gdi::{rop, NULLREGION};

    const RED: Brush = Brush::solid(ColorRef(0xFF));

    #[test]
    fn pat_blt_has_no_source() {
        assert!(!uses_source(rop::PATCOPY));
        assert!(!uses_source(rop::PATINVERT));
        assert!(!uses_source(rop::DSTINVERT));
        assert!(!uses_source(rop::BLACKNESS));
        assert!(!uses_source(rop::WHITENESS));
        assert!(uses_source(0x00CC_0020), "SRCCOPY");
        assert!(uses_source(0x0088_0C6A), "SRCAND");
    }

    #[test]
    fn the_pen_of_the_dc_has_its_color() {
        use crate::gdi::pen::{Pen, STOCK_PENS};
        const DC_PEN: u32 = 0x0010_0013;
        let stock_pen = STOCK_PENS.iter().find(|(index, _)| *index == stock::DC_PEN).unwrap().1;
        let red = Pen { color: ColorRef(0xFF), ..Pen::BLACK };
        // Its high byte is not a colour (PALETTERGB).
        assert_eq!(colored_pen(Some((DC_PEN, stock_pen)), DC_PEN, Some(0x0200_00FF)), red);
        assert_eq!(colored_pen(Some((DC_PEN, stock_pen)), DC_PEN, None), Pen::BLACK, "no attributes to read");
        assert_eq!(colored_pen(Some((0x0130_0042, red)), DC_PEN, Some(0xFF00)), red, "another pen keeps its own");
        assert_eq!(colored_pen(None, DC_PEN, Some(0xFF)), Pen::BLACK);
    }

    #[test]
    fn a_world_transform_moves_and_does_not_scale_yet() {
        use abi::gdi::world_transform::{IDENTITY, LEFT_MULTIPLY, RIGHT_MULTIPLY, SET};
        let moved = [1.0, 0.0, 0.0, 1.0, 2.0, 11.0];
        let world = (5.0, -1.5);
        assert_eq!(modified_world(world, SET, Some(&moved)), Some((2.0, 11.0)));
        for mode in [LEFT_MULTIPLY, RIGHT_MULTIPLY] {
            assert_eq!(modified_world(world, mode, Some(&moved)), Some((7.0, 9.5)), "{mode}");
        }
        for mode in [LEFT_MULTIPLY, RIGHT_MULTIPLY, SET] {
            assert_eq!(modified_world(world, mode, None), None, "{mode}: no matrix");
            let refused = [
                [2.0, 0.0, 0.0, 2.0, 0.0, 0.0],
                [1.0, 0.0, 0.0, -1.0, 0.0, 0.0],
                [0.0, 1.0, -1.0, 0.0, 0.0, 0.0],
                [1.0, 0.0, 0.0, 1.0, f32::NAN, 0.0],
                [1.0, 0.0, 0.0, 1.0, 0.0, f32::INFINITY],
                [1.0, 0.0, 0.0, 1.0, 3.0e8, 0.0],
                [f32::NAN; 6],
            ];
            for xform in refused {
                assert_eq!(modified_world(world, mode, Some(&xform)), None, "{mode}, {xform:?}");
            }
        }
        // MWT_IDENTITY does not look at the matrix.
        assert_eq!(modified_world(world, IDENTITY, None), Some((0.0, 0.0)));
        assert_eq!(modified_world(world, IDENTITY, Some(&[2.0; 6])), Some((0.0, 0.0)));
        assert_eq!(modified_world(world, 0, Some(&moved)), None);
        assert_eq!(modified_world(world, 5, Some(&moved)), None);
    }

    #[test]
    fn the_world_moves_where_a_dc_draws() {
        // Without an owner, a DC has no attributes: its page is its device.
        let state = DcState { origin: (100, 50), world: (2.0, 11.0), ..DcState::default() };
        assert_eq!(logical_offset(&state), (2, 11));
        assert_eq!(logical_origin(&state, None), (102, 61));
        assert_eq!(logical_origin(&state, Some((10, 20))), (112, 81), "with the viewport of a batched call");
        assert_eq!(page_offset(&state), (0, 0));
    }

    #[test]
    fn a_world_moves_by_whole_pixels() {
        let values = [(0.0, 0), (0.49, 0), (0.5, 1), (2.75, 3), (-0.5, 0), (-0.51, -1), (-3.0, -3), (-3.25, -3)];
        for (value, pixels) in values {
            assert_eq!(nearest(value), pixels, "{value}");
        }
        assert_eq!(nearest(WORLD_LIMIT), 1 << 27);
        assert_eq!(nearest(-WORLD_LIMIT), -(1 << 27));
    }

    #[test]
    fn the_transforms_compose_the_world_and_the_page() {
        use abi::gdi::transform_space;
        let at = |spaces| transform(spaces, (0.5, 11.0), (-3, 7)).map(|[.., dx, dy]| (dx, dy));
        assert_eq!(at(transform_space::WORLD_TO_PAGE), Some((0.5, 11.0)));
        assert_eq!(at(transform_space::PAGE_TO_DEVICE), Some((-3.0, 7.0)));
        assert_eq!(at(transform_space::WORLD_TO_DEVICE), Some((-2.5, 18.0)));
        assert_eq!(at(transform_space::DEVICE_TO_WORLD), Some((2.5, -18.0)));
        assert_eq!(at(0x302), None);
        let still = transform(transform_space::DEVICE_TO_WORLD, (0.0, 0.0), (0, 0)).unwrap();
        assert_eq!(still.map(f32::to_bits), [1.0f32, 0.0, 0.0, 1.0, 0.0, 0.0].map(f32::to_bits), "no -0.0");
    }

    #[test]
    fn negative_extents_go_left_and_up_from_the_origin() {
        assert_eq!(pat_rect(10, 20, 30, 40, (100, 200)), Rect::new(110, 220, 140, 260));
        assert_eq!(pat_rect(10, 20, -5, -8, (100, 200)), Rect::new(105, 212, 110, 220));
        assert_eq!(pat_rect(i32::MAX, 0, 10, 1, (0, 0)).right, i32::MAX, "no overflow");
    }

    #[test]
    fn a_selected_brush_becomes_the_dc_s_brush() {
        let white = Some((0x0090_000A, STOCK_BRUSHES[0].clone()));
        let resolve = |handle| (handle == 0x0090_0020).then_some(RED);
        let (fill, kept, dirty) = updated_fill(white.clone(), 0x0090_0020, DC_BRUSH_DIRTY | 0x80, resolve);
        assert_eq!((fill, kept, dirty), (Some((0x0090_0020, RED)), 0x0090_0020, 0x80));
    }

    #[test]
    fn a_brush_handle_without_a_brush_keeps_the_old_one() {
        let white = Some((0x0090_000A, STOCK_BRUSHES[0].clone()));
        let (fill, kept, dirty) = updated_fill(white.clone(), 0x1234, DC_BRUSH_DIRTY | DIRTY_FILL, |_| None);
        assert_eq!((fill, kept, dirty), (white, 0x0090_000A, 0), "the attributes take the old handle back");
        let (fill, kept, _) = updated_fill(None, 0x1234, DIRTY_FILL, |_| None);
        assert_eq!((fill, kept), (None, 0x1234));
    }

    #[test]
    fn the_same_brush_is_not_looked_up_again() {
        let white = Some((0x0090_000A, STOCK_BRUSHES[0].clone()));
        let (fill, kept, dirty) = updated_fill(white.clone(), 0x0090_000A, DIRTY_FILL, |_| panic!("not looked up"));
        assert_eq!((fill, kept, dirty), (white, 0x0090_000A, 0));
    }

    #[test]
    fn the_clip_box_bounds_the_visible_region_from_the_origin() {
        let mut state = DcState { origin: (100, 50), ..DcState::default() };
        assert_eq!(clip_box(&state), (NULLREGION, Rect::default()));
        state.vis = Region::from_rect(Rect::new(110, 60, 210, 160));
        assert_eq!(clip_box(&state), (SIMPLEREGION, Rect::new(10, 10, 110, 110)));
        state.vis.subtract_rect(Rect::new(150, 0, 300, 100));
        assert_eq!(clip_box(&state), (COMPLEXREGION, Rect::new(10, 10, 110, 110)), "an L");
        // Three pieces left of a hole: one rectangle, as ReactOS's banded
        // region would have it.
        let mut pieces = Region::from_rect(Rect::new(100, 50, 110, 60));
        pieces.subtract_rect(Rect::new(103, 53, 106, 56));
        pieces.intersect_rect(Rect::new(100, 50, 103, 60));
        assert_eq!(pieces.rects().len(), 3);
        state.vis = pieces;
        assert_eq!(clip_box(&state), (SIMPLEREGION, Rect::new(0, 0, 3, 10)), "pieces that fill their bounds");
    }

    #[test]
    fn logical_coordinates_move_with_the_viewport_and_against_the_window() {
        assert_eq!(translation((0, 0), (0, 0)), (0, 0), "a new DC");
        assert_eq!(translation((0, 0), (12, 4)), (12, 4), "DrawState: OffsetViewportOrgEx");
        assert_eq!(translation((10, 20), (0, 0)), (-10, -20), "SetWindowOrgEx");
        assert_eq!(translation((10, 20), (12, 4)), (2, -16));
    }

    #[test]
    fn each_transform_is_the_translation_of_its_spaces() {
        let offset = translation((10, 20), (12, 4));
        assert_eq!(transform(0x203, (0.0, 0.0), offset), Some([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]), "world to page");
        assert_eq!(transform(0x204, (0.0, 0.0), offset), Some([1.0, 0.0, 0.0, 1.0, 2.0, -16.0]), "world to device");
        assert_eq!(transform(0x304, (0.0, 0.0), offset), Some([1.0, 0.0, 0.0, 1.0, 2.0, -16.0]), "page to device");
        assert_eq!(transform(0x402, (0.0, 0.0), offset), Some([1.0, 0.0, 0.0, 1.0, -2.0, 16.0]), "device to world");
        assert_eq!(transform(0x302, (0.0, 0.0), offset), None);
    }

    #[test]
    fn a_rectangle_is_filled_short_of_its_right_and_bottom_and_outlined_all_round() {
        let (inside, outline) = rectangle_parts(10, 20, 40, 30);
        assert_eq!(inside, Rect::new(10, 20, 39, 29), "without the right column and the bottom row");
        assert_eq!(rectangle_parts(40, 30, 10, 20), (inside, outline), "corners in any order");
        // The outline, each line without its last pixel: the border of the
        // whole rectangle, each pixel once (R2_NOT twice would undo it).
        let mut pixels = alloc::vec![0u32; 64 * 40];
        {
            let mut surface = Bitmap::new(&mut pixels, 64, 40, 64, super::super::dib::PixelLayout::Bgrx).unwrap();
            surface.fill_rect(inside, ColorRef(0xFF));
            let pen = super::super::pen::Pen::BLACK;
            for (from, to) in outline {
                surface.draw_segment(from, to, &pen, abi::gdi::R2_NOT, &[Rect::new(0, 0, 64, 40)]);
            }
        }
        let at = |x: usize, y: usize| pixels[y * 64 + x];
        let (red, inverted_red, inverted_black) = (0x00FF_0000, 0x0000_FFFF, 0x00FF_FFFF);
        assert_eq!((at(10, 20), at(38, 20), at(10, 28)), (inverted_red, inverted_red, inverted_red), "top, left");
        assert_eq!(
            (at(39, 20), at(39, 29), at(10, 29)),
            (inverted_black, inverted_black, inverted_black),
            "right, bottom"
        );
        assert_eq!((at(11, 21), at(38, 28)), (red, red), "the inside");
        assert_eq!((at(40, 25), at(25, 30), at(9, 25)), (0, 0, 0), "nothing outside");
    }

    #[test]
    fn the_current_objects_of_a_dc() {
        use abi::gdi::object_type::{BITMAP, BRUSH, FONT, PALETTE, PEN};
        assert_eq!(current_object(BRUSH, 0x10, 0x20, 0x30, None), Some(0x10));
        assert_eq!(current_object(PEN, 0x10, 0x20, 0x30, None), Some(0x20));
        assert_eq!(current_object(FONT, 0x10, 0x20, 0x30, None), Some(0x30));
        assert_eq!(current_object(BITMAP, 0x10, 0x20, 0x30, Some(0x40)), Some(0x40));
        assert_eq!(current_object(PALETTE, 0x10, 0x20, 0x30, None), None, "no palettes yet");
    }

    #[test]
    fn a_rect_is_visible_where_it_meets_the_visible_region() {
        let state =
            DcState { origin: (100, 50), vis: Region::from_rect(Rect::new(110, 60, 210, 160)), ..DcState::default() };
        assert!(rect_visible(&state, Rect::new(0, 0, 20, 20)), "(10, 10)-(20, 20) of it");
        assert!(!rect_visible(&state, Rect::new(0, 0, 10, 10)), "left of and above it");
        assert!(!rect_visible(&state, Rect::new(110, 0, 200, 300)), "right of it");
        assert!(rect_visible(&state, Rect::new(50, 50, 20, 20)), "edges in any order");
        assert!(!rect_visible(&DcState::default(), Rect::new(0, 0, 100, 100)), "nothing visible");
    }

    /// A DC at (100, 50) that sees (110, 60)-(210, 160).
    #[test]
    fn get_pixel_reads_only_where_the_dc_paints() {
        let state =
            DcState { origin: (100, 50), vis: Region::from_rect(Rect::new(110, 60, 210, 160)), ..DcState::default() };
        assert_eq!(pixel_of(&state, 10, 10), Some((110, 60)), "from the origin");
        assert_eq!(pixel_of(&state, 109, 109), Some((209, 159)));
        assert_eq!(pixel_of(&state, 5, 5), None, "105, 55 is above and left of the visible region");
        assert_eq!(pixel_of(&state, 110, 50), None, "210, 100: the right edge is outside");
        assert_eq!(pixel_of(&DcState::default(), 0, 0), None, "nothing visible");
        let clipped = DcState { clip: Some(Region::from_rect(Rect::new(50, 50, 60, 60))), ..state };
        assert_eq!(pixel_of(&clipped, 10, 10), None, "cut by the clip region");
        assert_eq!(pixel_of(&clipped, 55, 55), Some((155, 105)));
        assert_eq!(get_pixel(&clipped, 10, 10), CLR_INVALID);
    }

    fn seeing() -> DcState {
        DcState { origin: (100, 50), vis: Region::from_rect(Rect::new(110, 60, 210, 160)), ..DcState::default() }
    }

    #[test]
    fn a_clip_region_cuts_where_the_dc_paints_from_its_origin() {
        let mut state = seeing();
        assert_eq!(state.rao(), state.vis, "no clip region");
        let clip = Region::from_rect(Rect::new(0, 0, 50, 200));
        assert_eq!(select_clip(&mut state, Some(&clip), rgn::COPY), SIMPLEREGION);
        assert_eq!(state.rao().rects(), [Rect::new(110, 60, 150, 160)]);
        assert_eq!(clip_box(&state), (SIMPLEREGION, Rect::new(10, 10, 50, 110)));
        assert_eq!(state.clip.as_ref(), Some(&clip), "kept from the origin");
        let outside = Region::from_rect(Rect::new(500, 500, 600, 600));
        assert_eq!(select_clip(&mut state, Some(&outside), rgn::COPY), NULLREGION);
        assert_eq!(clip_box(&state), (NULLREGION, Rect::default()));
        assert_eq!(select_clip(&mut state, None, rgn::COPY), SIMPLEREGION, "the visible region's");
        assert_eq!(state.clip, None);
    }

    #[test]
    fn modes_combine_with_the_clip_region_or_the_visible_bounds() {
        let mut state = seeing();
        let left = Region::from_rect(Rect::new(0, 0, 50, 200));
        assert_eq!(select_clip(&mut state, Some(&left), rgn::AND), SIMPLEREGION, "AND without a clip: a copy");
        assert_eq!(state.clip.as_ref(), Some(&left));
        let top = Region::from_rect(Rect::new(0, 0, 200, 30));
        assert_eq!(select_clip(&mut state, Some(&top), rgn::AND), SIMPLEREGION);
        assert_eq!(state.clip.as_ref().map(Region::rects), Some(&[Rect::new(0, 0, 50, 30)][..]));
        let strip = Region::from_rect(Rect::new(0, 0, 200, 20));
        assert_eq!(select_clip(&mut state, Some(&strip), rgn::OR), COMPLEXREGION, "an L");
        state.clip = None;
        assert_eq!(select_clip(&mut state, Some(&top), rgn::DIFF), SIMPLEREGION);
        assert_eq!(
            state.clip.as_ref().map(Region::bounds),
            Some(Rect::new(10, 30, 110, 110)),
            "from the visible bounds"
        );
        assert_eq!(select_clip(&mut state, None, rgn::AND), ERROR, "no region to combine");
        assert_eq!(select_clip(&mut state, Some(&top), 9), ERROR);
    }

    #[test]
    fn a_clip_region_of_too_many_rectangles_leaves_the_one_before() {
        let mut state = seeing();
        let rows = Region::from_disjoint((0..300).map(|i| Rect::new(0, 2 * i, 600, 2 * i + 1))).unwrap();
        let columns = Region::from_disjoint((0..300).map(|i| Rect::new(2 * i, 0, 2 * i + 1, 600))).unwrap();
        // Not by RGN_COPY, which asks Mm for more than a page: there is none here.
        state.clip = Some(columns.clone());
        for mode in [rgn::AND, rgn::OR, rgn::XOR, rgn::DIFF] {
            assert_eq!(select_clip(&mut state, Some(&rows), mode), ERROR, "mode {mode}");
            assert_eq!(state.clip.as_ref(), Some(&columns));
        }
    }

    /// The cases measured on Windows 11 with a memory DC of 100 x 50.
    #[test]
    fn an_excluded_rectangle_leaves_the_clip_region() {
        let excluded = |rect: Rect| {
            let vis = Region::from_rect(Rect::new(0, 0, 100, 50));
            let mut state = DcState { vis, ..DcState::default() };
            let complexity = exclude_clip_rect(&mut state, rect);
            (complexity, clip_box(&state))
        };
        let all = Rect::new(0, 0, 100, 50);
        assert_eq!(excluded(Rect::new(10, 10, 20, 20)), (COMPLEXREGION, (COMPLEXREGION, all)), "a hole");
        assert_eq!(excluded(all), (NULLREGION, (NULLREGION, Rect::default())));
        let right = (SIMPLEREGION, Rect::new(50, 0, 100, 50));
        assert_eq!(excluded(Rect::new(0, 0, 50, 50)), (COMPLEXREGION, right), "never SIMPLEREGION");
        assert_eq!(excluded(Rect::new(50, 50, 0, 0)), (COMPLEXREGION, right), "the corners in any order");
        assert_eq!(excluded(Rect::new(200, 200, 300, 300)), (COMPLEXREGION, (SIMPLEREGION, all)), "away");
        // The very rectangle of the clip region: nothing is left.
        let mut state = seeing();
        select_clip(&mut state, Some(&Region::from_rect(Rect::new(20, 20, 40, 40))), rgn::COPY);
        assert_eq!(exclude_clip_rect(&mut state, Rect::new(20, 20, 40, 40)), NULLREGION);
    }

    #[test]
    fn a_batched_clip_rectangle_already_there_changes_nothing() {
        let mut state = seeing();
        assert_eq!(select_clip_rect(&mut state, Some(Rect::new(50, 200, 0, 0)), rgn::COPY), SIMPLEREGION);
        assert_eq!(state.clip.as_ref().map(Region::rects), Some(&[Rect::new(0, 0, 50, 200)][..]), "corners in order");
        state.vis.subtract_rect(Rect::new(110, 60, 120, 70));
        assert_eq!(select_clip_rect(&mut state, Some(Rect::new(0, 0, 50, 200)), rgn::COPY), COMPLEXREGION);
        assert_eq!(select_clip_rect(&mut state, None, rgn::COPY), COMPLEXREGION);
        assert_eq!(state.clip, None);
        assert_eq!(select_clip_rect(&mut state, None, rgn::OR), ERROR);
    }

    #[test]
    fn the_attributes_say_the_visible_region_from_the_origin() {
        let attr = seeing().vis_rect_region();
        assert_eq!((attr.attr_flags, attr.complexity), (ATTR_RGN_VALID, SIMPLEREGION as u32));
        assert_eq!(attr.rect, Rect32 { left: 10, top: 10, right: 110, bottom: 110 });
        let nothing = DcState { origin: (100, 50), ..DcState::default() }.vis_rect_region();
        assert_eq!((nothing.complexity, nothing.rect), (NULLREGION as u32, Rect32::default()));
    }

    #[test]
    fn an_unknown_mode_is_refused_before_the_dc() {
        assert_eq!(ext_select_clip_rgn(0x1234, None, 0), Err(abi::winerror::ERROR_INVALID_PARAMETER));
        assert_eq!(ext_select_clip_rgn(0x1234, None, 6), Err(abi::winerror::ERROR_INVALID_PARAMETER));
    }

    #[test]
    fn a_pool_hands_out_a_block_from_its_start() {
        let mut pool = AttrPool::default();
        assert_eq!(pool.take(), None);
        pool.add_block(0x0040_0000, AttrKind::Dc.size());
        assert_eq!(pool.take(), Some(0x0040_0000));
        assert_eq!(pool.take(), Some(0x0040_01D0));
        pool.give_back(0x0040_0000);
        assert_eq!(pool.take(), Some(0x0040_0000));
        let mut count = 2;
        while pool.take().is_some() {
            count += 1;
        }
        assert_eq!(count, 0x1_0000 / 0x1D0, "141 places in a block");
    }

    #[test]
    fn region_attributes_take_less_room() {
        let mut pool = AttrPool::default();
        pool.add_block(0x0050_0000, AttrKind::Region.size());
        assert_eq!((pool.take(), pool.take()), (Some(0x0050_0000), Some(0x0050_0018)));
        let mut count = 2;
        while pool.take().is_some() {
            count += 1;
        }
        assert_eq!(count, 0x1_0000 / 0x18, "2730 places in a block");
    }

    #[test]
    fn a_saved_state_comes_back_and_drops_the_later_saves() {
        let dc = Dc::default();
        dc.change(|state| {
            state.clip = Some(Region::from_rect(Rect::new(0, 0, 40, 40)));
            state.position = (3, 4);
            state.world = (2.0, 11.0);
        });
        // The first pose: its identifier is 1. The state drawn after it
        // changes, and the restore puts it back.
        assert_eq!(dc.save_state(), 1);
        dc.change(|state| {
            state.clip = Some(Region::from_rect(Rect::new(5, 5, 30, 30)));
            state.position = (9, 9);
            state.world = (0.0, 0.0);
        });
        assert!(dc.restore_state(0, -1), "the last pose restores");
        let state = dc.state();
        assert_eq!(
            state.clip.map(|clip| clip.bounds()),
            Some(Rect::new(0, 0, 40, 40)),
            "the clipping of the save came back"
        );
        assert_eq!(state.position, (3, 4), "the position too");
        assert_eq!(state.world, (2.0, 11.0), "and the world");

        // Two poses, a restore to the first: the second is dropped with it.
        dc.change(|state| state.position = (1, 1));
        assert_eq!(dc.save_state(), 1);
        dc.change(|state| state.position = (2, 2));
        assert_eq!(dc.save_state(), 2);
        dc.change(|state| state.position = (5, 5));
        assert!(dc.restore_state(0, 1), "the first pose restores");
        assert_eq!(dc.state().position, (1, 1), "the state of the first pose");
        assert!(!dc.restore_state(0, 2), "the second pose is gone from the stack");

        // The negative levels, from the top of the stack.
        dc.change(|state| state.position = (7, 7));
        assert_eq!(dc.save_state(), 1);
        dc.change(|state| state.position = (8, 8));
        assert_eq!(dc.save_state(), 2);
        assert!(dc.restore_state(0, -2), "the second pose from the top");
        assert_eq!(dc.state().position, (7, 7), "two poses dropped: the first pose's state");
        assert!(!dc.restore_state(0, -1), "nothing left on the stack");

        // The visible region never comes back with the state: the window
        // owns it.
        assert_eq!(dc.save_state(), 1);
        dc.change(|state| {
            state.vis = Region::from_rect(Rect::new(0, 0, 5, 5));
            state.clip = Some(Region::from_rect(Rect::new(1, 1, 9, 9)));
        });
        assert!(dc.restore_state(0, 1), "back to the first pose");
        assert_eq!(
            dc.state().vis,
            Region::from_rect(Rect::new(0, 0, 5, 5)),
            "the visible region kept: the window owns it"
        );
        assert_eq!(
            dc.state().clip.map(|clip| clip.bounds()),
            Some(Rect::new(0, 0, 40, 40)),
            "the clipping of the first pose came back"
        );
    }
}
