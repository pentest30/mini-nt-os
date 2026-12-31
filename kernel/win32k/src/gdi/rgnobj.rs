//! Les régions de GDI (`region.c` de ReactOS, comme spécification) : un
//! objet de la table des handles ([`super::handles`]) qui tient une
//! [`Region`], au processus qui l'a créée (NtGdiCreateRectRgn), avec ses
//! attributs (`RGN_ATTR`) dans la mémoire de ce processus. `gdi32` y lit la
//! complexité de la région et le rectangle qui la tient (GetRgnBox), et y
//! change lui-même une région vide ou rectangulaire (SetRectRgn,
//! CombineRgn) en la marquant `ATTR_RGN_DIRTY`. Le noyau reprend ces
//! attributs avant de se servir de la région (REGION_vSyncRegion :
//! [`synced`]), puis les réécrit (REGION_UnlockRgn : [`attributes`]).
//!
//! Deux threads d'un processus qui changent ensemble la même région n'ont
//! pas de verrou entre la lecture de ses attributs et leur écriture (ReactOS
//! verrouille l'objet) : l'un des changements peut se perdre, sans danger
//! pour le noyau.
//!
//! Une région de polygones vient de `super::shape` (CreatePolyPolygonRgn), une
//! région quelconque de ses rectangles ([`from_data`], ExtCreateRegion).
//!
//! Le noyau publie la région d'une fenêtre ([`publish`], [`crate::winrgn`]) :
//! un objet public, sans attributs, que chaque processus lit par son handle
//! et qu'aucun ne change ([`lock_own`]) ni ne supprime.
//!
//! Pas encore : les autres formes (CreateEllipticRgn, CreateRoundRectRgn),
//! EqualRgn, PtInRegion, RectInRegion, les régions d'un
//! processus rendues à sa fin.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{size_of, size_of_val};
use core::sync::atomic::{AtomicBool, Ordering};

use abi::gdi::{
    objt, RgnAttr32, RgnDataHeader32, ATTR_RGN_DIRTY, ATTR_RGN_VALID, ERROR, LO_REGION_TYPE, NULLREGION,
    RDH_RECTANGLES, SIMPLEREGION,
};
use abi::ntstatus::{NtStatus, STATUS_NO_MEMORY};
use abi::user::Rect32;
use hal::sync::KSpinLock;
use ke::usermem::{copy_from_user, copy_to_user};

use super::dc::{allocate_attr, current_pid, free_attr, AttrKind};
use super::dib::Rect;
use super::handles::{self, Object};
use super::region::Region;
use super::tiles;

/// Mm a de quoi garder `region`, une de plus : un programme en fait autant
/// qu'il veut, de 1 Mio chacune (`super::region::MAX_RECTS`), dans le pool du
/// noyau.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn room_for(region: &Region) -> bool {
    tiles::room_to_keep(size_of_val(region.rects()) as u64)
}

/// Une région de GDI.
pub struct RegionObject {
    region: KSpinLock<Region>,
    /// L'adresse de ses attributs chez son propriétaire ; 0 pour une région
    /// du noyau ([`publish`]), qui n'en a pas.
    attr: u32,
}

/// REGION_vSyncRegion : `region` telle que la disent ses attributs `attr`
/// quand `gdi32` les a changés (vide, ou un rectangle) ; des attributs qui
/// disent une région complexe sont ignorés (journalisé une fois).
pub fn synced(region: Region, attr: &RgnAttr32) -> Region {
    if attr.attr_flags & ATTR_RGN_DIRTY == 0 {
        return region;
    }
    let rect = attr.rect;
    match attr.complexity as i32 {
        NULLREGION => Region::default(),
        SIMPLEREGION => Region::from_corners(rect.left, rect.top, rect.right, rect.bottom),
        _ => {
            static REPORTED: AtomicBool = AtomicBool::new(false);
            if !REPORTED.swap(true, Ordering::Relaxed) {
                log::warn!("win32k: region attributes changed to a complex region: ignored");
            }
            region
        }
    }
}

/// REGION_UnlockRgn : les attributs de `region`, à partir des drapeaux
/// `flags` qu'ils avaient : sa complexité, le rectangle qui la tient,
/// `ATTR_RGN_VALID` (et plus `ATTR_RGN_DIRTY`).
pub fn attributes(region: &Region, flags: u32) -> RgnAttr32 {
    let bounds = region.bounds();
    RgnAttr32 {
        attr_flags: flags & !(ATTR_RGN_DIRTY | ATTR_RGN_VALID) | ATTR_RGN_VALID,
        complexity: region.complexity() as u32,
        rect: Rect32 { left: bounds.left, top: bounds.top, right: bounds.right, bottom: bounds.bottom },
    }
}

/// Le RGNDATA de `region` (NtGdiGetRegionData) : son en-tête, puis ses
/// rectangles en bandes ([`Region::bands`]) ; `None` quand elles sont trop,
/// plus qu'ExtCreateRegion n'en prend.
pub fn data(region: &Region) -> Option<Vec<u8>> {
    let (rects, bounds) = (region.bands()?, region.bounds());
    let region_size = rects.len() * size_of::<Rect32>();
    let header = RgnDataHeader32 {
        size: size_of::<RgnDataHeader32>() as u32,
        kind: RDH_RECTANGLES,
        count: rects.len() as u32,
        region_size: region_size as u32,
        bounds: Rect32 { left: bounds.left, top: bounds.top, right: bounds.right, bottom: bounds.bottom },
    };
    let mut bytes = Vec::with_capacity(size_of::<RgnDataHeader32>() + region_size);
    for word in [header.size, header.kind, header.count, header.region_size] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    for rect in core::iter::once(&bounds).chain(&rects) {
        for side in [rect.left, rect.top, rect.right, rect.bottom] {
            bytes.extend_from_slice(&side.to_le_bytes());
        }
    }
    Some(bytes)
}

impl RegionObject {
    /// Elle est à un processus, qui peut la changer, et non au noyau.
    fn is_a_process_s(&self) -> bool {
        self.attr != 0
    }

    /// Ses attributs, chez le processus courant.
    fn read_attr(&self) -> Option<RgnAttr32> {
        let mut bytes = [0u8; size_of::<RgnAttr32>()];
        copy_from_user(&mut bytes, u64::from(self.attr)).ok()?;
        RgnAttr32::from_bytes(&bytes)
    }

    /// REGION_LockRgn, `change`, REGION_UnlockRgn : la région, avec ce que
    /// `gdi32` a changé dans ses attributs, passe par `change`, puis ses
    /// attributs sont réécrits.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, dans le processus propriétaire, sans rien tenir.
    pub fn update<R>(&self, change: impl FnOnce(&mut Region) -> R) -> R {
        let mut region = self.region.lock().clone();
        if !self.is_a_process_s() {
            // The kernel's own: read, never changed ([`lock_own`]).
            return change(&mut region);
        }
        let attr = self.read_attr();
        if let Some(attr) = &attr {
            region = synced(region, attr);
        }
        let result = change(&mut region);
        let written = attributes(&region, attr.map_or(0, |attr| attr.attr_flags));
        *self.region.lock() = region;
        let _ = copy_to_user(u64::from(self.attr), written.as_bytes());
        result
    }

    /// La région, avec ce que `gdi32` a changé dans ses attributs.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, dans le processus propriétaire, sans rien tenir.
    pub fn get(&self) -> Region {
        self.update(|region| region.clone())
    }

    /// La région devient `region` ; faux, et elle reste ce qu'elle était,
    /// quand la mémoire manque pour elle ([`room_for`]).
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, dans le processus propriétaire, sans rien tenir.
    #[must_use]
    pub fn set(&self, region: Region) -> bool {
        let room = room_for(&region);
        if room {
            self.update(|current| *current = region);
        }
        room
    }
}

/// NtGdiCreateRectRgn : une région du rectangle de ces coins, au processus
/// courant, avec ses attributs chez lui ; rend son handle.
///
/// # Errors
/// Ceux de l'allocation des attributs, de leur écriture, de la table.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn create_rect(x1: i32, y1: i32, x2: i32, y2: i32) -> Result<u32, NtStatus> {
    create(Region::from_corners(x1, y1, x2, y2))
}

/// REGION_AllocUserRgnWithHandle : la région `region`, au processus
/// courant, avec ses attributs chez lui ; rend son handle.
///
/// # Errors
/// `STATUS_NO_MEMORY` quand la mémoire manque pour elle ([`room_for`]) ; ceux
/// de l'allocation des attributs, de leur écriture, de la table.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn create(region: Region) -> Result<u32, NtStatus> {
    if !room_for(&region) {
        return Err(STATUS_NO_MEMORY);
    }
    let (pid, attr) = allocate_attr(AttrKind::Region)?;
    let written = attributes(&region, 0);
    let object = Object::Region(Arc::new(RegionObject { region: KSpinLock::new(region), attr }));
    let created = copy_to_user(u64::from(attr), written.as_bytes())
        .and_then(|()| handles::insert_with_user_data(object, LO_REGION_TYPE, objt::RGN, pid, attr));
    if created.is_err() {
        free_attr(AttrKind::Region, attr);
    }
    created
}

/// MIN_COORD et MAX_COORD : les bornes des coordonnées d'une région.
const MIN_COORD: i32 = i32::MIN / 16;
const MAX_COORD: i32 = i32::MAX / 16;

/// REGION_bOffsetRgn, puis REGION_Complexity : `region` se déplace de `dx`,
/// `dy` ; rend sa complexité, ou ERROR, sans rien changer, si elle sortait des
/// coordonnées ([`MIN_COORD`], [`MAX_COORD`]). Une région vide le reste.
pub fn offset(region: &mut Region, dx: i32, dy: i32) -> i32 {
    let bounds = region.bounds();
    let fits = |low: i32, high: i32, by: i32| {
        let coordinates = MIN_COORD..=MAX_COORD;
        coordinates.contains(&by)
            && coordinates.contains(&low.saturating_add(by))
            && coordinates.contains(&high.saturating_add(by))
    };
    if !region.is_empty() && (dx, dy) != (0, 0) {
        if !fits(bounds.left, bounds.right, dx) || !fits(bounds.top, bounds.bottom, dy) {
            return ERROR;
        }
        region.offset(dx, dy);
    }
    region.complexity()
}

/// REGION_LockRgn : la région de `hrgn`, si elle est au processus courant ou
/// au noyau ([`publish`]) : pour la lire.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn lock(hrgn: u32) -> Option<Arc<RegionObject>> {
    lock_for(hrgn, current_pid())
}

/// [`lock`] pour le processus `pid`.
fn lock_for(hrgn: u32, pid: u32) -> Option<Arc<RegionObject>> {
    match handles::get(hrgn, pid)? {
        Object::Region(region) => Some(region),
        _ => None,
    }
}

/// [`lock`] d'une région du processus courant, qu'il peut changer : pas celle
/// d'une fenêtre, que le noyau publie.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn lock_own(hrgn: u32) -> Option<Arc<RegionObject>> {
    lock(hrgn).filter(|region| region.is_a_process_s())
}

/// `region` dans la table des handles, publique et sans attributs : chaque
/// processus la lit par le handle rendu (IntGdiSetRegionOwner,
/// `GDI_OBJ_HMGR_PUBLIC`), jusqu'à [`unpublish`].
///
/// # Errors
/// Celles de la table.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn publish(region: Region) -> Result<u32, NtStatus> {
    let object = Object::Region(Arc::new(RegionObject { region: KSpinLock::new(region), attr: 0 }));
    handles::insert(object, LO_REGION_TYPE, objt::RGN, handles::OWNER_PUBLIC)
}

/// La région que [`publish`] a mise en `hrgn` quitte la table.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn unpublish(hrgn: u32) {
    drop(handles::delete_public(hrgn));
}

/// Le plus de rectangles d'une région donnée par ses données ([`from_data`]).
/// Une fenêtre découpée au pixel près en a un par ligne de l'écran et par
/// morceau : quelques milliers.
pub const MAX_DATA_RECTS: usize = super::region::MAX_RECTS;
/// Le plus de rectangles quand ils ne sont pas rangés en bandes, et de
/// morceaux de leur union : chacun est comparé à tous les autres.
pub const MAX_LOOSE_RECTS: usize = 1 << 13;

/// Ce qui empêche une région de se faire de ses données ([`from_data`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataError {
    /// L'en-tête n'est pas celui de rectangles, ou il en annonce plus qu'il
    /// n'y en a.
    Invalid,
    /// Trop de rectangles, ou de morceaux ([`MAX_DATA_RECTS`],
    /// [`MAX_LOOSE_RECTS`]).
    TooLarge,
    /// Une matrice qui tourne ou incline, ou qui sort des coordonnées.
    Transform,
}

/// Le nombre de rectangles qu'annonce l'en-tête `header` d'un RGNDATA de
/// `size` octets en tout.
///
/// # Errors
/// [`DataError::Invalid`] et [`DataError::TooLarge`].
pub fn data_count(header: &RgnDataHeader32, size: u32) -> Result<usize, DataError> {
    let head = size_of::<RgnDataHeader32>() as u32;
    let held = size.checked_sub(head).ok_or(DataError::Invalid)? / size_of::<Rect32>() as u32;
    if header.size != head || header.kind != RDH_RECTANGLES || header.count > held {
        return Err(DataError::Invalid);
    }
    let count = header.count as usize;
    if count > MAX_DATA_RECTS {
        return Err(DataError::TooLarge);
    }
    Ok(count)
}

/// NtGdiExtCreateRegion : l'union de `rects`, chacun passé par la matrice
/// `xform` s'il y en a une (eM11, eM12, eM21, eM22, eDx, eDy). Un rectangle
/// vide ou à l'envers ne compte pas.
///
/// # Errors
/// [`DataError::TooLarge`] et [`DataError::Transform`].
pub fn from_data(rects: Vec<Rect>, xform: Option<&[f32; 6]>) -> Result<Region, DataError> {
    let mut rects = rects;
    rects.retain(|rect| !rect.is_empty());
    if let Some(xform) = xform {
        for rect in &mut rects {
            *rect = transformed(rect, xform).ok_or(DataError::Transform)?;
        }
        rects.retain(|rect| !rect.is_empty());
    }
    Region::from_rects(rects, MAX_LOOSE_RECTS).ok_or(DataError::TooLarge)
}

/// `rect` passé par `xform`, une échelle et un déplacement ; `None` pour une
/// matrice qui tourne ou incline (un rectangle n'y reste pas un rectangle),
/// et hors des coordonnées d'une région ([`MIN_COORD`], [`MAX_COORD`]).
fn transformed(rect: &Rect, xform: &[f32; 6]) -> Option<Rect> {
    let [m11, m12, m21, m22, dx, dy] = *xform;
    if m12 != 0.0 || m21 != 0.0 {
        return None;
    }
    // To the nearest whole number, halves up, as GDI rounds a point.
    let place = |at: i32, scale: f32, by: f32| {
        let value = f64::from(at) * f64::from(scale) + f64::from(by) + 0.5;
        if !(f64::from(MIN_COORD)..=f64::from(MAX_COORD)).contains(&value) {
            return None;
        }
        let whole = value as i32;
        Some(if f64::from(whole) > value { whole - 1 } else { whole })
    };
    let (x1, x2) = (place(rect.left, m11, dx)?, place(rect.right, m11, dx)?);
    let (y1, y2) = (place(rect.top, m22, dy)?, place(rect.bottom, m22, dy)?);
    Some(Rect::new(x1.min(x2), y1.min(y2), x1.max(x2), y1.max(y2)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::gdi::COMPLEXREGION;

    fn attr(flags: u32, complexity: i32, rect: Rect32) -> RgnAttr32 {
        RgnAttr32 { attr_flags: flags, complexity: complexity as u32, rect }
    }

    const RECT: Rect32 = Rect32 { left: 30, top: 40, right: 10, bottom: 20 };

    #[test]
    fn what_gdi32_changed_comes_back() {
        let old = Region::from_rect(Rect::new(0, 0, 5, 5));
        let rect = synced(old.clone(), &attr(ATTR_RGN_VALID | ATTR_RGN_DIRTY, SIMPLEREGION, RECT));
        assert_eq!(rect.rects(), [Rect::new(10, 20, 30, 40)], "corners in any order");
        assert!(synced(old.clone(), &attr(ATTR_RGN_DIRTY, NULLREGION, RECT)).is_empty());
        assert_eq!(synced(old.clone(), &attr(ATTR_RGN_VALID, NULLREGION, RECT)), old, "not changed");
        assert_eq!(synced(old.clone(), &attr(ATTR_RGN_DIRTY, COMPLEXREGION, RECT)), old, "corrupted: ignored");
    }

    /// Measured on Windows 11 with ExtCreateRegion.
    #[test]
    fn a_region_is_made_of_its_data() {
        let rects = || alloc::vec![Rect::new(0, 0, 20, 10), Rect::new(10, 5, 30, 15), Rect::new(40, 40, 30, 30)];
        let region = from_data(rects(), None).unwrap();
        assert_eq!(
            region.bands().unwrap(),
            [Rect::new(0, 0, 20, 5), Rect::new(0, 5, 30, 10), Rect::new(10, 10, 30, 15)]
        );
        let bounds = |xform: [f32; 6]| from_data(rects(), Some(&xform)).map(|region| region.bounds());
        assert_eq!(bounds([1.0, 0.0, 0.0, 1.0, 5.0, 7.0]), Ok(Rect::new(5, 7, 35, 22)), "moved");
        assert_eq!(bounds([2.0, 0.0, 0.0, 3.0, 0.0, 0.0]), Ok(Rect::new(0, 0, 60, 45)), "larger");
        assert_eq!(bounds([-1.0, 0.0, 0.0, 1.0, -0.6, 0.0]), Ok(Rect::new(-31, 0, -1, 15)), "mirrored");
        assert_eq!(bounds([0.0, 1.0, -1.0, 0.0, 0.0, 0.0]), Err(DataError::Transform), "turned");
        assert_eq!(bounds([1.0, 0.0, 0.0, 1.0, f32::NAN, 0.0]), Err(DataError::Transform));
        assert_eq!(bounds([1e30, 0.0, 0.0, 1.0, 0.0, 0.0]), Err(DataError::Transform), "out of the coordinates");
        assert_eq!(from_data(Vec::new(), None), Ok(Region::default()), "no rectangle: an empty region");
    }

    #[test]
    fn the_header_of_a_region_s_data_is_not_trusted() {
        let header = |count| RgnDataHeader32 { size: 32, kind: RDH_RECTANGLES, count, ..RgnDataHeader32::default() };
        assert_eq!(data_count(&header(3), 32 + 48), Ok(3));
        assert_eq!(data_count(&header(0), 32), Ok(0));
        assert_eq!(data_count(&header(3), 32 + 47), Err(DataError::Invalid), "one byte short");
        assert_eq!(data_count(&header(0), 31), Err(DataError::Invalid), "no room for the header");
        assert_eq!(data_count(&header(0x1000_0001), 64), Err(DataError::Invalid), "its size wraps to 16 bytes");
        assert_eq!(data_count(&RgnDataHeader32 { size: 16, ..header(1) }, 48), Err(DataError::Invalid));
        assert_eq!(data_count(&RgnDataHeader32 { kind: 2, ..header(1) }, 48), Err(DataError::Invalid));
        assert_eq!(data_count(&header(1 << 20), u32::MAX), Err(DataError::TooLarge));
    }

    #[test]
    fn a_published_region_is_read_and_never_changed() {
        let hrgn = publish(Region::from_rect(Rect::new(0, 0, 5, 5))).unwrap();
        let object = lock_for(hrgn, 1234).expect("any process reads it");
        assert!(!object.is_a_process_s(), "none may change it");
        assert!(object.set(Region::default()));
        assert_eq!(object.get().rects(), [Rect::new(0, 0, 5, 5)], "not even by mistake");
        unpublish(hrgn);
        assert!(lock_for(hrgn, 1234).is_none());
    }

    #[test]
    fn a_region_moves_within_the_coordinates() {
        let mut region = Region::from_rect(Rect::new(0, 0, 10, 10));
        region.subtract_rect(Rect::new(5, 5, 10, 10));
        let still = region.clone();
        assert_eq!(offset(&mut region, -8, -28), COMPLEXREGION);
        assert_eq!(region, still.offset_by(-8, -28));
        assert_eq!(region.bounds(), Rect::new(-8, -28, 2, -18));
        // To the last coordinates, not beyond, nor by more than they span.
        assert_eq!(offset(&mut region, MAX_COORD - 2, MIN_COORD + 28), COMPLEXREGION);
        assert_eq!(region.bounds(), Rect::new(MAX_COORD - 10, MIN_COORD, MAX_COORD, MIN_COORD + 10));
        let edge = region.clone();
        for (dx, dy) in [(1, 0), (0, -1), (MIN_COORD - 1, 0), (i32::MIN, i32::MAX), (0, i32::MIN)] {
            assert_eq!(offset(&mut region, dx, dy), ERROR, "{dx}, {dy}");
            assert_eq!(region, edge, "unchanged");
        }
        // An empty region has nowhere to be.
        assert_eq!(offset(&mut Region::default(), i32::MAX, i32::MIN), NULLREGION);
    }

    #[test]
    fn the_attributes_say_the_region_and_that_it_is_valid() {
        let mut region = Region::from_rect(Rect::new(0, 0, 10, 10));
        let written = attributes(&region, ATTR_RGN_DIRTY | 0x4);
        assert_eq!(written.attr_flags, ATTR_RGN_VALID | 0x4, "no longer dirty");
        assert_eq!(
            (written.complexity, written.rect),
            (SIMPLEREGION as u32, Rect32 { left: 0, top: 0, right: 10, bottom: 10 })
        );
        region.subtract_rect(Rect::new(5, 5, 10, 10));
        assert_eq!(attributes(&region, 0).complexity, COMPLEXREGION as u32);
        let empty = attributes(&Region::default(), ATTR_RGN_VALID);
        assert_eq!(
            (empty.attr_flags, empty.complexity, empty.rect),
            (ATTR_RGN_VALID, NULLREGION as u32, Rect32::default())
        );
    }
}
