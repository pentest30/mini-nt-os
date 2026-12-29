//! Les fenêtres en couches que dessine UpdateLayeredWindow
//! (NtUserUpdateLayeredWindow de `layered.c` dans ReactOS, comme
//! spécification) : le programme donne l'image de toute la fenêtre
//! (`WS_EX_LAYERED`), avec l'alpha de chaque pixel, au lieu de la peindre.
//! Les panneaux de Firefox 52 (le menu du bouton ☰) sont ainsi.
//!
//! Mino dessine ses fenêtres droit à l'écran, sans les composer : l'image se
//! mélange à ce qu'il y a dessous. Chaque fenêtre garde donc son image et ce
//! que l'écran montrait à sa place avant elle (son fond, [`Shown`]). Trois
//! gestes suffisent :
//! - [`enter`] : la fenêtre paraît (montrée, déplacée, sa première image) :
//!   son fond est pris à l'écran, l'image s'y mélange ;
//! - [`refresh`] : l'image se mélange de nouveau au fond gardé, jamais à ce
//!   qu'elle a déjà dessiné (une autre image, une fenêtre partie de devant
//!   elle) ;
//! - [`leave`] : le fond revient à l'écran (cachée, déplacée, détruite).
//!
//! `winpos::set_window_pos` entoure chaque changement de place, de taille,
//! d'ordre Z ou de visibilité de [`leave`] et d'[`enter`] ; `paint::expose`
//! et EndPaint rafraîchissent. Rien d'autre ne peint une telle fenêtre : ses
//! DC et ceux de ses filles ne peignent rien ([`covers`]), ni son cadre, ni
//! son caret. La souris passe là où l'image n'a rien ([`lets_through`]).
//!
//! Tout cela ne vaut que pour une fenêtre qui a reçu une image :
//! `WS_EX_LAYERED` seul ne change rien. Une fenêtre qui le perd
//! (SetWindowLong) se peint de nouveau comme une autre ([`stop`]).
//!
//! Limites, faute de composition : une fenêtre ne peint pas sous une autre,
//! donc ce qui change sous une image tant qu'elle est là ne se voit pas par
//! ses pixels transparents ; et là où une autre fenêtre la couvrait déjà
//! quand elle a paru, son fond est ce que l'écran montre en se découvrant.
//! SetLayeredWindowAttributes n'est pas fait : la fenêtre reste opaque, et
//! le programme le sait (FALSE).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::user::{
    SWP_NOACTIVATE, SWP_NOREDRAW, SWP_NOZORDER, ULW_ALPHA, ULW_COLORKEY, ULW_EX_NORESIZE, ULW_OPAQUE, WS_CHILD,
    WS_EX_LAYERED, WS_POPUP,
};
use abi::winerror::{ERROR_INCORRECT_SIZE, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY};
use hal::sync::KSpinLock;

use crate::gdi::bitblt::{blend, is_transparent, AC_SRC_ALPHA, AC_SRC_OVER};
use crate::gdi::dib::{Bitmap, PixelLayout, Rect};
use crate::gdi::region::Region;
use crate::window::Window;

/// L'image d'une fenêtre : `width` × `height` pixels, la ligne du haut
/// d'abord, tels qu'ils sont dans la surface d'où ils viennent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Image {
    width: i32,
    height: i32,
    layout: PixelLayout,
    pixels: Vec<u32>,
}

impl Image {
    /// Le pixel (`x`, `y`) ; aucun hors d'elle.
    fn pixel(&self, x: i32, y: i32) -> Option<u32> {
        let inside = x >= 0 && y >= 0 && x < self.width && y < self.height;
        inside.then(|| self.pixels[y as usize * self.width as usize + x as usize])
    }

    /// `newer` prend la place de l'image, là où `dirty` le dit seulement
    /// (`prcDirty`) si elles ont la même forme.
    fn replace(&mut self, newer: Image, dirty: Option<Rect>) {
        let same_shape = (self.width, self.height, self.layout) == (newer.width, newer.height, newer.layout);
        let Some(dirty) = dirty.filter(|_| same_shape) else {
            *self = newer;
            return;
        };
        let part = dirty.intersect(&Rect::new(0, 0, self.width, self.height));
        if part.is_empty() {
            return;
        }
        for y in part.top..part.bottom {
            let row = y as usize * self.width as usize;
            let cells = row + part.left as usize..row + part.right as usize;
            self.pixels[cells.clone()].copy_from_slice(&newer.pixels[cells]);
        }
    }
}

/// Comment l'image se mélange à son fond.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Mix {
    /// L'alpha de toute l'image (`SourceConstantAlpha`).
    constant: u8,
    /// Chaque pixel a son alpha, ses couleurs déjà multipliées par lui
    /// (`AC_SRC_ALPHA`).
    per_pixel: bool,
    /// La couleur (COLORREF) qui laisse voir le fond (`ULW_COLORKEY`).
    key: Option<u32>,
}

impl Mix {
    /// Ce que demandent les drapeaux `flags` d'UpdateLayeredWindow, son
    /// BLENDFUNCTION `function` (octet par octet : BlendOp, BlendFlags,
    /// SourceConstantAlpha, AlphaFormat), lu avec `ULW_ALPHA` seulement, et
    /// sa couleur `key`, avec `ULW_COLORKEY`. `None` pour un mélange
    /// qu'AlphaBlend refuse aussi.
    fn of(flags: u32, function: u32, key: u32) -> Option<Self> {
        let key = (flags & ULW_COLORKEY != 0).then_some(key);
        if flags & ULW_ALPHA == 0 {
            return Some(Self { constant: u8::MAX, per_pixel: false, key });
        }
        let [op, function_flags, constant, format] = function.to_le_bytes();
        if op != AC_SRC_OVER || function_flags != 0 || format & !AC_SRC_ALPHA != 0 {
            return None;
        }
        Some(Self { constant, per_pixel: format & AC_SRC_ALPHA != 0, key })
    }

    /// Le pixel `raw` d'une image d'ordre `layout` ne montre rien : sa
    /// couleur est la clé, ou son alpha est nul.
    fn is_clear(self, raw: u32, layout: PixelLayout) -> bool {
        self.key.is_some_and(|key| is_transparent(raw, layout, key)) || (self.per_pixel && raw >> 24 == 0)
    }

    /// Le pixel `raw` d'une image d'ordre `layout` sur le pixel `under` de
    /// l'écran, d'ordre `screen`.
    fn over(self, raw: u32, layout: PixelLayout, under: u32, screen: PixelLayout) -> u32 {
        if self.key.is_some_and(|key| is_transparent(raw, layout, key)) {
            return under;
        }
        let source = (layout.color(raw), (raw >> 24) as u8);
        let (color, _) = blend(source, (screen.color(under), 0), self.constant, self.per_pixel);
        screen.pixel(color)
    }
}

/// Une image à l'écran, et ce qu'elle couvre.
struct Shown {
    /// Le coin de la fenêtre, d'où part l'image.
    corner: (i32, i32),
    /// La partie de la fenêtre qui tombe sur l'écran.
    at: Rect,
    /// Les pixels de l'écran sous elle, ligne par ligne.
    backdrop: Vec<u32>,
    /// Ceux de ces pixels qui ont été pris (à l'écran).
    known: Region,
}

impl Shown {
    /// Une fenêtre qui paraît en `window` sur un écran `screen` ; `None`
    /// hors de lui, `Err` sans mémoire pour son fond (au plus l'écran).
    fn new(window: Rect, screen: Rect) -> Result<Option<Self>, u32> {
        let at = window.intersect(&screen);
        if at.is_empty() {
            return Ok(None);
        }
        let count = (at.right - at.left) as usize * (at.bottom - at.top) as usize;
        let mut backdrop = Vec::new();
        backdrop.try_reserve_exact(count).map_err(|_| ERROR_NOT_ENOUGH_MEMORY)?;
        backdrop.resize(count, 0);
        Ok(Some(Self { corner: (window.left, window.top), at, backdrop, known: Region::default() }))
    }

    /// Chaque pixel de `region` dans la fenêtre et sur `screen` : sa place à
    /// l'écran et son rang dans le fond.
    fn cells(&self, region: &Region, screen: Rect) -> impl Iterator<Item = (i32, i32, usize)> {
        let at = self.at;
        let parts: Vec<Rect> = region.rects().iter().map(|rect| rect.intersect(&at).intersect(&screen)).collect();
        let width = (at.right - at.left) as usize;
        parts.into_iter().flat_map(move |part| {
            (part.top..part.bottom).flat_map(move |y| {
                let row = (y - at.top) as usize * width;
                (part.left..part.right).map(move |x| (x, y, row + (x - at.left) as usize))
            })
        })
    }

    /// Prend à `screen` ce qui manque du fond dans `visible`.
    fn take(&mut self, screen: &Bitmap<'_>, visible: &Region) {
        let mut missing = visible.clone();
        missing.intersect_rect(self.at);
        missing.subtract(&self.known);
        for (x, y, cell) in self.cells(&missing, screen.bounds()) {
            self.backdrop[cell] = screen.pixel(x as u32, y as u32).unwrap_or(0);
        }
        self.known.union(&missing);
    }

    /// Rend son fond à `screen`, dans `visible`.
    fn put_back(&self, screen: &mut Bitmap<'_>, visible: &Region) {
        for (x, y, cell) in self.cells(&visible.intersect(&self.known), screen.bounds()) {
            screen.set_pixel(x as u32, y as u32, self.backdrop[cell]);
        }
    }

    /// Dessine `image` sur son fond, dans `visible` ; le fond seul là où
    /// l'image ne va pas.
    fn compose(&self, screen: &mut Bitmap<'_>, visible: &Region, image: &Image, mix: Mix) {
        let layout = screen.layout();
        for (x, y, cell) in self.cells(&visible.intersect(&self.known), screen.bounds()) {
            let under = self.backdrop[cell];
            let pixel = image
                .pixel(x.saturating_sub(self.corner.0), y.saturating_sub(self.corner.1))
                .map_or(under, |raw| mix.over(raw, image.layout, under, layout));
            screen.set_pixel(x as u32, y as u32, pixel);
        }
    }
}

/// Ce qu'une fenêtre garde de sa dernière UpdateLayeredWindow.
struct Layer {
    image: Image,
    mix: Mix,
    /// À l'écran ; `None` cachée, ou hors de lui.
    shown: Option<Shown>,
}

impl Layer {
    /// Dessine l'image de `window` là où elle se voit, si elle est à
    /// l'écran, son fond pris où il ne l'était pas.
    fn paint(&mut self, window: &Window) {
        let Some(shown) = &mut self.shown else { return };
        let visible = crate::paint::visible_region(window, false, false, true);
        crate::display::draw(|screen| {
            shown.take(screen, &visible);
            shown.compose(screen, &visible, &self.image, self.mix);
        });
    }
}

/// Les fenêtres qui ont une image, par leur handle.
static LAYERS: KSpinLock<Vec<(u32, Layer)>> = KSpinLock::new(Vec::new());

/// Fait `work` avec la couche de la fenêtre `hwnd`, si elle en a une, sortie
/// de la table pendant ce temps : le verrou de USER est tenu, personne
/// d'autre ne la cherche.
fn with<R>(hwnd: u32, work: impl FnOnce(&mut Layer) -> R) -> Option<R> {
    let (hwnd, mut layer) = {
        let mut layers = LAYERS.lock();
        let at = layers.iter().position(|(owner, _)| *owner == hwnd)?;
        layers.swap_remove(at)
    };
    let result = work(&mut layer);
    LAYERS.lock().push((hwnd, layer));
    Some(result)
}

/// L'écran entier ; vide sans pilote.
fn screen() -> Rect {
    crate::display::mode().map_or(Rect::default(), |mode| Rect::new(0, 0, mode.width as i32, mode.height as i32))
}

/// `window` ou l'un de ses parents a une image : rien d'autre ne la peint.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn covers(window: &Window) -> bool {
    let owners: Vec<u32> = LAYERS.lock().iter().map(|(owner, _)| *owner).collect();
    owners.into_iter().any(|owner| crate::dce::is_within(window, owner))
}

/// Le point (`x`, `y`) de l'écran, dans `window`, tombe là où son image n'a
/// rien : la souris va à ce qui est dessous.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn lets_through(window: &Window, x: i32, y: i32) -> bool {
    let corner = window.state().window;
    with(window.handle, |layer| {
        let raw = layer.image.pixel(x.saturating_sub(corner.left), y.saturating_sub(corner.top));
        raw.is_none_or(|raw| layer.mix.is_clear(raw, layer.image.layout))
    })
    .unwrap_or(false)
}

/// `window` paraît : si elle a une image, est visible et n'est pas déjà à
/// l'écran, son fond est pris et l'image dessinée.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn enter(window: &Window) {
    static REPORTED: AtomicBool = AtomicBool::new(false);
    if !crate::paint::is_drawable(window) {
        return;
    }
    let place = window.state().window;
    with(window.handle, |layer| {
        if layer.shown.is_some() {
            return;
        }
        match Shown::new(place, screen()) {
            Ok(shown) => layer.shown = shown,
            Err(_) if !REPORTED.swap(true, Ordering::Relaxed) => {
                log::warn!("win32k: no memory for what a layered window covers: it is not shown");
            }
            Err(_) => {}
        }
        layer.paint(window);
    });
}

/// L'image de `window`, si elle est à l'écran, se dessine de nouveau sur le
/// fond gardé.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn refresh(window: &Window) {
    with(window.handle, |layer| layer.paint(window));
}

/// `window`, encore visible et à sa place, va la quitter : son fond revient
/// à l'écran. Rend ce qu'on voyait d'elle, `None` si elle n'était pas à
/// l'écran.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn leave(window: &Window) -> Option<Region> {
    with(window.handle, |layer| {
        let shown = layer.shown.take()?;
        let visible = crate::paint::visible_region(window, false, false, true);
        crate::display::draw(|screen| shown.put_back(screen, &visible));
        Some(visible)
    })
    .flatten()
}

/// La fenêtre `hwnd` est détruite : son image part.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn forget(hwnd: u32) {
    let gone = {
        let mut layers = LAYERS.lock();
        layers.iter().position(|(owner, _)| *owner == hwnd).map(|at| layers.swap_remove(at))
    };
    drop(gone);
}

/// `window` n'est plus une fenêtre en couches (SetWindowLong lui ôte
/// `WS_EX_LAYERED`) : elle se peint de nouveau elle-même. Rien si elle
/// n'avait pas d'image.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn stop(window: &Window) {
    if with(window.handle, |_| ()).is_none() {
        return;
    }
    leave(window);
    forget(window.handle);
    crate::dce::refresh_dcs_within(window);
    crate::paint::invalidate(window);
}

/// L'écran a changé de mode et tout s'y repeint : ce que les images
/// couvraient n'y est plus, chacune reprend son fond.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn screen_changed() {
    let owners: Vec<u32> = LAYERS.lock().iter().map(|(owner, _)| *owner).collect();
    for window in owners.into_iter().filter_map(crate::window::get) {
        with(window.handle, |layer| layer.shown = None);
        enter(&window);
    }
}

/// Ce que demande UpdateLayeredWindow, lu chez l'appelant.
pub struct Request {
    /// La nouvelle place (`pptDst`) ; aucune : la sienne.
    pub place: Option<(i32, i32)>,
    /// La nouvelle taille (`psize`) ; aucune : la sienne.
    pub size: Option<(i32, i32)>,
    /// Le DC de l'image ; 0 : la fenêtre bouge seulement.
    pub hdc: u32,
    /// Le coin de l'image dans ce DC (`pptSrc`).
    pub source: (i32, i32),
    /// Le COLORREF transparent (`crKey`).
    pub key: u32,
    /// Le BLENDFUNCTION (`pblend`), en un mot.
    pub blend: u32,
    /// `ULW_*`.
    pub flags: u32,
    /// Ce qui change de l'image (`prcDirty`) ; aucun : tout.
    pub dirty: Option<Rect>,
}

/// IntUpdateLayeredWindowI : `window` reçoit l'image du DC de `request`, et
/// va à la place et prend la taille qu'elle demande, sans rien repeindre
/// d'elle (SWP_NOREDRAW). Cachée, elle garde l'image pour quand elle sera
/// montrée.
///
/// Écarts avec ReactOS, qui dessine une fois l'image dans le DC de la
/// fenêtre : une taille absente garde celle de la fenêtre, comme le dit la
/// documentation de l'API ; `ULW_COLORKEY` est appliqué.
///
/// # Errors
/// `ERROR_INVALID_PARAMETER` pour une fenêtre sans `WS_EX_LAYERED` ou fille
/// d'une autre, un drapeau inconnu, une taille vide, un mélange ou une
/// source qu'AlphaBlend refuse ; `ERROR_INCORRECT_SIZE` quand la taille
/// change avec `ULW_EX_NORESIZE` ; celles de `bitblt::read_dc`.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir. Rappelle le mode
/// utilisateur.
pub fn update(window: &Arc<Window>, request: &Request) -> Result<(), u32> {
    let state = window.state();
    if request.flags & !(ULW_COLORKEY | ULW_ALPHA | ULW_OPAQUE | ULW_EX_NORESIZE) != 0
        || state.ex_style & WS_EX_LAYERED == 0
        || state.style & (WS_CHILD | WS_POPUP) == WS_CHILD
        || window.is_desktop_window()
    {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let old_size = (state.window.right - state.window.left, state.window.bottom - state.window.top);
    let (width, height) = request.size.unwrap_or(old_size);
    if width <= 0 || height <= 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    if request.flags & ULW_EX_NORESIZE != 0 && (width, height) != old_size {
        return Err(ERROR_INCORRECT_SIZE);
    }
    if request.hdc != 0 {
        let mix = Mix::of(request.flags, request.blend, request.key).ok_or(ERROR_INVALID_PARAMETER)?;
        let area = (request.source.0, request.source.1, width, height);
        let (pixels, layout) = crate::gdi::bitblt::read_dc(request.hdc, area, mix.per_pixel)?;
        give(window, Image { width, height, layout, pixels }, mix, request.dirty);
    }
    if request.place.is_some() || request.size.is_some() {
        let (x, y) = request.place.unwrap_or((state.window.left, state.window.top));
        let flags = SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOREDRAW;
        crate::winpos::set_window_pos(window, 0, x, y, width, height, flags);
    }
    // Where it already was: the new image over what it covers.
    refresh(window);
    enter(window);
    Ok(())
}

/// `image` devient l'image de `window`, sans la dessiner. À la première, ce
/// qui la peignait autrement (ses DC déjà pris) cesse de le faire.
fn give(window: &Window, image: Image, mix: Mix, dirty: Option<Rect>) {
    let mut image = Some(image);
    let known = with(window.handle, |layer| {
        if let Some(image) = image.take() {
            layer.image.replace(image, dirty);
        }
        layer.mix = mix;
    });
    if let (None, Some(image)) = (known, image) {
        LAYERS.lock().push((window.handle, Layer { image, mix, shown: None }));
        crate::dce::refresh_dcs_within(window);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const BGRX: PixelLayout = PixelLayout::Bgrx;
    const RED: u32 = 0x00FF_0000;
    const BLACK: u32 = 0;

    /// Un écran de 6 × 4 pixels, tout en `color`.
    fn with_screen(pixels: &mut [u32], work: impl FnOnce(&mut Bitmap<'_>)) {
        work(&mut Bitmap::new(pixels, 6, 4, 6, BGRX).unwrap());
    }

    /// L'alpha de chaque pixel, comme Firefox.
    fn per_pixel() -> Mix {
        Mix::of(ULW_ALPHA, u32::from_le_bytes([AC_SRC_OVER, 0, 255, AC_SRC_ALPHA]), 0).unwrap()
    }

    /// Une image de 2 × 1 : vert opaque, bleu à moitié.
    fn image() -> Image {
        Image { width: 2, height: 1, layout: BGRX, pixels: vec![0xFF00_FF00, 0x8000_0080] }
    }

    fn whole() -> Region {
        Region::from_rect(Rect::new(0, 0, 6, 4))
    }

    #[test]
    fn an_image_drawn_twice_is_not_mixed_with_itself() {
        let mut pixels = vec![RED; 24];
        let mut shown = Shown::new(Rect::new(1, 1, 3, 2), Rect::new(0, 0, 6, 4)).unwrap().unwrap();
        with_screen(&mut pixels, |screen| {
            for _ in 0..3 {
                shown.take(screen, &whole());
                shown.compose(screen, &whole(), &image(), per_pixel());
            }
        });
        assert_eq!((pixels[7], pixels[8]), (0x0000_FF00, 0x007F_0080), "green, half blue over red");
        assert_eq!((pixels[6], pixels[9]), (RED, RED), "nothing beside it");
        with_screen(&mut pixels, |screen| shown.put_back(screen, &whole()));
        assert_eq!(pixels, vec![RED; 24], "what it covered, given back");
    }

    #[test]
    fn a_hole_in_a_newer_image_shows_what_it_covers() {
        let mut pixels = vec![RED; 24];
        let mut shown = Shown::new(Rect::new(0, 0, 2, 1), Rect::new(0, 0, 6, 4)).unwrap().unwrap();
        with_screen(&mut pixels, |screen| {
            shown.take(screen, &whole());
            shown.compose(screen, &whole(), &image(), per_pixel());
            let hole = Image { pixels: vec![0, 0xFF00_FF00], ..image() };
            shown.compose(screen, &whole(), &hole, per_pixel());
        });
        assert_eq!((pixels[0], pixels[1]), (RED, 0x0000_FF00));
    }

    #[test]
    fn a_covering_window_is_neither_overwritten_nor_taken_for_the_backdrop() {
        let mut pixels = vec![RED; 24];
        // The second pixel is under another window, which shows black.
        pixels[1] = BLACK;
        let uncovered = Region::from_rect(Rect::new(0, 0, 1, 1));
        let mut shown = Shown::new(Rect::new(0, 0, 2, 1), Rect::new(0, 0, 6, 4)).unwrap().unwrap();
        with_screen(&mut pixels, |screen| {
            shown.take(screen, &uncovered);
            shown.compose(screen, &whole(), &image(), per_pixel());
        });
        assert_eq!((pixels[0], pixels[1]), (0x0000_FF00, BLACK));
        with_screen(&mut pixels, |screen| shown.put_back(screen, &whole()));
        assert_eq!((pixels[0], pixels[1]), (RED, BLACK));
    }

    #[test]
    fn a_window_partly_off_the_screen_keeps_only_what_is_on_it() {
        let screen = Rect::new(0, 0, 6, 4);
        let mut shown = Shown::new(Rect::new(-1, 3, 1, 4), screen).unwrap().unwrap();
        assert_eq!((shown.at, shown.backdrop.len()), (Rect::new(0, 3, 1, 4), 1));
        let mut pixels = vec![RED; 24];
        with_screen(&mut pixels, |screen| {
            shown.take(screen, &whole());
            shown.compose(screen, &whole(), &image(), per_pixel());
        });
        assert_eq!(pixels[18], 0x007F_0080, "the second pixel of the image, in the corner");
        assert!(Shown::new(Rect::new(6, 0, 8, 1), screen).unwrap().is_none());
        // No room asked for what is off the screen, however large.
        let huge = Shown::new(Rect::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX), screen).unwrap().unwrap();
        assert_eq!(huge.backdrop.len(), 24);
    }

    #[test]
    fn the_flags_say_how_the_image_mixes() {
        let half = u32::from_le_bytes([AC_SRC_OVER, 0, 128, 0]);
        let opaque = Mix { constant: 255, per_pixel: false, key: None };
        assert_eq!(Mix::of(ULW_OPAQUE, half, 7), Some(opaque), "the blend function is ULW_ALPHA's");
        assert_eq!(Mix::of(ULW_ALPHA, half, 7), Some(Mix { constant: 128, ..opaque }));
        assert_eq!(Mix::of(ULW_COLORKEY, 0, 7), Some(Mix { key: Some(7), ..opaque }));
        assert_eq!(Mix::of(ULW_ALPHA, u32::from_le_bytes([1, 0, 255, 0]), 0), None);
        assert_eq!(Mix::of(ULW_ALPHA, u32::from_le_bytes([0, 1, 255, 0]), 0), None);
        assert_eq!(Mix::of(ULW_ALPHA, u32::from_le_bytes([0, 0, 255, 2]), 0), None);
    }

    #[test]
    fn a_colour_key_shows_what_is_beneath() {
        // Green is the key (a COLORREF), whatever the pixel's high byte.
        let mix = Mix::of(ULW_COLORKEY, 0, 0x0000_FF00).unwrap();
        assert_eq!(mix.over(0xFF00_FF00, BGRX, RED, BGRX), RED);
        assert_eq!(mix.over(0x0000_00FF, BGRX, RED, BGRX), 0x0000_00FF);
        assert!(mix.is_clear(0xFF00_FF00, BGRX) && !mix.is_clear(0, BGRX));
        assert!(per_pixel().is_clear(0, BGRX) && !per_pixel().is_clear(0x0100_0000, BGRX));
    }

    #[test]
    fn the_screen_s_own_order_of_bytes_is_kept() {
        let mix = per_pixel();
        // Red on an Rgbx screen is its low byte.
        assert_eq!(mix.over(0x8000_0080, BGRX, 0x0000_00FF, PixelLayout::Rgbx), 0x0080_007F);
    }

    #[test]
    fn only_the_dirty_part_of_an_image_of_the_same_shape_changes() {
        let newer = Image { pixels: vec![1, 2], ..image() };
        let mut kept = image();
        kept.replace(newer.clone(), Some(Rect::new(1, 0, 9, 9)));
        assert_eq!(kept.pixels, [0xFF00_FF00, 2]);
        kept.replace(newer.clone(), Some(Rect::new(5, 5, 9, 9)));
        assert_eq!(kept.pixels, [0xFF00_FF00, 2]);
        let mut other_shape = Image { width: 1, height: 2, ..image() };
        other_shape.replace(newer.clone(), Some(Rect::new(0, 0, 1, 1)));
        assert_eq!(other_shape, newer, "another shape: all of it");
    }
}
