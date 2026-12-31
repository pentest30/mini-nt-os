//! La région d'une fenêtre (SetWindowRgn, `window.c` de ReactOS comme
//! spécification) : la forme d'une fenêtre qui n'est pas un rectangle, comme
//! une fenêtre aux coins arrondis d'un thème visuel.
//!
//! Elle est à la fenêtre (`WindowState::region`), depuis le coin haut gauche
//! de son rectangle, et la suit donc quand elle bouge. Hors d'elle, la fenêtre
//! ne se voit pas et ne reçoit pas la souris : ce qu'il y a dessous s'y voit et
//! s'y clique. Elle ne compte pas tant que la fenêtre est réduite
//! (`WS_MINIMIZE`). Trois questions lui sont posées, et tout win32k passe par
//! elles : ce que la fenêtre garde d'une région de l'écran
//! ([`WindowState::keep_within`]), ce qu'elle en cache
//! ([`WindowState::take_out_of`]), et si elle tient un point
//! ([`WindowState::holds`]).
//!
//! Une fille ne sort pas de la région de ses parents : mesuré sur Windows 11,
//! et comme Wine. ReactOS ne l'y coupe que pour la souris.
//!
//! `user32` lit la région lui-même (GetWindowRgn, GetWindowRgnBox), par le
//! handle que le `WND` donne (`hrgnClip`) : une région de GDI publique, que
//! chaque processus peut lire et qu'aucun ne change ni ne supprime
//! (`crate::gdi::rgnobj::publish`). Elle part avec la dernière référence à la
//! région ([`WindowRegion`]).
//!
//! La région donnée à SetWindowRgn est au système ensuite, comme dans XP : son
//! handle n'existe plus chez l'appelant. ReactOS la copie et laisse `user32` la
//! supprimer, ce qu'il ne fait pas quand `uxtheme` a pris sa place : chaque
//! changement de taille d'une fenêtre à thème y perd un handle.

use alloc::sync::Arc;

use abi::ntstatus::{NtStatus, STATUS_NO_MEMORY};
use abi::user::WS_MINIMIZE;

use crate::gdi::region::Region;
use crate::gdi::rgnobj;
use crate::window::{Window, WindowState};

/// La région d'une fenêtre, et le handle public par lequel `user32` la lit.
#[derive(Debug, PartialEq, Eq)]
pub struct WindowRegion {
    /// Depuis le coin haut gauche de la fenêtre.
    region: Region,
    hrgn: u32,
}

impl WindowRegion {
    /// `region`, publiée dans la table des handles de GDI.
    ///
    /// # Errors
    /// `STATUS_NO_MEMORY` quand la mémoire manque : la région se garde deux
    /// fois, et celle que le programme donne n'en rend qu'une. Celles de la
    /// table.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn new(region: Region) -> Result<Arc<Self>, NtStatus> {
        if !rgnobj::room_for(&region) {
            return Err(STATUS_NO_MEMORY);
        }
        let hrgn = rgnobj::publish(region.clone())?;
        Ok(Arc::new(Self { region, hrgn }))
    }

    /// Le handle que donne le `WND` (`hrgnClip`).
    pub fn handle(&self) -> u32 {
        self.hrgn
    }
}

impl Drop for WindowRegion {
    fn drop(&mut self) {
        rgnobj::unpublish(self.hrgn);
    }
}

impl WindowState {
    /// Sa région, à l'écran, si elle en a une qui compte.
    fn region_on_screen(&self) -> Option<Region> {
        let region = self.region.as_ref().filter(|_| self.style & WS_MINIMIZE == 0)?;
        Some(region.region.offset_by(self.window.left, self.window.top))
    }

    /// `region` (à l'écran) perd ce qui est hors de la région de la fenêtre ;
    /// rien pour une fenêtre qui n'en a pas. Son rectangle n'est pas regardé.
    pub fn keep_within(&self, region: &mut Region) {
        if let Some(own) = self.region_on_screen() {
            *region = region.intersect(&own);
        }
    }

    /// `region` (à l'écran) perd ce que la fenêtre couvre : son rectangle, dans
    /// sa région si elle en a une.
    pub fn take_out_of(&self, region: &mut Region) {
        match self.region_on_screen() {
            Some(mut own) => {
                own.intersect_rect(self.window);
                region.subtract(&own);
            }
            None => region.subtract_rect(self.window),
        }
    }

    /// Ce que la fenêtre couvre de l'écran, si rien ne la cache.
    pub fn shape(&self) -> Region {
        let mut shape = Region::from_rect(self.window);
        self.keep_within(&mut shape);
        shape
    }

    /// IntPtInWindow : le point (`x`, `y`) de l'écran est dans la fenêtre, et
    /// dans sa région si elle en a une.
    pub fn holds(&self, x: i32, y: i32) -> bool {
        let own = self.region.as_ref().filter(|_| self.style & WS_MINIMIZE == 0);
        self.window.contains(x, y)
            && own.is_none_or(|own| own.region.contains(x - self.window.left, y - self.window.top))
    }
}

/// La région de `window` devient `region` ; rien ne se repeint. L'ancienne part
/// hors du verrou de la fenêtre, une fois son `WND` réécrit.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub(crate) fn install(window: &Window, region: Option<Arc<WindowRegion>>) {
    let mut region = region;
    crate::window::change(window, |state| core::mem::swap(&mut state.region, &mut region));
}

/// NtUserSetWindowRgn : la région de `window` devient `region` (depuis son
/// coin haut gauche ; `None` : la fenêtre est de nouveau un rectangle), et son
/// cadre se recalcule (`crate::winpos::set_region` : WM_WINDOWPOSCHANGING,
/// WM_NCCALCSIZE, WM_WINDOWPOSCHANGED). `redraw` : ce qu'elle montre de plus et
/// ce qu'elle découvre se repeignent.
///
/// # Errors
/// Celles de [`WindowRegion::new`].
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir. Rappelle le mode
/// utilisateur.
pub fn set(window: &Arc<Window>, region: Option<Region>, redraw: bool) -> Result<bool, NtStatus> {
    let region = region.map(WindowRegion::new).transpose()?;
    Ok(crate::winpos::set_region(window, region, redraw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gdi::dib::Rect;

    /// 100 x 80 at 200, 300, without its 10 x 10 upper left corner.
    fn cut_corner(style: u32) -> WindowState {
        let mut region = Region::from_rect(Rect::new(0, 0, 100, 80));
        region.subtract_rect(Rect::new(0, 0, 10, 10));
        WindowState {
            style,
            window: Rect::new(200, 300, 300, 380),
            region: Some(WindowRegion::new(region).unwrap()),
            ..WindowState::default()
        }
    }

    #[test]
    fn a_point_in_the_cut_corner_is_not_in_the_window() {
        let state = cut_corner(0);
        assert!(!state.holds(200, 300) && !state.holds(209, 309), "the corner");
        assert!(state.holds(210, 309) && state.holds(209, 310) && state.holds(299, 379), "next to it, the far corner");
        assert!(!state.holds(300, 340) && !state.holds(199, 340), "beside the window");
        let whole = WindowState { region: None, ..state };
        assert!(whole.holds(200, 300), "without a region: its rectangle");
    }

    #[test]
    fn the_region_follows_the_window() {
        let mut state = cut_corner(0);
        state.window = Rect::new(0, 0, 100, 80);
        assert!(!state.holds(5, 5) && state.holds(15, 5));
        assert_eq!(state.shape().area(), 100 * 80 - 100);
        assert_eq!(state.shape().bounds(), state.window);
    }

    #[test]
    fn what_a_window_keeps_and_what_it_hides() {
        let state = cut_corner(0);
        let screen = Region::from_rect(Rect::new(0, 0, 1000, 1000));
        let mut kept = screen.clone();
        state.keep_within(&mut kept);
        assert_eq!(kept.area(), 100 * 80 - 100);
        let mut seen_below = screen.clone();
        state.take_out_of(&mut seen_below);
        assert_eq!(seen_below.area(), 1000 * 1000 - (100 * 80 - 100));
        assert!(seen_below.contains(205, 305), "what is below shows in the corner");
        assert!(!seen_below.contains(250, 350));
    }

    #[test]
    fn a_region_larger_than_the_window_adds_nothing() {
        let state = WindowState {
            window: Rect::new(10, 10, 20, 20),
            region: Some(WindowRegion::new(Region::from_rect(Rect::new(-50, -50, 500, 500))).unwrap()),
            ..WindowState::default()
        };
        assert_eq!(state.shape().rects(), [state.window]);
        assert!(!state.holds(25, 15));
        let mut below = Region::from_rect(Rect::new(0, 0, 100, 100));
        state.take_out_of(&mut below);
        assert_eq!(below.area(), 100 * 100 - 100);
    }

    #[test]
    fn a_minimised_window_is_a_rectangle() {
        let state = cut_corner(WS_MINIMIZE);
        assert!(state.holds(200, 300));
        assert_eq!(state.shape().rects(), [state.window]);
    }

    #[test]
    fn an_empty_region_hides_the_window() {
        let state = WindowState {
            window: Rect::new(0, 0, 10, 10),
            region: Some(WindowRegion::new(Region::default()).unwrap()),
            ..WindowState::default()
        };
        assert!(state.shape().is_empty() && !state.holds(5, 5));
    }

    #[test]
    fn the_public_handle_goes_with_the_last_reference() {
        let region = WindowRegion::new(Region::from_rect(Rect::new(0, 0, 3, 3))).unwrap();
        let handle = region.handle();
        let state = WindowState { region: Some(region.clone()), ..WindowState::default() };
        drop(region);
        assert!(crate::gdi::handles::get(handle, 0x44).is_some(), "any process reads it");
        assert!(crate::gdi::handles::delete(handle, 0x44, |_| true).is_none(), "none deletes it");
        drop(state);
        assert!(crate::gdi::handles::get(handle, 0x44).is_none(), "gone");
    }
}
