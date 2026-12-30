//! Les couleurs du système en vigueur (GetSysColor, `stockobj.c` et
//! `ntuser/painting.c` de ReactOS, comme spécification) : celles du démarrage
//! (`crate::metrics::SYSTEM_COLORS`), puis celles que SetSysColors change
//! ([`set`]). `userinit` donne au logon celles du profil de l'utilisateur
//! (`Control Panel\Colors`), que le panneau Affichage y écrit.
//!
//! Le noyau dessine les cadres, les menus et le bureau de ces couleurs
//! ([`get`]) ; les clients les lisent dans le `SERVERINFO` (`argbSystem`) et
//! prennent leurs pinceaux (`ahbrSystem`), dont le handle ne change pas.

use core::mem::offset_of;

use abi::ntstatus::{NtStatus, STATUS_UNSUCCESSFUL};
use abi::user::{color, ServerInfo32, NUM_SYSCOLORS, WM_SYSCOLORCHANGE};
use hal::sync::KSpinLock;

use super::dib::ColorRef;

/// Les couleurs en vigueur (`gpsi->argbSystem`).
static COLORS: KSpinLock<[u32; NUM_SYSCOLORS]> = KSpinLock::new(crate::metrics::SYSTEM_COLORS);

/// IntGetSysColor : la couleur du système `index` ; le noir hors de la table.
///
/// # IRQL
/// Tout niveau.
pub fn get(index: usize) -> ColorRef {
    ColorRef(COLORS.lock().get(index).copied().unwrap_or(0))
}

/// Toutes les couleurs du système.
///
/// # IRQL
/// Tout niveau.
pub fn all() -> [u32; NUM_SYSCOLORS] {
    *COLORS.lock()
}

/// Les couleurs `changes` (`COLOR_*`, COLORREF) dans `colors` ; rend si l'une
/// a changé. Un numéro hors de la table ne compte pas.
fn apply(colors: &mut [u32; NUM_SYSCOLORS], changes: &[(u32, u32)]) -> bool {
    let mut changed = false;
    for &(index, color) in changes {
        if let Some(slot) = colors.get_mut(index as usize) {
            changed |= *slot != color;
            *slot = color;
        }
    }
    changed
}

/// Écrit les couleurs en vigueur dans le `SERVERINFO`, où `user32` les lit
/// (GetSysColor).
///
/// # Errors
/// `STATUS_UNSUCCESSFUL` avant la section partagée ; celles de son écriture.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn publish() -> Result<(), NtStatus> {
    let colors = all();
    let mut bytes = [0u8; NUM_SYSCOLORS * 4];
    for (slot, color) in bytes.chunks_exact_mut(4).zip(colors) {
        slot.copy_from_slice(&color.to_le_bytes());
    }
    let section = crate::shared::section().ok_or(STATUS_UNSUCCESSFUL)?;
    let at = u64::from(crate::shared::SERVER_INFO) + offset_of!(ServerInfo32, argb_system) as u64;
    section.write_kernel(at, &bytes)
}

/// SetSysColors (UserSetSysColors) : les couleurs `changes` (`COLOR_*`,
/// COLORREF) et leurs pinceaux, dont le handle reste. WM_SYSCOLORCHANGE va
/// aux fenêtres de premier niveau du bureau du thread courant, sans attendre
/// celles d'un autre thread. Puis tout se repeint (UserRedrawDesktop), le fond
/// du bureau seulement si sa couleur a changé, et rien si aucune n'a changé :
/// au logon, `userinit` les donne une par une.
///
/// # Errors
/// Celles de l'écriture du `SERVERINFO`.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sous le verrou de USER. Rappelle
/// le mode utilisateur.
pub fn set(changes: &[(u32, u32)]) -> Result<(), NtStatus> {
    let background = get(color::BACKGROUND);
    let changed = apply(&mut COLORS.lock(), changes);
    if changed {
        for &(index, _) in changes {
            super::brush::recolor_system_brush(index as usize, get(index as usize));
        }
        publish()?;
    }
    let Ok(thread) = crate::convert_current_thread() else { return Ok(()) };
    crate::sent::notify_all(&thread, WM_SYSCOLORCHANGE, 0, 0);
    if changed {
        crate::display_settings::redraw_desktops(get(color::BACKGROUND) != background);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_colours_given_replace_theirs() {
        let mut colors = crate::metrics::SYSTEM_COLORS;
        let desktop = (color::BACKGROUND as u32, 0x00A5_6E3A);
        assert!(apply(&mut colors, &[desktop, (color::MENUBAR as u32, 0)]));
        assert_eq!((colors[color::BACKGROUND], colors[color::MENUBAR]), (0x00A5_6E3A, 0));
        assert_eq!(colors[color::MENU], crate::metrics::SYSTEM_COLORS[color::MENU], "the others stay");
        assert!(!apply(&mut colors, &[desktop]), "the same colour");
        assert!(!apply(&mut colors, &[(NUM_SYSCOLORS as u32, 1), (u32::MAX, 1)]), "no such colour");
        assert!(!apply(&mut colors, &[]));
    }

    #[test]
    fn a_colour_outside_the_table_is_black() {
        assert_eq!(get(color::ACTIVECAPTION).0, crate::metrics::SYSTEM_COLORS[color::ACTIVECAPTION]);
        assert_eq!(get(NUM_SYSCOLORS), ColorRef(0));
    }
}
