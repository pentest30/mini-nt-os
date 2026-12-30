//! GDI (02 §7.2) : le moteur DIB en Rust ([`dib`]), qui dessine sur une
//! surface de 32 bits par pixel, celle de l'écran ([`crate::display`]) ou
//! une bitmap en mémoire ; les régions ([`region`]) ; les dessins de USER
//! dans le noyau, bords en relief et dégradés ([`draw`]) ; les couleurs
//! système ([`syscolor`]) ; la table des handles GDI que voient les clients
//! ([`handles`]) et les capacités de l'écran ([`devcaps`]), les pinceaux
//! ([`brush`]), les régions d'un client ([`rgnobj`]), les polices
//! ([`fontobj`]), les bitmaps ([`surface`] : DIB sections), ce qu'un objet
//! dit de lui-même ([`object`] : GetObject), les contextes de
//! périphérique de l'écran et en mémoire ([`dc`]), BitBlt ([`bitblt`]), le
//! texte ([`text`], ADR-013), les appels qu'un client met en lot
//! ([`batch`]), les stylos ([`pen`]), les polygones, polylignes et courbes
//! de Bézier ([`shape`], sur la géométrie de [`polyfill`]), les dégradés d'un
//! client ([`gradient`]), les ellipses ([`ellipse`]). La mémoire que prennent
//! des pixels dont un programme choisit le nombre : [`tiles`].
//!
//! Pas encore : les palettes comme objets GDI, les transformations, les
//! chemins, les arcs, MaskBlt.

pub mod batch;
pub mod bitblt;
pub mod brush;
pub mod dc;
pub mod devcaps;
pub mod dib;
pub mod dibits;
pub mod draw;
pub mod ellipse;
pub mod escape;
pub mod fontobj;
pub mod gradient;
pub mod handles;
pub mod object;
pub mod pen;
pub mod polyfill;
pub mod region;
pub mod rgnobj;
pub mod shape;
pub mod surface;
pub mod syscolor;
pub mod text;
pub mod tiles;

use dc::{current_pid, free_attr, AttrKind};
use handles::Object;

/// GreDeleteObject : l'objet `handle` du processus courant (ni de stock, ni
/// public, ni un DC, ni un bitmap choisi dans un DC) quitte la table ; une
/// région ou un pinceau rend ses attributs, une DIB section quitte la
/// mémoire du processus. `false` si rien n'a été supprimé.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn delete_object(handle: u32) -> bool {
    let pid = current_pid();
    let deletable = |object: &Object| match object {
        Object::Dc(_) => false,
        Object::Bitmap(surface) => !surface.is_selected(),
        _ => true,
    };
    let Some((object, attr)) = handles::delete(handle, pid, deletable) else { return false };
    match object {
        Object::Region(_) if attr != 0 => free_attr(AttrKind::Region, attr),
        Object::Brush(_) if attr != 0 => free_attr(AttrKind::Brush, attr),
        Object::Bitmap(surface) => surface.release_user_view(pid),
        _ => {}
    }
    true
}

/// GDI_CleanupForProcess : les objets GDI du processus `pid`, qui se
/// termine, quittent la table ; un DC en mémoire laisse son bitmap. Leurs
/// attributs et les vues des DIB sections partent avec la mémoire du
/// processus. Les DC du cache qu'il a pris sont d'abord rendus au cache
/// (`crate::dce::free_process_dcs`). Rend le nombre d'objets supprimés.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn cleanup_process(pid: u32) -> usize {
    let owned = handles::owned_by(pid);
    let mut deleted = 0;
    for handle in owned {
        let Some((object, _)) = handles::delete(handle, pid, |_| true) else { continue };
        if let Object::Dc(dc) = &object {
            if let Some(selected) = dc.change(core::mem::take).bitmap {
                selected.surface.deselect(handle);
            }
        }
        deleted += 1;
    }
    deleted
}
