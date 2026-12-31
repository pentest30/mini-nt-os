//! La recherche d'une fenêtre par sa classe et son titre (FindWindow,
//! FindWindowEx : NtUserFindWindowEx).
//!
//! On cherche parmi les enfants directs d'une fenêtre, dans leur ordre Z,
//! après l'un d'eux si on le donne. Sans parent, ce sont les fenêtres de
//! premier niveau du bureau du thread, puis ses fenêtres de messages
//! (`HWND_MESSAGE`). La classe se compare par son atome, donc sans tenir
//! compte de la casse, comme le titre.
//!
//! Les réponses sont celles de Windows 11, mesurées le 2026-12-31. ReactOS en
//! diffère : il regarde aussi les enfants de chaque fenêtre de premier niveau,
//! et rend celle dont un enfant convient ; une classe que personne n'a
//! enregistrée y est une erreur.

use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::user::HWND_MESSAGE;
use abi::winerror::ERROR_INVALID_WINDOW_HANDLE;

use crate::atom::same_name;
use crate::desktop::Desktop;
use crate::window::{self, Window};

/// Ce qu'on cherche ; `None` : n'importe laquelle.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    /// L'atome du nom de la classe, sans sa version (`Class::nv_atom`).
    pub class: Option<u16>,
    /// Le titre ; vide, une fenêtre sans titre.
    pub title: Option<Vec<u16>>,
}

impl Wanted {
    /// Une fenêtre de classe `class` et de titre `title` (lu seulement s'il
    /// le faut) convient.
    fn matches(&self, class: Option<u16>, title: impl FnOnce() -> Option<Vec<u16>>) -> bool {
        self.class.is_none_or(|wanted| class == Some(wanted))
            && self.title.as_ref().is_none_or(|wanted| same_name(wanted, &title().unwrap_or_default()))
    }
}

/// Dans `children`, l'ordre Z, ce qui suit `after` (tout pour 0) ; rien si
/// `after` n'y est pas.
fn following(children: &[u32], after: u32) -> &[u32] {
    match after {
        0 => children,
        _ => children.iter().position(|&child| child == after).map_or(&[], |at| &children[at + 1..]),
    }
}

/// Le premier enfant de `parent` après `after` qui convient.
fn among_children(parent: &Window, after: u32, wanted: &Wanted) -> Option<Arc<Window>> {
    following(&window::children(parent, false), after)
        .iter()
        .filter_map(|&child| window::get(child))
        .find(|window| wanted.matches(window.class.as_ref().map(|class| class.nv_atom), || window::text(window)))
}

/// NtUserFindWindowEx : la première fenêtre qui convient parmi les enfants
/// directs de `parent`, après `after` s'il n'est pas nul. `parent` nul : les
/// fenêtres de premier niveau de `desktop`, puis, sans `after`, celles des
/// messages ; `HWND_MESSAGE` : celles des messages seules. `None` : aucune,
/// comme après une fenêtre d'un autre parent.
///
/// # Errors
/// `ERROR_INVALID_WINDOW_HANDLE` pour un parent ou un `after` inconnu.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn find(desktop: &Desktop, parent: u32, after: u32, wanted: &Wanted) -> Result<Option<Arc<Window>>, u32> {
    if after != 0 {
        window::get(after).ok_or(ERROR_INVALID_WINDOW_HANDLE)?;
    }
    Ok(match parent {
        0 => among_children(&desktop.window, after, wanted)
            .or_else(|| (after == 0).then(|| among_children(&desktop.message_window, 0, wanted)).flatten()),
        HWND_MESSAGE => among_children(&desktop.message_window, after, wanted),
        _ => {
            let parent = window::get(parent).ok_or(ERROR_INVALID_WINDOW_HANDLE)?;
            among_children(&parent, after, wanted)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn units(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn a_window_is_found_by_its_class_its_title_or_both() {
        let class = |class| Wanted { class: Some(class), title: None };
        let title = |title| Wanted { class: None, title: Some(units(title)) };
        let window = (Some(0xC010), Some(units("Program Manager")));
        let found = |wanted: &Wanted| wanted.matches(window.0, || window.1.clone());
        assert!(found(&Wanted::default()), "any window");
        assert!(found(&class(0xC010)) && !found(&class(0xC011)));
        assert!(found(&title("PROGRAM manager")), "whatever the case");
        assert!(!found(&title("Program")) && !found(&title("")), "the whole title");
        assert!(!found(&Wanted { class: Some(0xC011), ..title("Program Manager") }), "both must match");
    }

    #[test]
    fn a_window_without_a_title_has_the_empty_one() {
        let empty = Wanted { class: None, title: Some(Vec::new()) };
        assert!(empty.matches(None, || None) && empty.matches(None, || Some(Vec::new())));
        assert!(!empty.matches(None, || Some(units("a"))));
    }

    #[test]
    fn the_title_is_read_only_for_a_window_of_the_class() {
        let wanted = Wanted { class: Some(1), title: Some(units("a")) };
        assert!(!wanted.matches(Some(2), || panic!("the title of a window of another class")));
    }

    #[test]
    fn the_search_goes_on_after_a_child() {
        let children = [4, 8, 12];
        assert_eq!(following(&children, 0), children);
        assert_eq!(following(&children, 4), [8, 12]);
        assert!(following(&children, 12).is_empty(), "the last");
        assert!(following(&children, 5).is_empty(), "not one of them");
    }
}
