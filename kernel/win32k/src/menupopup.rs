//! Les menus déroulants (`menu.c` de win32k, ReactOS épinglé, comme
//! spécification) : leur mise en page ([`layout`] : MENU_PopupMenuCalcSize,
//! MENU_CalcItemSize), leur fenêtre (la classe #32768, à procédure du serveur :
//! [`window_proc`], PopupMenuWndProc) et leur dessin ([`popup_ops`] :
//! MENU_DrawPopupMenu, MENU_DrawMenuItem).
//!
//! Un item d'un menu déroulant : la place d'une coche (SM_CXMENUCHECK, sauf
//! MNS_NOCHECK), quatre pixels et un caractère, son texte, la place de la
//! flèche d'un sous-menu (OBM_MNARROW) ; le texte qui suit une tabulation (un
//! raccourci) s'aligne sur celui des autres items de sa colonne (`dxTab`).
//! Un item de MF_MENUBREAK commence une colonne. Les places sont dans la zone
//! cliente de la fenêtre du menu, que son cadre (WS_EX_DLGMODALFRAME) entoure
//! de SM_CXDLGFRAME.
//!
//! Le dessin : le fond COLOR_MENU ; l'item surligné en COLOR_HIGHLIGHT, son
//! texte en COLOR_HIGHLIGHTTEXT ; grisé, en relief ; coché, la coche (ou la
//! puce de MFT_RADIOCHECK) de Marlett ; un sous-menu, la flèche de Marlett ;
//! un séparateur, un sillon (EDGE_ETCHED).
//!
//! Les glyphes du menu système (HBMMENU_POPUP_RESTORE, _MINIMIZE, _MAXIMIZE,
//! _CLOSE : MENU_DrawPopupGlyph) : la place d'un bitmap de SM_CXSIZE - 2 ×
//! SM_CYSIZE - 4 avant la coche (deux places de coche après lui), le symbole
//! de Marlett (2, 0, 1, r) dedans ; avec MNS_CHECKORBMP, le texte de tous les
//! items du menu commence après le plus large d'entre eux (`cxTextAlign`).
//!
//! Les items dessinés par leur propriétaire (MFT_OWNERDRAW) : la fenêtre
//! propriétaire du menu (`spwndNotify`, celle du suivi) donne leur taille
//! (WM_MEASUREITEM, [`measure_item`] : la hauteur proposée est celle de
//! GetDialogBaseUnits ; l'item a la largeur rendue et deux caractères de
//! plus, comme MENU_CalcItemSize) et les dessine (WM_DRAWITEM,
//! [`draw_item_struct`] : `hwndItem` est le menu, le DC celui de la zone
//! cliente de la fenêtre du menu, avec la police des menus et les couleurs
//! de l'item) ; le noyau peint le fond avant, et la flèche d'un sous-menu
//! après ([`owner_arrow_ops`]).
//!
//! Pas encore : les autres items à bitmap, les menus trop hauts pour l'écran
//! (les flèches de défilement), le fond d'un MENUINFO (`hbrBack`), le rappel
//! SETOBM (la taille de la flèche est celle du bitmap OBM_MNARROW du `user32`
//! de ReactOS épinglé). Un changement de sélection repeint tout le menu : ses
//! items dessinés par leur propriétaire reçoivent ODA_DRAWENTIRE, là où
//! MENU_SelectItem ne redessine que les deux items qui changent
//! (ODA_SELECT).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::menu::{hbmmenu, item_kind, mf, mfs, mft, mnf, mns, wm};
use abi::user::{
    color, oda, ods, odt, sm, DrawItemStruct32, MeasureItemStruct32, Rect32, DCX_USESTYLE, MA_NOACTIVATE, WM_CREATE,
    WM_DRAWITEM, WM_ERASEBKGND, WM_MEASUREITEM, WM_MOUSEACTIVATE, WM_NCCALCSIZE, WM_NCCREATE, WM_NCDESTROY,
    WM_NCHITTEST, WM_NCPAINT, WM_PAINT,
};
use hal::sync::KSpinLock;

use crate::gdi::dib::{ColorRef, Rect};
use crate::gdi::draw::{draw_edge, Op, BF_LEFT, BF_TOP, EDGE_ETCHED};
use crate::menu::Item;
use crate::menubar::{strip_prefix, text_ops, Align, MenuFont};
use crate::nonclient::{marlett, square_in, Layout};
use crate::window::{LParam, Window};

/// La largeur de la flèche d'un sous-menu : OBM_MNARROW, 6 × 9 pixels dans
/// les ressources du `user32` de ReactOS épinglé (le rappel SETOBM la
/// donnerait à win32k).
pub const ARROW_WIDTH: i32 = 6;
/// MENU_COL_SPACE : les pixels entre deux colonnes.
const COL_SPACE: i32 = 4;

/// Le symbole de Marlett du glyphe `bitmap` du menu système
/// (MENU_DrawPopupGlyph) ; `None` pour un autre bitmap.
fn popup_glyph(bitmap: u32) -> Option<char> {
    match bitmap {
        hbmmenu::POPUP_RESTORE => Some('2'),
        hbmmenu::POPUP_MINIMIZE => Some('0'),
        hbmmenu::POPUP_MAXIMIZE => Some('1'),
        hbmmenu::POPUP_CLOSE => Some('r'),
        _ => None,
    }
}

/// MENU_GetBitmapItemSize d'un glyphe du menu système : SM_CXSIZE - 2 ×
/// SM_CYSIZE - 4.
fn glyph_size(m: &impl Fn(usize) -> i32) -> (i32, i32) {
    (m(sm::CXSIZE) - 2, m(sm::CYSIZE) - 4)
}

/// IS_STRING_ITEM : un item de texte (ni bitmap, ni dessiné par
/// l'application, ni séparateur).
fn is_string(item: &Item) -> bool {
    item_kind(item.f_type) == mft::STRING
}

/// MENU_CalcItemSize pour un menu déroulant : l'item `item` commence en
/// (`x`, `y`) ; sa droite et son bas, son `dxTab`. Un item dessiné par son
/// propriétaire a la taille que `owner` rend (WM_MEASUREITEM), et deux
/// caractères de plus en largeur.
fn calc_item(
    item: &mut Item,
    (x, y): (i32, i32),
    no_check: bool,
    font: &MenuFont,
    m: &impl Fn(usize) -> i32,
    owner: &impl Fn(&Item) -> (i32, i32),
) -> (i32, i32) {
    item.x = x as u32;
    item.y = y as u32;
    if item.f_type & mft::OWNERDRAW != 0 {
        let (width, height) = owner(item);
        return (x + width + 2 * font.char_width, y + height);
    }
    let (mut right, mut bottom) = (x, y);
    if item.f_type & mft::SEPARATOR != 0 {
        bottom += m(sm::CYMENUSIZE) / 2;
        right += ARROW_WIDTH + font.char_width;
        item.dx_tab = 0;
        return (right, bottom);
    }
    let mut height = 0;
    if popup_glyph(item.bitmap).is_some() {
        // A glyph of the window menu, then two check marks' room.
        let (width, glyph_height) = glyph_size(m);
        right += width + 2;
        height = glyph_height + 2;
        if !no_check {
            right += 2 * m(sm::CXMENUCHECK);
        }
    } else if !no_check {
        right += m(sm::CXMENUCHECK);
    }
    right += 4 + font.char_width;
    let mut tab = right;
    right += ARROW_WIDTH;
    if !item.text.is_empty() && item.f_type & mf::SYSMENU == 0 {
        let bold = item.f_state & mfs::DEFAULT != 0;
        let measure = |text: &[u16]| (font.measure)(&strip_prefix(text).0, bold);
        let (text_width, text_height) = match item.text.iter().position(|&unit| unit == u16::from(b'\t')) {
            Some(at) => {
                let (before, before_height) = measure(&item.text[..at]);
                let (after, after_height) = measure(&item.text[at + 1..]);
                tab += before;
                (before + font.char_width + after, before_height.max(after_height))
            }
            None => {
                let (width, text_height) = measure(&item.text);
                tab += width;
                (width, text_height)
            }
        };
        right += 2 + text_width;
        height = height.max((text_height + 2).max(font.char_height + 4));
    }
    item.dx_tab = tab as u32;
    bottom += height;
    (right, bottom)
}

/// MENU_PopupMenuCalcSize : les items d'un menu déroulant de haut en bas,
/// une colonne de plus à chaque MF_MENUBREAK ; chaque colonne prend la
/// largeur de son plus large item (les raccourcis alignés sur le plus long
/// texte). Rend la taille du menu (`cxMenu`, `cyMenu`) ; (0, 0) sans items.
/// `owner` mesure un item dessiné par son propriétaire ([`measure_item`]).
pub fn layout(
    items: &mut [Item],
    no_check: bool,
    font: &MenuFont,
    m: &impl Fn(usize) -> i32,
    owner: &impl Fn(&Item) -> (i32, i32),
) -> (i32, i32) {
    let (mut width, mut height) = (0, 0);
    let mut start = 0;
    while start < items.len() {
        let mut x = width;
        if items[start].f_type & (mft::MENUBREAK | mft::MENUBARBREAK) != 0 {
            x += COL_SPACE;
        }
        let mut y = 0;
        let (mut max_tab, mut max_tab_width) = (0, 0);
        let mut at = start;
        while at < items.len() {
            let item = &mut items[at];
            if at != start && item.f_type & (mft::MENUBREAK | mft::MENUBARBREAK) != 0 {
                break;
            }
            let (right, bottom) = calc_item(item, (x, y), no_check, font, m, owner);
            (item.cx, item.cy) = (right as u32, bottom as u32);
            width = width.max(right);
            y = bottom;
            if is_string(item) && item.dx_tab != 0 {
                max_tab = max_tab.max(item.dx_tab as i32);
                max_tab_width = max_tab_width.max(right - item.dx_tab as i32);
            }
            at += 1;
        }
        width = width.max(max_tab + max_tab_width);
        for item in &mut items[start..at] {
            item.cx = width as u32;
            if is_string(item) && item.dx_tab != 0 {
                item.dx_tab = max_tab as u32;
            }
        }
        height = height.max(y);
        start = at;
    }
    (width, height)
}

/// Un item d'un menu déroulant, de quoi le dessiner (dans les coordonnées de
/// sa fenêtre).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PopupItem {
    pub rect: Rect,
    pub text: Vec<u16>,
    pub f_type: u32,
    pub f_state: u32,
    /// Il ouvre un sous-menu (la flèche).
    pub submenu: bool,
    /// Son bitmap (`hbmp`), un handle ou un HBMMENU_*.
    pub bitmap: u32,
    /// Où commence son raccourci (`dxTab`).
    pub dx_tab: i32,
    /// Son identifiant (`wID`) et sa donnée (`dwItemData`), pour son
    /// propriétaire.
    pub id: u32,
    pub data: u32,
}

/// Les couleurs du texte et du fond d'un item de menu déroulant dans l'état
/// `f_state` (MENU_DrawMenuItem) : surligné, COLOR_HIGHLIGHTTEXT sur
/// COLOR_HIGHLIGHT ; sinon, COLOR_MENUTEXT sur COLOR_MENU ; grisé, le texte
/// en COLOR_GRAYTEXT.
fn item_colors(f_state: u32) -> (usize, usize) {
    let grayed = f_state & mf::GRAYED != 0;
    let text = |normal| if grayed { color::GRAYTEXT } else { normal };
    if f_state & mf::HILITE != 0 {
        (text(color::HIGHLIGHTTEXT), color::HIGHLIGHT)
    } else {
        (text(color::MENUTEXT), color::MENU)
    }
}

/// Le MEASUREITEMSTRUCT de WM_MEASUREITEM pour l'item `item`
/// (MENU_CalcItemSize) : ODT_MENU, son identifiant et sa donnée, la hauteur
/// `height` proposée (celle de GetDialogBaseUnits), une largeur nulle.
pub fn measure_item_struct(item: &Item, height: i32) -> MeasureItemStruct32 {
    MeasureItemStruct32 {
        ctl_type: odt::MENU,
        ctl_id: 0,
        item_id: item.id,
        item_width: 0,
        item_height: height as u32,
        item_data: item.data,
    }
}

/// WM_MEASUREITEM : la taille de l'item `item`, qu'un propriétaire
/// dessine, demandée à `owner` (la largeur et la hauteur que sa procédure
/// écrit) ; sans propriétaire ou si l'envoi échoue, la proposition (largeur
/// nulle, hauteur de GetDialogBaseUnits).
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir. Envoie un message (rappel, ou un autre
/// thread).
pub fn measure_item(owner: Option<&Arc<Window>>, item: &Item) -> (i32, i32) {
    let proposed = measure_item_struct(item, crate::gdi::fontobj::dialog_base_height());
    let mut bytes = proposed.as_bytes();
    if let Some(owner) = owner {
        let lparam = LParam::Buffer { bytes: &mut bytes, write_back: true };
        let _ = crate::window::send_message(owner, WM_MEASUREITEM, 0, lparam);
    }
    let answer = MeasureItemStruct32::from_bytes(&bytes);
    (answer.item_width as i32, answer.item_height as i32)
}

/// Le DRAWITEMSTRUCT de WM_DRAWITEM pour l'item `item` du menu `menu` (de
/// drapeaux `menu_flags`, MNF_*) à dessiner dans `hdc`, en `rect` (dans la
/// zone cliente de la fenêtre du menu) : ODT_MENU, `action` (ODA_*), son état
/// (ODS_CHECKED, ODS_DEFAULT, ODS_DISABLED, ODS_GRAYED avec ODS_DISABLED,
/// ODS_SELECTED s'il est surligné, ODS_NOACCEL sans MNF_UNDERLINE,
/// ODS_INACTIVE avec MNF_INACTIVE), `hwndItem` le menu (MENU_DrawMenuItem).
pub fn draw_item_struct(
    item: &PopupItem,
    menu: u32,
    menu_flags: u32,
    action: u32,
    hdc: u32,
    rect: Rect,
) -> DrawItemStruct32 {
    let mut state = 0;
    for (flag, ods) in [
        (mf::CHECKED, ods::CHECKED),
        (mf::DEFAULT, ods::DEFAULT),
        (mf::DISABLED, ods::DISABLED),
        (mf::GRAYED, ods::GRAYED | ods::DISABLED),
        (mf::HILITE, ods::SELECTED),
    ] {
        if item.f_state & flag != 0 {
            state |= ods;
        }
    }
    if menu_flags & mnf::UNDERLINE == 0 {
        state |= ods::NOACCEL;
    }
    if menu_flags & mnf::INACTIVE != 0 {
        state |= ods::INACTIVE;
    }
    DrawItemStruct32 {
        ctl_type: odt::MENU,
        ctl_id: 0,
        item_id: item.id,
        item_action: action,
        item_state: state,
        hwnd_item: menu,
        hdc,
        rc_item: Rect32 { left: rect.left, top: rect.top, right: rect.right, bottom: rect.bottom },
        item_data: item.data,
    }
}

/// Le texte `text` d'un item dans `rect`, aligné selon `align`, grisé en
/// relief s'il le faut ; faux sans la police.
#[expect(clippy::too_many_arguments, reason = "the text, its place and its colours")]
fn item_text(
    text: &[u16],
    bold: bool,
    rect: Rect,
    align: Align,
    color: ColorRef,
    (grayed, hilite): (bool, bool),
    c: &impl Fn(usize) -> ColorRef,
    layout: Layout,
    ops: &mut Vec<Op>,
) -> bool {
    let (shown, underline) = strip_prefix(text);
    let mut painted = true;
    let mut color = color;
    if grayed {
        if !hilite {
            let raised = Rect::new(rect.left + 1, rect.top + 1, rect.right + 1, rect.bottom + 1);
            painted &= text_ops(&shown, underline, bold, raised, align, c(color::BTNHIGHLIGHT), layout, ops);
        }
        color = c(color::BTNSHADOW);
    }
    painted && text_ops(&shown, underline, bold, rect, align, color, layout, ops)
}

/// MENU_DrawPopupMenu et MENU_DrawMenuItem : le fond de la zone cliente
/// `client` (COLOR_MENU), puis chaque item d'un menu de style `menu_flags`
/// (MNS_NOCHECK, MNS_CHECKORBMP) : surligné, son fond en COLOR_HIGHLIGHT ; la
/// coche (ou la puce) s'il est coché, son glyphe du menu système, la flèche
/// s'il ouvre un sous-menu, son texte et son raccourci ; un séparateur, un
/// sillon. Rend faux si la police manquait.
pub fn popup_ops(
    client: Rect,
    items: &[PopupItem],
    menu_flags: u32,
    c: &impl Fn(usize) -> ColorRef,
    m: &impl Fn(usize) -> i32,
    layout: Layout,
    ops: &mut Vec<Op>,
) -> bool {
    let mut painted = true;
    let no_check = menu_flags & mns::NOCHECK != 0;
    let check_or_bitmap = menu_flags & mns::CHECKORBMP != 0;
    let glyph_width = glyph_size(m).0;
    // Menu->cxTextAlign: the widest bitmap of the menu.
    let text_align = if items.iter().any(|item| popup_glyph(item.bitmap).is_some()) { glyph_width } else { 0 };
    ops.push(Op::Fill(client, c(color::MENU)));
    for item in items {
        if item.f_type & (mft::OWNERDRAW | mf::SYSMENU) != 0 {
            continue;
        }
        let rect = item.rect;
        let hilite = item.f_state & mf::HILITE != 0;
        let grayed = item.f_state & mf::GRAYED != 0;
        ops.push(Op::Fill(rect, c(if hilite { color::HIGHLIGHT } else { color::MENU })));
        if item.f_type & mft::MENUBARBREAK != 0 {
            let mut line = Rect::new(rect.left - 3, client.top + 3, rect.left - 1, client.bottom - 3);
            draw_edge(&mut line, EDGE_ETCHED, BF_LEFT, c, ops);
        }
        if item.f_type & mft::SEPARATOR != 0 {
            let top = (rect.top + rect.bottom) / 2 - 1;
            let mut line = Rect::new(rect.left + 1, top, rect.right - 1, rect.bottom);
            draw_edge(&mut line, EDGE_ETCHED, BF_TOP, c, ops);
            continue;
        }
        let color = c(item_colors(item.f_state).0);
        let check = m(sm::CXMENUCHECK);
        let checked = !no_check && item.f_state & mf::CHECKED != 0;
        if checked {
            let symbol = if item.f_type & mft::RADIOCHECK != 0 { 'h' } else { 'a' };
            let cell = square_in(Rect::new(rect.left, rect.top, rect.left + check, rect.bottom));
            painted &= marlett(cell, symbol, color, 0, rect, layout, ops);
        }
        if let Some(symbol) = popup_glyph(item.bitmap).filter(|_| !(checked && check_or_bitmap)) {
            // MENU_DrawPopupGlyph: in the bitmap's room less two pixels, a
            // raised shadow when grayed.
            let left = if check_or_bitmap || no_check { rect.left } else { rect.left + check + 2 };
            let cell = Rect::new(left + 2, rect.top + 2, left + glyph_width - 2, rect.bottom - 2);
            if grayed && !hilite {
                painted &= marlett(cell, symbol, c(color::HIGHLIGHTTEXT), 1, rect, layout, ops);
            }
            painted &= marlett(cell, symbol, color, 0, rect, layout, ops);
        }
        if item.submenu {
            let cell = square_in(Rect::new(rect.right - check, rect.top, rect.right, rect.bottom));
            painted &= marlett(cell, '8', color, 0, rect, layout, ops);
        }
        if item.text.is_empty() {
            continue;
        }
        let mut text_rect = rect;
        text_rect.left += 4 + if no_check { 0 } else { check };
        text_rect.left += if check_or_bitmap { (text_align - check).max(0) } else { text_align };
        text_rect.right -= ARROW_WIDTH;
        text_rect.bottom -= 1;
        let bold = item.f_state & mfs::DEFAULT != 0;
        let end =
            item.text.iter().position(|&unit| unit == u16::from(b'\t') || unit == 0x08).unwrap_or(item.text.len());
        let shape = (grayed, hilite);
        painted &= item_text(&item.text[..end], bold, text_rect, Align::Left, color, shape, c, layout, ops);
        if end < item.text.len() {
            let mut shortcut = text_rect;
            let align = if item.text[end] == u16::from(b'\t') {
                shortcut.left = item.dx_tab;
                Align::Left
            } else {
                shortcut.right = item.dx_tab;
                Align::Right
            };
            painted &= item_text(&item.text[end + 1..], bold, shortcut, align, color, shape, c, layout, ops);
        }
    }
    painted
}

/// Après WM_DRAWITEM, ce que le noyau dessine encore d'un item que son
/// propriétaire dessine (MENU_DrawMenuItem) : la flèche d'un sous-menu, dans
/// la place d'une coche à sa droite, de la couleur de son texte. Rend faux
/// si la police manquait.
pub fn owner_arrow_ops(
    items: &[PopupItem],
    c: &impl Fn(usize) -> ColorRef,
    m: &impl Fn(usize) -> i32,
    layout: Layout,
    ops: &mut Vec<Op>,
) -> bool {
    let mut painted = true;
    for item in items.iter().filter(|item| item.f_type & mft::OWNERDRAW != 0 && item.submenu) {
        let rect = item.rect;
        let cell = square_in(Rect::new(rect.right - m(sm::CXMENUCHECK), rect.top, rect.right, rect.bottom));
        painted &= marlett(cell, '8', c(item_colors(item.f_state).0), 0, rect, layout, ops);
    }
    painted
}

/// Une fenêtre de menu déroulant montrée : son menu (`POPUPMENU.spmenu`) et
/// la fenêtre propriétaire (`spwndNotify`).
#[derive(Clone, Copy)]
struct Popup {
    hwnd: u32,
    menu: u32,
    owner: u32,
}

/// Les fenêtres des menus déroulants montrés.
static POPUPS: KSpinLock<Vec<Popup>> = KSpinLock::new(Vec::new());

/// La fenêtre `hwnd` montre le menu `menu` pour la fenêtre `owner`
/// (MENU_InitPopup).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn register(hwnd: u32, menu: u32, owner: u32) {
    let mut popups = POPUPS.lock();
    popups.retain(|popup| popup.hwnd != hwnd);
    popups.push(Popup { hwnd, menu, owner });
}

/// Le menu que montre la fenêtre `hwnd` (MN_GETHMENU).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn menu_of(hwnd: u32) -> Option<u32> {
    POPUPS.lock().iter().find(|popup| popup.hwnd == hwnd).map(|popup| popup.menu)
}

/// La propriétaire du menu que montre la fenêtre `hwnd` (`spwndNotify`) :
/// elle mesure et dessine ses items dessinés par leur propriétaire.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn owner_of(hwnd: u32) -> Option<u32> {
    POPUPS.lock().iter().find(|popup| popup.hwnd == hwnd).map(|popup| popup.owner)
}

/// Les items du menu de la fenêtre `window` (un menu déroulant) dans ses
/// coordonnées, et sa zone cliente.
fn items_of(window: &Window, menu: u32) -> Option<(Rect, Vec<PopupItem>, u32)> {
    let state = crate::menu::state(menu)?;
    let window_state = window.state();
    let (dx, dy) =
        (window_state.client.left - window_state.window.left, window_state.client.top - window_state.window.top);
    let client = Rect::new(
        dx,
        dy,
        dx + window_state.client.right - window_state.client.left,
        dy + window_state.client.bottom - window_state.client.top,
    );
    let items = state
        .items
        .iter()
        .map(|item| PopupItem {
            rect: Rect::new(item.x as i32 + dx, item.y as i32 + dy, item.cx as i32 + dx, item.cy as i32 + dy),
            text: item.text.clone(),
            f_type: item.f_type,
            f_state: item.f_state,
            submenu: item.submenu != 0,
            bitmap: item.bitmap,
            dx_tab: item.dx_tab as i32 + dx,
            id: item.id,
            data: item.data,
        })
        .collect();
    Some((client, items, state.flags))
}

/// MENU_DrawMenuItem des items de `items` (du menu `menu`, de drapeaux
/// `menu_flags`, montré dans la zone cliente `client` de `window`) que leur
/// propriétaire dessine : un DC de la zone cliente, avec la police des menus
/// (MENU_DrawPopupMenu) ; pour chacun, les couleurs de son état, puis
/// WM_DRAWITEM à la propriétaire du menu ; enfin la flèche d'un sous-menu.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir. Envoie des messages (rappels, ou un autre
/// thread).
fn draw_owner_items(window: &Window, menu: u32, client: Rect, items: &[PopupItem], menu_flags: u32) {
    let owned = || items.iter().filter(|item| item.f_type & mft::OWNERDRAW != 0);
    if owned().next().is_none() {
        return;
    }
    let Some(owner) = owner_of(window.handle).and_then(crate::window::get) else { return };
    let Ok(hdc) = crate::dce::get_dc_ex(window, None, DCX_USESTYLE) else { return };
    if let Some(dc) = crate::gdi::dc::lock(hdc) {
        let _ = crate::gdi::dc::select_font(&dc, crate::gdi::fontobj::menu_font());
    }
    let c = crate::paint::system_color;
    for item in owned() {
        let (text, background) = item_colors(item.f_state);
        if let Some(dc) = crate::gdi::dc::lock(hdc) {
            let _ = crate::gdi::dc::set_text_colors(&dc, c(text).0, c(background).0);
        }
        let r = item.rect;
        let rect = Rect::new(r.left - client.left, r.top - client.top, r.right - client.left, r.bottom - client.top);
        let mut bytes = draw_item_struct(item, menu, menu_flags, oda::DRAWENTIRE, hdc, rect).as_bytes();
        let lparam = LParam::Buffer { bytes: &mut bytes, write_back: false };
        let _ = crate::window::send_message(&owner, WM_DRAWITEM, 0, lparam);
    }
    crate::dce::release_dc(hdc);
    let mut ops = Vec::new();
    owner_arrow_ops(items, &c, &crate::metrics::get, &crate::font::text_run_named, &mut ops);
    crate::paint::draw_frame_ops(window, &window.state(), &ops);
}

/// MENU_DrawPopupMenu : la zone cliente de la fenêtre `window` d'un menu
/// déroulant, peinte à l'écran là où elle se voit ; ses items dessinés par
/// leur propriétaire, par lui ([`draw_owner_items`]).
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir (les polices). Envoie des messages.
pub fn paint(window: &Window) {
    let Some(menu) = menu_of(window.handle) else { return };
    let Some((client, items, menu_flags)) = items_of(window, menu) else { return };
    let mut ops = Vec::new();
    let painted = popup_ops(
        client,
        &items,
        menu_flags,
        &crate::paint::system_color,
        &crate::metrics::get,
        &crate::font::text_run_named,
        &mut ops,
    );
    if !painted {
        static REPORTED: AtomicBool = AtomicBool::new(false);
        if !REPORTED.swap(true, Ordering::Relaxed) {
            log::warn!("win32k: a popup menu's text and symbols without their fonts");
        }
    }
    crate::paint::draw_frame_ops(window, &window.state(), &ops);
    draw_owner_items(window, menu, client, &items, menu_flags);
}

/// Le RECT au début de `bytes`.
fn rect_of(bytes: &[u8]) -> Option<Rect> {
    let word = |at: usize| Some(i32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    Some(Rect::new(word(0)?, word(4)?, word(8)?, word(12)?))
}

/// PopupMenuWndProc, la procédure du serveur de la classe #32768 :
/// WM_NCCREATE pose sa FNID ; sa zone cliente est celle de son style (son
/// cadre) ; WM_PAINT peint le menu, WM_ERASEBKGND n'efface rien ; elle ne
/// s'active pas à la souris ; MN_GETHMENU rend son menu ; WM_NCDESTROY
/// l'oublie.
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn window_proc(window: &Window, message: u32, wparam: u32, lparam: &mut LParam<'_>) -> u32 {
    match message {
        WM_NCCREATE => {
            crate::window::set_fnid(window, abi::user::FNID_MENU);
            1
        }
        WM_CREATE => 0,
        WM_NCCALCSIZE => {
            let LParam::Buffer { bytes, .. } = lparam else { return 0 };
            let Some(rect) = rect_of(bytes) else { return 0 };
            let state = window.state();
            let class_style = window.class.as_ref().map_or(0, |class| class.info.style);
            let calc = crate::defwnd::nc_calc_size(
                state.style,
                state.ex_style,
                class_style,
                wparam != 0,
                &|_| None,
                rect,
                &crate::metrics::get,
            );
            let client = calc.client;
            for (at, word) in [client.left, client.top, client.right, client.bottom].iter().enumerate() {
                bytes[4 * at..4 * at + 4].copy_from_slice(&word.to_le_bytes());
            }
            calc.result
        }
        WM_NCPAINT => {
            crate::paint::nc_paint(window, wparam);
            0
        }
        WM_ERASEBKGND => 1,
        WM_PAINT => {
            crate::window::change(window, |state| {
                state.begin_paint();
            });
            paint(window);
            crate::window::change(window, |state| state.painting = Rect::default());
            0
        }
        WM_MOUSEACTIVATE => MA_NOACTIVATE,
        WM_NCHITTEST => {
            let LParam::Value(value) = *lparam else { return 0 };
            let state = window.state();
            let point = (i32::from(value as u16 as i16), i32::from((value >> 16) as u16 as i16));
            crate::defwnd::nc_hit_test(
                state.style,
                state.ex_style,
                false,
                false,
                state.window,
                state.client,
                point,
                &crate::metrics::get,
            )
        }
        wm::MN_GETHMENU => menu_of(window.handle).unwrap_or(0),
        WM_NCDESTROY => {
            POPUPS.lock().retain(|popup| popup.hwnd != window.handle);
            0
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::font::{Named, Quality, TextRun};

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    fn metric(index: usize) -> i32 {
        match index {
            sm::CYMENUSIZE => 18,
            sm::CXMENUCHECK => 13,
            sm::CXSIZE | sm::CYSIZE => 18,
            _ => 0,
        }
    }

    /// Six pixels a character, 13 high.
    fn measure(text: &[u16], _bold: bool) -> (i32, i32) {
        (text.len() as i32 * 6, 13)
    }

    fn font() -> MenuFont<'static> {
        MenuFont { measure: &measure, char_width: 6, char_height: 13 }
    }

    fn item(text: &str, f_type: u32) -> Item {
        Item { text: wide(text), f_type, ..Item::default() }
    }

    /// No item drawn by its owner here.
    fn no_owner(item: &Item) -> (i32, i32) {
        panic!("the owner asked for {item:?}")
    }

    fn places(items: &[Item]) -> Vec<(u32, u32, u32, u32, u32)> {
        items.iter().map(|item| (item.x, item.y, item.cx, item.cy, item.dx_tab)).collect()
    }

    #[test]
    fn items_go_down_one_column_as_wide_as_the_widest() {
        let mut items = [item("&Open", 0), item("", mft::SEPARATOR), item("E&xit", 0)];
        let size = layout(&mut items, false, &font(), &metric, &no_owner);
        // Open: 13 (check) + 4 + 6, its text from there (23); 6 (arrow), 2,
        // 24 of text: 55; 17 high (13 + 4); the separator 9.
        assert_eq!(places(&items), [(0, 0, 55, 17, 47), (0, 17, 55, 26, 0), (0, 26, 55, 43, 47)]);
        assert_eq!(size, (55, 43));
    }

    /// The window menu: Restore has its glyph's room (16 + 2) and two check
    /// marks' room before its text; Move, without a glyph, one.
    #[test]
    fn a_glyph_of_the_window_menu_takes_its_room() {
        let restore = Item { bitmap: hbmmenu::POPUP_RESTORE, ..item("&Restore", 0) };
        let mut items = [restore, item("&Move", 0)];
        let size = layout(&mut items, false, &font(), &metric, &no_owner);
        // Restore: 18 + 26 + 4 + 6 = 54, then 6 (arrow), 2, 42 of text: 104;
        // 17 high (the text's 13 + 4, more than the glyph's 14 + 2).
        // Move: 13 + 4 + 6 = 23, 6, 2, 24: 55. Both 104 wide, their text
        // after 96 (54 + 42).
        assert_eq!(places(&items), [(0, 0, 104, 17, 96), (0, 17, 104, 34, 96)]);
        assert_eq!(size, (104, 34));
        assert_eq!(popup_glyph(hbmmenu::POPUP_CLOSE), Some('r'));
        assert_eq!(popup_glyph(hbmmenu::POPUP_MINIMIZE), Some('0'));
        assert_eq!(popup_glyph(hbmmenu::POPUP_MAXIMIZE), Some('1'));
        assert_eq!(popup_glyph(hbmmenu::MBAR_CLOSE), None, "a menu bar's button: not here");
    }

    #[test]
    fn shortcuts_line_up_after_the_longest_text() {
        let mut items = [item("&Open\tCtrl+O", 0), item("Save &As...\tF12", 0)];
        let size = layout(&mut items, false, &font(), &metric, &no_owner);
        // Open: dxTab 23 + 24; Save As...: 23 + 60 = 83; widths 23 + 6 + 2 +
        // (24 + 6 + 36) = 97 and 23 + 6 + 2 + (60 + 6 + 18) = 115; the column
        // as wide as the longest tab and widest shortcut: 83 + (97 - 47).
        assert_eq!(items.iter().map(|item| item.dx_tab).collect::<Vec<_>>(), [83, 83]);
        assert_eq!(size, (133, 34));
    }

    #[test]
    fn a_menu_break_starts_a_column() {
        let mut items = [item("One", 0), item("Two", mft::MENUBREAK), item("Three", 0)];
        let size = layout(&mut items, true, &font(), &metric, &no_owner);
        // MNS_NOCHECK: 4 + 6, the text, 6, 2: One 36 wide; the second column
        // from 40 (4 between), Three 48 wide, the shortcuts of the column
        // after its longest text (80).
        assert_eq!(places(&items)[..2], [(0, 0, 36, 17, 28), (40, 0, 88, 17, 80)]);
        assert_eq!(items[2].y, 17);
        assert_eq!(size, (88, 34));
        assert_eq!(layout(&mut [], false, &font(), &metric, &no_owner), (0, 0));
    }

    fn no_fonts(_: Named, _: i32, _: &[u16], _: Option<i32>, _: Quality) -> Option<TextRun> {
        None
    }

    #[test]
    fn a_hilited_item_a_separator_and_a_checked_item() {
        let palette = |index: usize| ColorRef(index as u32);
        let items = [
            PopupItem {
                rect: Rect::new(3, 3, 58, 20),
                text: wide("&Open"),
                f_type: 0,
                f_state: mf::HILITE,
                submenu: false,
                bitmap: 0,
                dx_tab: 50,
                id: 0,
                data: 0,
            },
            PopupItem {
                rect: Rect::new(3, 20, 58, 29),
                text: Vec::new(),
                f_type: mft::SEPARATOR,
                f_state: 0,
                submenu: false,
                bitmap: 0,
                dx_tab: 0,
                id: 0,
                data: 0,
            },
        ];
        let mut ops = Vec::new();
        assert!(!popup_ops(Rect::new(3, 3, 58, 46), &items, 0, &palette, &metric, &no_fonts, &mut ops));
        assert_eq!(ops[0], Op::Fill(Rect::new(3, 3, 58, 46), ColorRef(color::MENU as u32)));
        assert_eq!(ops[1], Op::Fill(Rect::new(3, 3, 58, 20), ColorRef(color::HIGHLIGHT as u32)), "hilited");
        assert_eq!(ops[2], Op::Fill(Rect::new(3, 20, 58, 29), ColorRef(color::MENU as u32)));
        let shadow = ColorRef(color::BTNSHADOW as u32);
        assert!(
            ops[3..].iter().any(|op| matches!(op, Op::Fill(r, c) if *c == shadow && r.top == 23 && r.left == 4)),
            "the separator's groove, from its middle less one"
        );
    }

    /// MENU_CalcItemSize: an item that its owner draws is as wide as the
    /// owner says and two characters more, as high as it says; it starts a
    /// column like any item, and the column takes its widest item.
    #[test]
    fn an_owner_drawn_item_takes_the_size_its_owner_gives() {
        let asked = core::cell::RefCell::new(Vec::new());
        let owner = |item: &Item| {
            asked.borrow_mut().push(item.id);
            if item.f_type & mft::SEPARATOR != 0 {
                (30, 5)
            } else {
                (60, 20)
            }
        };
        let drawn = Item { id: 0x8041, data: 0x162_DBB8, ..item("", mft::OWNERDRAW) };
        let separator = Item { id: 0, ..item("", mft::OWNERDRAW | mft::SEPARATOR) };
        let mut items = [drawn, item("&Open", 0), separator];
        let size = layout(&mut items, false, &font(), &metric, &owner);
        assert_eq!(*asked.borrow(), [0x8041, 0], "the owner measures its two items, the separator too");
        // 60 + 2 * 6 = 72 wide, 20 high; Open (55 wide, 17 high) under it;
        // the separator its owner's 30 + 12 wide and 5 high.
        assert_eq!(places(&items), [(0, 0, 72, 20, 0), (0, 20, 72, 37, 47), (0, 37, 72, 42, 0)]);
        assert_eq!(size, (72, 42));
    }

    #[test]
    fn the_owner_is_asked_for_a_menu_item_with_the_dialog_height() {
        let drawn = Item { id: 0x8041, data: 0x162_DBB8, ..item("", mft::OWNERDRAW) };
        let asked = measure_item_struct(&drawn, 16);
        assert_eq!(
            asked,
            MeasureItemStruct32 {
                ctl_type: odt::MENU,
                ctl_id: 0,
                item_id: 0x8041,
                item_width: 0,
                item_height: 16,
                item_data: 0x162_DBB8
            }
        );
        assert_eq!(MeasureItemStruct32::from_bytes(&asked.as_bytes()), asked);
        assert_eq!(&asked.as_bytes()[8..12], &0x8041u32.to_le_bytes(), "itemID");
        assert_eq!(&asked.as_bytes()[16..20], &16u32.to_le_bytes(), "itemHeight");
    }

    fn owner_drawn(f_state: u32, submenu: bool) -> PopupItem {
        PopupItem {
            rect: Rect::new(3, 23, 103, 43),
            text: Vec::new(),
            f_type: mft::OWNERDRAW,
            f_state,
            submenu,
            bitmap: 0,
            dx_tab: 0,
            id: 0x8042,
            data: 0x162_DDD0,
        }
    }

    /// MENU_DrawMenuItem: ODT_MENU, the item's identifier and data, the menu
    /// as `hwndItem`, the DC and the rectangle; its state in ODS_*.
    #[test]
    fn the_owner_draws_an_item_in_its_state() {
        let item = owner_drawn(mf::HILITE | mf::CHECKED | mf::GRAYED | mf::DEFAULT, false);
        let rect = Rect::new(0, 20, 100, 40);
        let draw = draw_item_struct(&item, 0x3011A, mnf::POPUP, oda::DRAWENTIRE, 0x0101_0042, rect);
        assert_eq!(
            draw,
            DrawItemStruct32 {
                ctl_type: odt::MENU,
                ctl_id: 0,
                item_id: 0x8042,
                item_action: oda::DRAWENTIRE,
                item_state: ods::SELECTED | ods::CHECKED | ods::GRAYED | ods::DISABLED | ods::DEFAULT | ods::NOACCEL,
                hwnd_item: 0x3011A,
                hdc: 0x0101_0042,
                rc_item: Rect32 { left: 0, top: 20, right: 100, bottom: 40 },
                item_data: 0x162_DDD0,
            }
        );
        let bytes = draw.as_bytes();
        assert_eq!(&bytes[20..24], &0x3011Au32.to_le_bytes(), "hwndItem: the menu");
        assert_eq!(&bytes[32..36], &20u32.to_le_bytes(), "rcItem.top");
        assert_eq!(&bytes[44..48], &0x162_DDD0u32.to_le_bytes(), "itemData");
        let plain = draw_item_struct(&owner_drawn(mf::DISABLED, false), 1, mnf::UNDERLINE | mnf::INACTIVE, 0, 0, rect);
        assert_eq!(plain.item_state, ods::DISABLED | ods::INACTIVE, "underlined: no ODS_NOACCEL");
    }

    /// One glyph a symbol, a pixel square, at the top of its cell.
    fn one_glyph(_: Named, height: i32, _: &[u16], _: Option<i32>, _: Quality) -> Option<TextRun> {
        let bitmap =
            alloc::sync::Arc::new(glyph::Bitmap { width: 1, height: 1, left: 0, top: 1, coverage: [255].into() });
        let metrics = glyph::Metrics { ascent: height, descent: 0, external_leading: 0, average_width: 1 };
        let glyphs = alloc::vec![crate::font::PlacedGlyph { x: 0, index: 0, bitmap }];
        Some(TextRun { glyphs, width: 1, metrics, truncated: false })
    }

    /// The kernel leaves an item that its owner draws to it, background
    /// included, and draws only the arrow of its submenu after it, in the
    /// colour of its text, in a check mark's room at its right.
    #[test]
    fn an_owner_drawn_item_is_left_to_its_owner_but_its_arrow() {
        let palette = |index: usize| ColorRef(index as u32);
        let items = [owner_drawn(mf::HILITE, true), owner_drawn(0, false)];
        let mut ops = Vec::new();
        assert!(popup_ops(Rect::new(3, 3, 103, 63), &items, 0, &palette, &metric, &no_fonts, &mut ops));
        assert_eq!(ops, [Op::Fill(Rect::new(3, 3, 103, 63), ColorRef(color::MENU as u32))], "the background only");
        let mut arrows = Vec::new();
        assert!(owner_arrow_ops(&items, &palette, &metric, &one_glyph, &mut arrows));
        assert_eq!(arrows.len(), 1, "the submenu's arrow only");
        let Op::Glyph { at, color, clip, .. } = &arrows[0] else { panic!("{arrows:?}") };
        // The cell: 103 - 13 to 103, squared in 23..43 (from 26).
        assert_eq!((*at, *color, *clip), ((90, 38), ColorRef(color::HIGHLIGHTTEXT as u32), Rect::new(3, 23, 103, 43)));
        assert!(!owner_arrow_ops(&items, &palette, &metric, &no_fonts, &mut Vec::new()), "without Marlett");
    }
}
