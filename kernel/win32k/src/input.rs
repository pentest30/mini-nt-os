//! Le clavier (02 §7.2 ; `keyboard.c`, `msgqueue.c`, `focus.c` de ReactOS,
//! comme spécification).
//!
//! Le thread d'entrée brute (RIT, `ntoskrnl::input`) lit le pilote du
//! clavier et remet chaque touche à [`process_keyboard_input`]
//! (UserProcessKeyboardInput) : son scan code, par les tables de la
//! disposition du thread au premier plan (ou de la première chargée),
//! devient une touche virtuelle ; l'état du clavier (gafAsyncKeyState :
//! enfoncée, basculée) change ([`AsyncKeys`]), puis un WM_KEYDOWN, WM_KEYUP,
//! WM_SYSKEYDOWN ou WM_SYSKEYUP ([`key_message`], ProcessKeyEvent) va à la
//! file du premier plan, pour sa fenêtre qui a le clavier (ou sa fenêtre
//! active).
//!
//! Le premier plan (gpqForeground) est la file du thread dont une fenêtre
//! de premier niveau a été activée en dernier ([`activate`],
//! co_IntSetForegroundWindow) : elle devient sa fenêtre active et celle qui
//! a le clavier ; l'ancienne fenêtre active du thread reçoit WM_NCACTIVATE
//! et WM_ACTIVATE inactifs, la nouvelle WM_NCACTIVATE, WM_ACTIVATE, puis
//! WM_SETFOCUS. Une fenêtre réduite s'active aussi (SetForegroundWindow, un
//! clic sur sa barre) ; personne n'a alors le clavier, et ses touches vont
//! à elle en touches système (Alt+Espace ouvre son menu, Entrée la
//! rétablit).
//!
//! Ces messages vont aux fenêtres dans leur thread : activer la fenêtre
//! d'un autre thread lui poste l'événement POSTEVENT_SAW
//! (WM_ASYNC_SETACTIVEWINDOW, [`activate_event`]), et le thread qui perd le
//! premier plan se désactive ([`deactivate_thread`], IntDeactivateWindow :
//! tout de suite si c'est le thread courant, sinon par l'événement
//! POSTEVENT_DAW) : sa fenêtre active reçoit WM_NCACTIVATE et WM_ACTIVATE
//! inactifs, il n'a plus ni fenêtre active ni clavier. Quand le premier plan
//! change de thread, les fenêtres de premier niveau des deux threads
//! reçoivent WM_ACTIVATEAPP ([`send_activate_app`]), chacune dans son
//! thread : celles du thread qui gagne le premier plan avant les messages de
//! sa fenêtre activée.
//!
//! SetFocus ([`set_focus`], co_UserSetFocus) donne le clavier à une autre
//! fenêtre du thread, après avoir activé sa fenêtre de premier niveau s'il
//! le faut.
//!
//! TranslateMessage ([`translate_message`], IntTranslateKbdMessage) poste
//! le caractère d'un WM_KEYDOWN (WM_CHAR, WM_DEADCHAR, ou leurs variantes
//! système) d'après l'état du clavier du thread ; ToUnicodeEx
//! ([`to_unicode_ex`]) traduit une touche selon un état donné.
//!
//! Une touche d'un raccourci (RegisterHotKey) devient WM_HOTKEY
//! (`crate::hotkey::process`) au lieu d'un message de touche.
//!
//! Chaque touche passe d'abord par les crochets WH_KEYBOARD_LL
//! ([`low_level_key`], co_CallLowLevelKeyboardHook ;
//! `crate::hook::call_low_level`), une fois l'état du clavier changé : s'ils
//! l'avalent, elle ne va à aucune fenêtre ; elle reste dans l'état du
//! clavier, et les raccourcis la voient encore (ProcessKeyEvent).
//!
//! Pas encore : les crochets WH_KEYBOARD, Alt + pavé
//! numérique, Alt + Tab, le changement de disposition par Alt + Maj, les
//! voyants, Impr. écran, SendInput, la règle du premier plan (CanForceFG,
//! LockSetForegroundWindow), une application qui refuse WM_NCACTIVATE pour
//! rester active, plusieurs bureaux d'entrée.

use alloc::sync::Arc;

use abi::kbd::{KeyboardInputData, KBDEXT, KBDNUMPAD, KEY_BREAK, KEY_E0, KEY_E1, KLLF_ALTGR};
use abi::user::vk::{
    VK_CLEAR, VK_CONTROL, VK_DECIMAL, VK_DELETE, VK_DOWN, VK_END, VK_F10, VK_HOME, VK_INSERT, VK_LCONTROL, VK_LEFT,
    VK_LMENU, VK_LSHIFT, VK_MENU, VK_NEXT, VK_NUMLOCK, VK_NUMPAD0, VK_PRIOR, VK_RCONTROL, VK_RIGHT, VK_RMENU,
    VK_RSHIFT, VK_SHIFT, VK_UP,
};
use abi::user::{
    llkhf, wh, KbdLlHookStruct32, Msg32, KF_ALTDOWN, KF_EXTENDED, KF_REPEAT, KF_UP, WA_ACTIVE, WA_INACTIVE,
    WM_ACTIVATE, WM_ACTIVATEAPP, WM_CHAR, WM_DEADCHAR, WM_KEYDOWN, WM_KEYUP, WM_KILLFOCUS, WM_NCACTIVATE, WM_SETFOCUS,
    WM_SYSCHAR, WM_SYSDEADCHAR, WM_SYSKEYDOWN, WM_SYSKEYUP, WNDS_ACTIVEFRAME, WS_CHILD, WS_DISABLED, WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_MINIMIZE, WS_POPUP, WS_VISIBLE,
};
use abi::user::{HWND_TOP, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE};
use hal::sync::KSpinLock;

use crate::gui::ThreadInfo;
use crate::kbdtables::{is_down, is_locked, to_unicode, KeyState, Tables, DOWN, LOCKED};
use crate::keyboard::KeyboardLayout;
use crate::queue::QueueEvent;
use crate::window::{LParam, Window};

/// L'état du clavier (gafAsyncKeyState, gafAsyncKeyStateRecentDown).
#[derive(Clone, Debug)]
pub struct AsyncKeys {
    pub state: KeyState,
    /// Les touches enfoncées depuis le dernier GetAsyncKeyState, en bits.
    pub recent: [u8; 32],
    /// Alt enfoncée seule en dernier (`bMenuDownRecently`) : son relâchement
    /// est WM_SYSKEYUP.
    pub menu_down_recently: bool,
}

impl Default for AsyncKeys {
    fn default() -> Self {
        Self { state: [0; 256], recent: [0; 32], menu_down_recently: false }
    }
}

impl AsyncKeys {
    /// UpdateAsyncKeyState : `vk` enfoncée ou relâchée ; une touche qui
    /// s'enfonce se bascule, et compte comme enfoncée récemment.
    fn update(&mut self, vk: u8, down: bool) {
        let key = &mut self.state[usize::from(vk)];
        if down {
            if *key & DOWN == 0 {
                *key ^= LOCKED;
            }
            *key |= DOWN;
            self.recent[usize::from(vk / 8)] |= 1 << (vk % 8);
        } else {
            *key &= !DOWN;
        }
    }

    /// NtUserGetAsyncKeyState : 0x8000 si `vk` est enfoncée, 1 si elle
    /// l'a été depuis le dernier appel (oublié alors).
    pub fn get(&mut self, vk: u8) -> u16 {
        let mut state = 0;
        if is_down(&self.state, vk) {
            state |= 0x8000;
        }
        let bit = 1 << (vk % 8);
        if self.recent[usize::from(vk / 8)] & bit != 0 {
            state |= 1;
        }
        self.recent[usize::from(vk / 8)] &= !bit;
        state
    }
}

/// IntSimplifyVk : la touche commune d'une touche gauche ou droite.
pub const fn simplify_vk(vk: u8) -> u8 {
    match vk {
        VK_LSHIFT | VK_RSHIFT => VK_SHIFT,
        VK_LCONTROL | VK_RCONTROL => VK_CONTROL,
        VK_LMENU | VK_RMENU => VK_MENU,
        _ => vk,
    }
}

/// IntFixVk : la touche gauche (ou droite, `extended`) d'une touche
/// commune.
pub const fn fix_vk(vk: u8, extended: bool) -> u8 {
    match (vk, extended) {
        (VK_SHIFT, false) => VK_LSHIFT,
        (VK_SHIFT, true) => VK_RSHIFT,
        (VK_CONTROL, false) => VK_LCONTROL,
        (VK_CONTROL, true) => VK_RCONTROL,
        (VK_MENU, false) => VK_LMENU,
        (VK_MENU, true) => VK_RMENU,
        _ => vk,
    }
}

/// IntTranslateNumpadKey : la touche du pavé numérique, Verr. Num. allumé.
pub const fn translate_numpad_key(vk: u8) -> u8 {
    match vk {
        VK_INSERT => VK_NUMPAD0,
        VK_END => VK_NUMPAD0 + 1,
        VK_DOWN => VK_NUMPAD0 + 2,
        VK_NEXT => VK_NUMPAD0 + 3,
        VK_LEFT => VK_NUMPAD0 + 4,
        VK_CLEAR => VK_NUMPAD0 + 5,
        VK_RIGHT => VK_NUMPAD0 + 6,
        VK_HOME => VK_NUMPAD0 + 7,
        VK_UP => VK_NUMPAD0 + 8,
        VK_PRIOR => VK_NUMPAD0 + 9,
        VK_DELETE => VK_DECIMAL,
        _ => vk,
    }
}

/// Une touche, comme la donne KEYBDINPUT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyInput {
    pub vk: u8,
    /// Le scan code, sans préfixe.
    pub scan: u16,
    /// KEYEVENTF_EXTENDEDKEY.
    pub extended: bool,
    /// Relâchée (KEYEVENTF_KEYUP).
    pub up: bool,
}

/// UserProcessKeyboardInput, la touche : `data` traduite par `tables`,
/// dans l'état `keys` (pour Verr. Num.) ; aucune pour un scan code sans
/// touche. Une touche après `E1` (Pause) n'a pas de relâchement : la
/// seconde, relâchée, la suit.
pub fn keyboard_input(data: &KeyboardInputData, tables: &Tables, keys: &KeyState) -> Option<[Option<KeyInput>; 2]> {
    let mut scan = data.make_code & 0x7F;
    if data.flags & KEY_E0 != 0 {
        scan |= 0xE000;
    }
    if data.flags & KEY_E1 != 0 {
        scan |= 0xE100;
    }
    let mut vk = tables.vsc_to_vk(scan);
    if vk == 0 {
        return None;
    }
    if vk & KBDNUMPAD != 0 && is_locked(keys, VK_NUMLOCK) {
        vk = u16::from(translate_numpad_key(vk as u8));
    }
    let key = vk as u8;
    let input = KeyInput {
        vk: key,
        scan: scan & 0x7F,
        // Right Shift is extended: its flag is not in the layout.
        extended: vk & KBDEXT != 0 || key == VK_RSHIFT,
        up: data.flags & KEY_BREAK != 0,
    };
    let release = (data.flags & KEY_E1 != 0).then_some(KeyInput { up: true, ..input });
    Some([Some(input), release])
}

/// ProcessKeyEvent : l'état `keys` après la touche `input`, et le message
/// qu'elle donne pour la file du premier plan (sa fenêtre : `hwnd` ; aucune
/// fenêtre n'y a le clavier : `no_focus`, ce qui en fait une touche
/// système).
pub fn key_message(keys: &mut AsyncKeys, input: &KeyInput, hwnd: u32, no_focus: bool, time: u32) -> Msg32 {
    let simple = simplify_vk(input.vk);
    let was_down = is_down(&keys.state, simple);
    // The common key stays down while either side is.
    let other = fix_vk(simple, !input.extended);
    let simple_down = !input.up || is_down(&keys.state, other);
    keys.update(simple, simple_down);
    let fixed = fix_vk(simple, input.extended);
    let extended = input.extended && simple != VK_SHIFT;
    let menu = is_down(&keys.state, VK_MENU);
    let system = input.vk == VK_F10
        || (simple == VK_MENU && keys.menu_down_recently)
        || (menu && !is_down(&keys.state, VK_CONTROL))
        || no_focus;
    let message = if system {
        keys.menu_down_recently = false;
        if input.up {
            WM_SYSKEYUP
        } else {
            if simple == VK_MENU {
                keys.menu_down_recently = true;
            }
            WM_SYSKEYDOWN
        }
    } else if input.up {
        WM_KEYUP
    } else {
        WM_KEYDOWN
    };
    keys.update(fixed, !input.up);
    let mut flags = 0;
    if extended {
        flags |= KF_EXTENDED;
    }
    if is_down(&keys.state, VK_MENU) {
        flags |= KF_ALTDOWN;
    }
    if was_down {
        flags |= KF_REPEAT;
    }
    if input.up {
        flags |= KF_UP;
    }
    let l_param = 1 | (u32::from(input.scan) | flags) << 16;
    Msg32 { hwnd, message, w_param: u32::from(fixed), l_param, time, ..Msg32::default() }
}

/// co_CallLowLevelKeyboardHook : ce que les crochets WH_KEYBOARD_LL
/// reçoivent de la touche `input`, dans l'état `keys` du clavier qu'elle a
/// changé, au temps `time` : son `wParam` et son KBDLLHOOKSTRUCT. Le
/// `wParam` est WM_KEYUP pour toute touche relâchée (jamais WM_SYSKEYUP,
/// comme ReactOS), WM_SYSKEYDOWN si Alt est enfoncée sans Ctrl, WM_KEYDOWN
/// sinon ; la touche virtuelle est celle de la disposition (VK_LSHIFT, pas
/// VK_SHIFT).
pub fn low_level_key(input: &KeyInput, keys: &KeyState, time: u32) -> (u32, KbdLlHookStruct32) {
    let alt = is_down(keys, VK_MENU);
    let mut flags = 0;
    if input.extended {
        flags |= llkhf::EXTENDED;
    }
    if alt {
        flags |= llkhf::ALTDOWN;
    }
    if input.up {
        flags |= llkhf::UP;
    }
    let message = if input.up {
        WM_KEYUP
    } else if alt && !is_down(keys, VK_CONTROL) {
        WM_SYSKEYDOWN
    } else {
        WM_KEYDOWN
    };
    let record =
        KbdLlHookStruct32 { vk_code: input.vk.into(), scan_code: input.scan.into(), flags, time, extra_info: 0 };
    (message, record)
}

/// L'état du clavier.
static ASYNC: KSpinLock<AsyncKeys> =
    KSpinLock::new(AsyncKeys { state: [0; 256], recent: [0; 32], menu_down_recently: false });
/// Le thread du premier plan (gpqForeground).
static FOREGROUND: KSpinLock<Option<Arc<ThreadInfo>>> = KSpinLock::new(None);

/// Le thread du premier plan, s'il y en a un.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn foreground() -> Option<Arc<ThreadInfo>> {
    FOREGROUND.lock().clone()
}

/// UserGetForegroundWindow : la fenêtre active du thread du premier plan ;
/// 0 sans premier plan.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn foreground_window() -> u32 {
    foreground().map_or(0, |thread| thread.queue.with(|queue| queue.active).0)
}

/// co_IntSetForegroundWindow (SetForegroundWindow) : la fenêtre de premier
/// niveau de `window` est activée et passe au premier plan ([`activate`]),
/// réduite aussi (elle n'a pas alors le clavier) ; rend si elle a pu l'être
/// ([`can_set_foreground`]).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn set_foreground_window(window: &Arc<Window>) -> bool {
    let root = root_of(window.clone());
    if !root.is_alive() || !can_set_foreground(root.state().style) {
        return false;
    }
    activate(&root);
    true
}

/// TWOPARAM_ROUTINE_SWITCHTOTHISWINDOW (SwitchToThisWindow, ReactOS
/// `simplecall.c`) : comme Alt+Tab (`alt_tab`, ce que fait un bouton de la
/// barre des tâches d'`explorer`), `window` passe au premier plan
/// ([`set_foreground_window`], co_IntSetForegroundWindowMouse) et, réduite,
/// reçoit WM_SYSCOMMAND SC_RESTORE, posté. Sans `alt_tab`, avec un premier
/// plan, elle devient la fenêtre active ([`set_active`], UserSetActiveWindow)
/// ; ReactOS envoie aussi l'ancienne fenêtre active au fond de l'ordre Z,
/// pas encore Mino (journalisé une fois).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn switch_to_this_window(window: &Arc<Window>, alt_tab: bool) {
    if !alt_tab && foreground().is_some() {
        static REPORTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        if !REPORTED.swap(true, core::sync::atomic::Ordering::Relaxed) {
            log::warn!("win32k: SwitchToThisWindow without Alt+Tab: the active window not sent to the bottom: not yet");
        }
        if let Ok(thread) = crate::convert_current_thread() {
            set_active(&thread, Some(window));
        }
        return;
    }
    set_foreground_window(window);
    if alt_tab && window.state().style & WS_MINIMIZE != 0 {
        if let Some(thread) = crate::gui::thread_info_of(window.pti) {
            let time = hal::timer::get_tick_count() as u32;
            let restore = Msg32 {
                hwnd: window.handle,
                message: abi::user::WM_SYSCOMMAND,
                w_param: abi::user::SC_RESTORE,
                time,
                ..Msg32::default()
            };
            crate::queue::post(&thread, restore);
        }
    }
}

/// La règle de SetForegroundWindow : une fenêtre visible qui n'est pas une
/// fille, réduite ou non ; co_IntSetForegroundWindow active une fenêtre
/// réduite. Écart avec ReactOS : une fenêtre cachée est refusée (ReactOS
/// l'active aussi).
pub(crate) fn can_set_foreground(style: u32) -> bool {
    style & WS_VISIBLE != 0 && style & (WS_POPUP | WS_CHILD) != WS_CHILD
}

/// MAKEWPARAM(`state`, réduite) : le wParam de WM_ACTIVATE pour une fenêtre
/// de style `style` (co_IntSendActivateMessages,
/// co_IntSendDeactivateMessages) ; le mot haut dit si elle est réduite.
pub(crate) fn activate_wparam(state: u32, style: u32) -> u32 {
    state | u32::from(style & WS_MINIMIZE != 0) << 16
}

/// co_IntSetActiveWindow : une fenêtre de style `style` qui devient active
/// sans que le clavier soit à elle ni à l'une de ses filles le prend, sauf
/// réduite : personne ne l'a alors, et ses touches vont à elle en touches
/// système ([`send_key`]).
pub(crate) fn activation_takes_focus(style: u32) -> bool {
    style & WS_MINIMIZE == 0
}

/// `thread`, qui se termine, n'est plus au premier plan
/// (IntSetFocusMessageQueue(NULL) de MsqDestroyMessageQueue) ; rend s'il
/// l'était. Le dernier pointeur vers lui part une fois le verrou rendu.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn forget_foreground(thread: &ThreadInfo) -> bool {
    let left = {
        let mut foreground = FOREGROUND.lock();
        match foreground.as_ref() {
            Some(current) if core::ptr::eq(Arc::as_ptr(current), thread) => foreground.take(),
            _ => None,
        }
    };
    left.is_some()
}

/// can_activate_window (co_WinPosActivateOtherWindow) : une fenêtre qui
/// n'est pas détruite, visible, ni réduite ni fille.
fn can_activate(window: &Window) -> bool {
    let style = window.state().style;
    window.is_alive()
        && style & WS_VISIBLE != 0
        && style & WS_MINIMIZE == 0
        && style & (WS_POPUP | WS_CHILD) != WS_CHILD
}

/// UserGetAncestor(GA_ROOT) : la fenêtre de premier niveau de `window`.
fn root_of(window: Arc<Window>) -> Arc<Window> {
    let mut root = window;
    while let Some(parent) = crate::window::get(root.state().parent).filter(|parent| !parent.is_desktop_window()) {
        root = parent;
    }
    root
}

/// co_WinPosActivateOtherWindow : `window`, la fenêtre active de son
/// thread, va être détruite ; une autre devient active ([`activate`]) : son
/// propriétaire pour une fenêtre contextuelle, sinon la suivante de ses
/// sœurs dans l'ordre Z qui peut l'être, sinon la première d'entre elles.
/// Les fenêtres du thread `excluded` (un thread qui se termine, à qui
/// aucun message ne peut aller) sont écartées. Sans autre fenêtre, la file
/// de son thread n'a plus de fenêtre active ; au thread courant, si
/// `notify`, `window` reçoit WM_NCACTIVATE et WM_ACTIVATE inactifs
/// (UserSetActiveWindow(NULL)).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système ou à la fin d'un thread, sans rien
/// tenir.
pub fn activate_other(window: &Arc<Window>, excluded: Option<u32>, notify: bool) {
    let usable = |candidate: &Arc<Window>| {
        candidate.handle != window.handle && Some(candidate.pti) != excluded && can_activate(candidate)
    };
    let state = window.state();
    let mut to = None;
    if state.style & WS_POPUP != 0 {
        to = crate::window::get(state.owner).map(root_of).filter(usable);
    }
    if to.is_none() {
        let mut next = crate::window::get(state.next);
        while let Some(sibling) = next {
            if usable(&sibling) {
                to = Some(sibling);
                break;
            }
            next = crate::window::get(sibling.state().next);
        }
    }
    if to.is_none() {
        let first = crate::window::get(state.parent).and_then(|parent| crate::window::get(parent.state().child));
        let mut next = first;
        while let Some(sibling) = next {
            if usable(&sibling) {
                to = Some(sibling);
                break;
            }
            next = crate::window::get(sibling.state().next);
        }
    }
    if let Some(to) = to {
        activate(&to);
        return;
    }
    let Some(thread) = crate::gui::thread_info_of(window.pti) else { return };
    let was_active = thread
        .queue
        .with(|queue| {
            let was = queue.active == window.handle;
            if was {
                queue.active = 0;
            }
            was
        })
        .0;
    let ours = crate::convert_current_thread().is_ok_and(|current| current.server == window.pti);
    if was_active && notify && ours {
        let wparam = activate_wparam(WA_INACTIVE, window.state().style);
        let _ = crate::window::send_message(window, WM_NCACTIVATE, 0, LParam::Value(0));
        let _ = crate::window::send_message(window, WM_ACTIVATE, wparam, LParam::Value(0));
    }
}

/// ActivateOtherWindowMin : `window`, de premier niveau, active, vient
/// d'être réduite ; la première de ses sœurs (sous les fenêtres toujours
/// au-dessus, puis depuis la première) qui est visible, activée, ni réduite
/// ni `WS_EX_NOACTIVATE` et n'est pas une fenêtre d'outils devient active
/// ([`activate`]), sinon la première fenêtre d'outils qui l'est. Rend
/// faux sans elle (co_WinPosActivateOtherWindow, [`activate_other`],
/// cherchera). La fenêtre active d'avant (`spwndActivePrev`) n'est pas
/// encore gardée : la recherche part de l'ordre Z.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn activate_other_min(window: &Arc<Window>) -> bool {
    let Some(parent) = crate::window::get(window.state().parent) else { return false };
    let siblings: alloc::vec::Vec<Arc<Window>> =
        crate::window::children(&parent, false).into_iter().filter_map(crate::window::get).collect();
    let below_topmost =
        siblings.iter().rposition(|sibling| sibling.state().ex_style & WS_EX_TOPMOST != 0).map_or(0, |last| last + 1);
    let usable = |candidate: &&Arc<Window>| {
        let state = candidate.state();
        candidate.is_alive()
            && candidate.handle != window.handle
            && state.ex_style & WS_EX_NOACTIVATE == 0
            && state.style & (WS_VISIBLE | WS_DISABLED | WS_MINIMIZE) == WS_VISIBLE
    };
    let order = siblings[below_topmost..].iter().chain(siblings.iter());
    let mut tool = None;
    for candidate in order.filter(usable) {
        if candidate.state().ex_style & WS_EX_TOOLWINDOW == 0 {
            activate(candidate);
            return true;
        }
        tool.get_or_insert_with(|| candidate.clone());
    }
    match tool {
        Some(tool) => {
            activate(&tool);
            true
        }
        None => false,
    }
}

/// La disposition de `thread` (aucun : la première chargée,
/// W32kGetDefaultKeyLayout) ; `None` sans disposition chargée.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn layout_of(thread: Option<&ThreadInfo>) -> Option<Arc<KeyboardLayout>> {
    thread
        .and_then(ThreadInfo::keyboard_layout)
        .or_else(|| crate::keyboard::layouts().first().and_then(|&hkl| crate::keyboard::layout(hkl)))
}

/// Le temps d'un message : les millisecondes depuis le démarrage.
pub(crate) fn message_time() -> u32 {
    hal::timer::get_tick_count() as u32
}

/// Un bouton de la souris (VK_LBUTTON, VK_RBUTTON, VK_MBUTTON) enfoncé ou
/// relâché, dans l'état asynchrone du clavier (GetAsyncKeyState).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub(crate) fn update_async_button(vk: u8, down: bool) {
    ASYNC.lock().update(vk, down);
}

/// UserProcessKeyboardInput : la touche `data` du clavier change l'état du
/// clavier et va, en message, à la file du premier plan. Rien sans
/// disposition chargée ; sans premier plan, l'état change seul.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread d'entrée brute.
pub fn process_keyboard_input(data: &KeyboardInputData) {
    let foreground = foreground();
    let Some(layout) = layout_of(foreground.as_deref()) else { return };
    let tables = &layout.file.kbd;
    let keys = ASYNC.lock().state;
    let Some(inputs) = keyboard_input(data, tables, &keys) else { return };
    for input in inputs.into_iter().flatten() {
        // AltGr: the right Alt also gives Ctrl.
        if input.vk == VK_RMENU && tables.locale_flags & KLLF_ALTGR != 0 {
            let control = KeyInput { vk: VK_LCONTROL, scan: 0, extended: false, up: input.up };
            send_key(&control, foreground.as_deref());
        }
        send_key(&input, foreground.as_deref());
    }
}

/// ProcessKeyEvent : `input` change l'état du clavier, passe par les
/// crochets WH_KEYBOARD_LL et, s'ils ne l'avalent pas, devient un message
/// pour la fenêtre du premier plan qui a le clavier (ou sa fenêtre active).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread d'entrée brute : attend les crochets.
fn send_key(input: &KeyInput, foreground: Option<&ThreadInfo>) {
    let (active, focus) = foreground.map_or((0, 0), |thread| thread.queue.with(|q| (q.active, q.focus)).0);
    let hwnd = if focus != 0 { focus } else { active };
    let (message, modifiers, (hook_message, record)) = {
        let mut keys = ASYNC.lock();
        let message = key_message(&mut keys, input, hwnd, foreground.is_some() && focus == 0, message_time());
        (message, crate::hotkey::modifiers(&keys.state), low_level_key(input, &keys.state, message.time))
    };
    let swallowed = crate::hook::call_low_level(wh::KEYBOARD_LL, hook_message, record.as_bytes()) != 0;
    // A hotkey (Ctrl+Alt+Del for winlogon) takes the key: no key message.
    if crate::hotkey::process(simplify_vk(input.vk), !input.up, modifiers, message.time) || swallowed {
        return;
    }
    if let Some(thread) = foreground {
        crate::queue::post_input(thread, message);
    }
}

/// NtUserGetAsyncKeyState pour `vk`.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn async_key_state(vk: u8) -> u16 {
    ASYNC.lock().get(vk)
}

/// UserGetKeyState : l'état de `vk` vu du thread `thread` : 0xFF80
/// enfoncée, 1 basculée.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn key_state(thread: &ThreadInfo, vk: u8) -> u16 {
    let keys = thread.queue.with(|queue| queue.keys).0;
    let mut state = 0;
    if is_down(&keys, vk) {
        state |= 0xFF80;
    }
    if is_locked(&keys, vk) {
        state |= 1;
    }
    state
}

/// NtUserGetKeyboardState : l'état du clavier vu du thread `thread`.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn keyboard_state(thread: &ThreadInfo) -> KeyState {
    thread.queue.with(|queue| queue.keys).0
}

/// La touche morte en attente (`wchDead` d'IntToUnicodeEx).
static DEAD: KSpinLock<u16> = KSpinLock::new(0);

/// IntToUnicodeEx dans la disposition `hkl` (0, ou une disposition qui
/// n'est pas chargée : celle de `thread`) : les caractères de `vk` dans
/// l'état `keys`, dans `out` ; voir [`to_unicode`]. 0 sans disposition.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn to_unicode_ex(hkl: u32, thread: Option<&ThreadInfo>, vk: u8, keys: &KeyState, out: &mut [u16]) -> i32 {
    let layout = (hkl != 0).then(|| crate::keyboard::layout(hkl)).flatten().or_else(|| layout_of(thread));
    let Some(layout) = layout else { return 0 };
    to_unicode(&layout.file.kbd, vk, keys, &mut DEAD.lock(), out)
}

/// IntTranslateKbdMessage : les caractères de la touche de `message` (un
/// WM_KEYDOWN ou WM_SYSKEYDOWN), selon l'état du clavier du thread
/// `thread`, postés à sa file pour la même fenêtre : WM_CHAR, ou
/// WM_DEADCHAR pour une touche morte (WM_SYS* pour une touche système).
/// Faux sans caractère, ou pour un autre message.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn translate_message(thread: &ThreadInfo, message: &Msg32) -> bool {
    let system = match message.message {
        WM_KEYDOWN => false,
        WM_SYSKEYDOWN => true,
        _ => return false,
    };
    let keys = keyboard_state(thread);
    let mut chars = [0u16; 3];
    let count = to_unicode_ex(0, Some(thread), message.w_param as u8, &keys, &mut chars);
    if count == 0 {
        return false;
    }
    let kind = match (count < 0, system) {
        (false, false) => WM_CHAR,
        (false, true) => WM_SYSCHAR,
        (true, false) => WM_DEADCHAR,
        (true, true) => WM_SYSDEADCHAR,
    };
    for &ch in &chars[..count.unsigned_abs() as usize] {
        let posted = Msg32 {
            hwnd: message.hwnd,
            message: kind,
            w_param: u32::from(ch),
            l_param: message.l_param,
            time: message_time(),
            ..Msg32::default()
        };
        crate::queue::post(thread, posted);
    }
    true
}

/// co_IntSetForegroundWindow (co_IntSetForegroundMessageQueue) : la
/// fenêtre de premier niveau `window` devient la fenêtre active de sa file,
/// qui passe au premier plan. Ce qui envoie des messages à des fenêtres se
/// fait dans leur thread :
/// - le thread qui perd le premier plan se désactive
///   ([`deactivate_thread`]) : tout de suite si c'est le thread courant,
///   sinon par l'événement POSTEVENT_DAW de sa file ;
/// - le thread de `window` l'active ([`set_active_window`]) : tout de suite
///   si c'est le thread courant, sinon par l'événement POSTEVENT_SAW
///   (WM_ASYNC_SETACTIVEWINDOW, [`activate_event`]) de sa file, dont les
///   désactivations encore attendues partent ; déjà au premier plan avec
///   `window` active, il n'a rien à faire.
///
/// Le premier plan change tout de suite ; la fenêtre active d'un autre
/// thread, quand il a traité son événement.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn activate(window: &Arc<Window>) {
    let Some(thread) = crate::gui::thread_info_of(window.pti) else { return };
    let previous_foreground = FOREGROUND.lock().replace(thread.clone());
    let same_thread = previous_foreground.as_ref().is_some_and(|left| Arc::ptr_eq(left, &thread));
    let left = previous_foreground.filter(|_| !same_thread);
    // WM_ACTIVATEAPP for the thread that gains the foreground, with the TID
    // of the one that loses it (0: none).
    let foreground_from = (!same_thread).then(|| left.as_ref().map_or(0, |left| thread_id(left)));
    let current = crate::convert_current_thread().ok();
    let is_current = |other: &ThreadInfo| current.as_ref().is_some_and(|current| current.server == other.server);
    let tid = thread_id(&thread);
    if let Some(left) = left.as_ref().filter(|left| !is_current(left)) {
        crate::queue::post_event(left, QueueEvent::Deactivate { tid });
    }
    if is_current(&thread) {
        set_active_window(&thread, window, foreground_from);
    } else if !same_thread || thread.queue.with(|queue| queue.active).0 != window.handle {
        let event = QueueEvent::Activate { hwnd: window.handle, foreground_from };
        thread.queue.with(|queue| {
            if !same_thread {
                queue.remove_deactivations();
            }
            queue.post_event(event);
        });
        thread.queue.wake();
    }
    if let Some(left) = left.as_ref().filter(|left| is_current(left)) {
        deactivate_thread(left, tid);
    }
}

/// IntActivateWindow (POSTEVENT_SAW, WM_ASYNC_SETACTIVEWINDOW), dans le
/// thread courant `thread` : sa fenêtre `hwnd`, si elle vit encore, devient
/// active ([`set_active_window`]) ; sans premier plan, le thread le prend.
/// Déjà active, elle ne reçoit que WM_NCACTIVATE (TRUE si le thread est au
/// premier plan, et elle passe alors devant ses sœurs), et WM_ACTIVATEAPP
/// si le premier plan vient d'un autre thread (`foreground_from`).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread, sans rien tenir.
pub fn activate_event(thread: &ThreadInfo, hwnd: u32, foreground_from: Option<u32>) {
    let Some(window) = crate::window::get(hwnd).filter(|window| window.is_alive() && window.pti == thread.server)
    else {
        return;
    };
    let Some(info) = crate::gui::thread_info_of(thread.server) else { return };
    {
        let mut foreground = FOREGROUND.lock();
        if foreground.is_none() {
            *foreground = Some(info.clone());
        }
    }
    if thread.queue.with(|queue| queue.active).0 != hwnd {
        set_active_window(&info, &window, foreground_from);
        return;
    }
    let foreground = is_foreground(thread);
    if let Some(other) = foreground_from.filter(|_| foreground) {
        send_activate_app(thread, thread, true, other);
    }
    let _ = crate::window::send_message(&window, WM_NCACTIVATE, u32::from(foreground), LParam::Value(0));
    if foreground {
        crate::shellhook::activated(&window);
        let flags = SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE;
        crate::winpos::set_window_pos(&window, HWND_TOP, 0, 0, 0, 0, flags);
    }
}

/// `thread` est le thread du premier plan.
fn is_foreground(thread: &ThreadInfo) -> bool {
    FOREGROUND.lock().as_ref().is_some_and(|foreground| foreground.server == thread.server)
}

/// co_IntSetActiveWindow, dans le thread courant `thread` : sa fenêtre de
/// premier niveau `window` devient sa fenêtre active ; les activations
/// encore attendues dans sa file partent (dépassées). Si le premier plan
/// vient d'un autre thread (`foreground_from`, son TID ou 0), les fenêtres
/// de premier niveau du thread reçoivent WM_ACTIVATEAPP (TRUE)
/// ([`send_activate_app`]) avant les messages de `window`. L'ancienne
/// fenêtre active reçoit WM_NCACTIVATE et WM_ACTIVATE inactifs, `window`
/// WM_NCACTIVATE (TRUE si le thread est au premier plan) et WM_ACTIVATE
/// (dont DefWindowProc lui donne le clavier : SetFocus ; le mot haut dit si
/// elle est réduite, [`activate_wparam`]), puis le clavier s'il n'est ni à
/// elle ni à l'une de ses filles ; réduite, personne ne l'a
/// ([`activation_takes_focus`]). Déjà active, elle ne reçoit rien (que
/// WM_NCACTIVATE si son cadre était inactif) et le clavier ne bouge pas
/// (une boîte de dialogue redimensionnée par SetWindowPos garde le focus sur
/// son contrôle).
fn set_active_window(thread: &Arc<ThreadInfo>, window: &Arc<Window>, foreground_from: Option<u32>) {
    let hwnd = window.handle;
    let previous_active = thread
        .queue
        .with(|queue| {
            queue.remove_activations();
            core::mem::replace(&mut queue.active, hwnd)
        })
        .0;
    let foreground = is_foreground(thread);
    let announce = || {
        if let Some(other) = foreground_from.filter(|_| foreground) {
            send_activate_app(thread, thread, true, other);
        }
    };
    if previous_active == hwnd {
        announce();
        if window.state().state & WNDS_ACTIVEFRAME == 0 && foreground {
            let _ = crate::window::send_message(window, WM_NCACTIVATE, 1, LParam::Value(0));
        }
        return;
    }
    if let Some(old) = crate::window::get(previous_active) {
        let wparam = activate_wparam(WA_INACTIVE, old.state().style);
        let _ = crate::window::send_message(&old, WM_NCACTIVATE, 0, LParam::Value(0));
        let _ = crate::window::send_message(&old, WM_ACTIVATE, wparam, LParam::Value(hwnd));
    }
    announce();
    let _ = crate::window::send_message(window, WM_NCACTIVATE, u32::from(foreground), LParam::Value(0));
    let wparam = activate_wparam(WA_ACTIVE, window.state().style);
    let _ = crate::window::send_message(window, WM_ACTIVATE, wparam, LParam::Value(previous_active));
    if window.state().style & WS_VISIBLE != 0 {
        crate::shellhook::activated(window);
    }
    // The focus goes to the window unless WM_ACTIVATE gave it to one of its
    // children (DefDlgProc: the control that had it); to nobody if it is
    // minimized.
    if !focus_is_in(thread.queue.with(|queue| queue.focus).0, hwnd) {
        send_focus_messages(thread, activation_takes_focus(window.state().style).then_some(window));
    }
}

/// IntDeactivateWindow (POSTEVENT_DAW, ou tout de suite au thread courant),
/// dans le thread courant `thread`, qui a perdu le premier plan au profit du
/// thread `tid` : rien sans fenêtre active ; sinon la fenêtre qui a la
/// capture reçoit WM_CANCELMODE, la fenêtre active WM_NCACTIVATE et
/// WM_ACTIVATE inactifs (wParam : [`activate_wparam`], lParam : 0) et le
/// thread n'en a plus, ses fenêtres de premier niveau reçoivent
/// WM_ACTIVATEAPP (FALSE, `tid`), personne n'a plus le clavier (WM_KILLFOCUS
/// de 0 à celle qui l'avait), et Ctrl, Alt et Maj ne sont plus enfoncées
/// pour lui (MsqReleaseModifierKeys).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread, sans rien tenir.
pub fn deactivate_thread(thread: &ThreadInfo, tid: u32) {
    let (active, capture) = thread.queue.with(|queue| (queue.active, queue.capture)).0;
    let Some(previous) = crate::window::get(active) else { return };
    if let Some(capture) = crate::window::get(capture) {
        let _ = crate::window::send_message(&capture, abi::menu::wm::CANCELMODE, 0, LParam::Value(0));
    }
    let wparam = activate_wparam(WA_INACTIVE, previous.state().style);
    let _ = crate::window::send_message(&previous, WM_NCACTIVATE, 0, LParam::Value(0));
    let _ = crate::window::send_message(&previous, WM_ACTIVATE, wparam, LParam::Value(0));
    thread.queue.with(|queue| {
        if queue.active == active {
            queue.active = 0;
        }
    });
    send_activate_app(thread, thread, false, tid);
    send_focus_messages(thread, None);
    thread.queue.with(|queue| release_modifier_keys(&mut queue.keys));
}

/// MsqReleaseModifierKeys : Ctrl, Alt et Maj (communes, gauches et droites)
/// ne sont plus enfoncées dans l'état du clavier `keys` d'un thread.
pub(crate) fn release_modifier_keys(keys: &mut KeyState) {
    let modifiers = [VK_LCONTROL, VK_RCONTROL, VK_CONTROL, VK_LMENU, VK_RMENU, VK_MENU, VK_LSHIFT, VK_RSHIFT, VK_SHIFT];
    for vk in modifiers {
        keys[usize::from(vk)] &= !DOWN;
    }
}

/// IntGetNonChildAncestor : la fenêtre `focus` est `top` ou l'une de ses
/// filles (sa chaîne de parents `WS_CHILD` mène à `top`).
fn focus_is_in(focus: u32, top: u32) -> bool {
    let mut current = crate::window::get(focus);
    while let Some(window) = current {
        if window.handle == top {
            return true;
        }
        let state = window.state();
        if state.style & (WS_CHILD | WS_POPUP) != WS_CHILD {
            return false;
        }
        current = crate::window::get(state.parent);
    }
    false
}

/// Le TID du thread GUI `thread`.
fn thread_id(thread: &ThreadInfo) -> u32 {
    crate::gui::thread_of_server_address(thread.server).unwrap_or(0)
}

/// `window` est encore une fenêtre de premier niveau : une fille d'une
/// fenêtre de bureau.
fn is_top_level(window: &Window) -> bool {
    crate::window::get(window.handle).is_some()
        && crate::window::get(window.state().parent).is_some_and(|parent| parent.is_desktop_window())
}

/// co_IntSendActivateMessages (WM_ACTIVATEAPP) : chaque fenêtre de premier
/// niveau du thread `thread`, visible ou non, reçoit WM_ACTIVATEAPP :
/// `active` (TRUE pour le thread qui gagne le premier plan), et le TID de
/// l'autre thread `other_tid` (celui qui perd le premier plan, ou qui le
/// gagne ; 0 : aucun). Envoyé depuis le thread courant `current` comme
/// SendNotifyMessage (`sent::notify_window`) : tout de suite à ses propres
/// fenêtres, par la file de leur thread et sans attendre aux autres.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn send_activate_app(current: &ThreadInfo, thread: &ThreadInfo, active: bool, other_tid: u32) {
    let windows = thread.windows.lock().clone();
    for window in windows.iter().filter(|window| is_top_level(window)) {
        let _ = crate::sent::notify_window(current, window, WM_ACTIVATEAPP, u32::from(active), other_tid);
    }
}

/// IntSendFocusMessages : `window` (aucune : personne) a le clavier dans la
/// file de `thread` ; l'ancienne reçoit WM_KILLFOCUS, la nouvelle
/// WM_SETFOCUS. Rend l'ancienne.
fn send_focus_messages(thread: &ThreadInfo, window: Option<&Arc<Window>>) -> u32 {
    let hwnd = window.map_or(0, |window| window.handle);
    let previous = thread.queue.with(|queue| core::mem::replace(&mut queue.focus, hwnd)).0;
    if let Some(old) = crate::window::get(previous).filter(|_| previous != hwnd) {
        let _ = crate::window::send_message(&old, WM_KILLFOCUS, hwnd, LParam::Value(0));
    }
    if let Some(window) = window {
        let _ = crate::window::send_message(window, WM_SETFOCUS, previous, LParam::Value(0));
    }
    previous
}

/// co_UserSetFocus : `window` (aucune : personne) a désormais le clavier
/// dans la file du thread courant `thread`, sa fenêtre de premier niveau
/// activée s'il le faut ([`activate`]). Rend la fenêtre qui l'avait ; 0
/// pour une fenêtre d'un autre thread, ou dont la chaîne des parents a une
/// fenêtre réduite ou désactivée (rien ne change alors).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn set_focus(thread: &ThreadInfo, window: Option<&Arc<Window>>) -> u32 {
    let previous = thread.queue.with(|queue| queue.focus).0;
    let Some(window) = window else { return send_focus_messages(thread, None) };
    if previous == window.handle {
        return previous;
    }
    if window.pti != thread.server {
        return 0;
    }
    let mut top = window.clone();
    loop {
        let state = top.state();
        if state.style & (WS_MINIMIZE | WS_DISABLED) != 0 {
            return 0;
        }
        if state.style & (WS_POPUP | WS_CHILD) != WS_CHILD {
            break;
        }
        match crate::window::get(state.parent) {
            Some(parent) => top = parent,
            None => break,
        }
    }
    if thread.queue.with(|queue| queue.active).0 != top.handle {
        activate(&top);
    }
    // Activating may have given the focus already (WM_ACTIVATE).
    let previous = thread.queue.with(|queue| queue.focus).0;
    if previous != window.handle {
        send_focus_messages(thread, Some(window));
    }
    previous
}

/// NtUserSetActiveWindow (UserSetActiveWindow), dans le thread courant
/// `thread` : sa fenêtre `window`, qui n'est pas une fille, devient active
/// et le thread prend le premier plan ([`activate`] : comme
/// co_IntSetForegroundAndFocusWindow, sans règle qui l'en empêche) ; une
/// fille ne change rien. Sans fenêtre, une autre que la fenêtre active
/// le devient ([`activate_other_min`], sinon [`activate_other`]) ; ReactOS
/// essaie d'abord la fenêtre active d'avant du premier plan précédent, que
/// Mino ne garde pas encore. Rend la fenêtre active d'avant si elle vit
/// encore ; 0 pour la fenêtre d'un autre thread, sans rien changer.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn set_active(thread: &ThreadInfo, window: Option<&Arc<Window>>) -> u32 {
    if window.is_some_and(|window| window.pti != thread.server) {
        return 0;
    }
    let previous = thread.queue.with(|queue| queue.active).0;
    match window {
        Some(window) if window.state().style & (WS_POPUP | WS_CHILD) != WS_CHILD => {
            activate(window);
        }
        Some(_) => {}
        None => {
            if let Some(active) = crate::window::get(previous) {
                if !activate_other_min(&active) {
                    activate_other(&active, None, true);
                }
            }
        }
    }
    if crate::window::get(previous).is_some() {
        previous
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(vk: u8, scan: u16, extended: bool, up: bool) -> KeyInput {
        KeyInput { vk, scan, extended, up }
    }

    /// The `wParam` and KBDLLHOOKSTRUCT a key gives WH_KEYBOARD_LL, once it
    /// has changed `keys` (as `send_key` takes them).
    fn hooked(keys: &mut AsyncKeys, input: KeyInput, time: u32) -> (u32, KbdLlHookStruct32) {
        let _ = key_message(keys, &input, 0x10, false, time);
        low_level_key(&input, &keys.state, time)
    }

    #[test]
    fn a_low_level_keyboard_hook_sees_the_layout_s_key_and_its_flags() {
        use abi::user::vk::VK_LMENU;
        let mut keys = AsyncKeys::default();
        let (message, record) = hooked(&mut keys, key(b'A', 0x1E, false, false), 1000);
        assert_eq!(message, WM_KEYDOWN);
        assert_eq!(record, KbdLlHookStruct32 { vk_code: 0x41, scan_code: 0x1E, flags: 0, time: 1000, extra_info: 0 });
        let (message, record) = hooked(&mut keys, key(b'A', 0x1E, false, true), 1010);
        assert_eq!((message, record.flags, record.time), (WM_KEYUP, llkhf::UP, 1010));
        // The left Shift keeps its own key (not VK_SHIFT); the right Ctrl is
        // extended.
        let (_, record) = hooked(&mut keys, key(VK_LSHIFT, 0x2A, false, false), 0);
        assert_eq!((record.vk_code, record.flags), (u32::from(VK_LSHIFT), 0));
        let (_, record) = hooked(&mut keys, key(VK_LSHIFT, 0x2A, false, true), 0);
        assert_eq!(record.flags, llkhf::UP);
        let (message, record) = hooked(&mut keys, key(VK_RCONTROL, 0x1D, true, false), 0);
        assert_eq!((message, record.vk_code, record.flags), (WM_KEYDOWN, u32::from(VK_RCONTROL), llkhf::EXTENDED));
        let _ = hooked(&mut keys, key(VK_RCONTROL, 0x1D, true, true), 0);
        // Alt itself, then a key with Alt down: WM_SYSKEYDOWN, LLKHF_ALTDOWN;
        // their releases are WM_KEYUP (ReactOS gives no WM_SYSKEYUP).
        let (message, record) = hooked(&mut keys, key(VK_LMENU, 0x38, false, false), 0);
        assert_eq!((message, record.flags), (WM_SYSKEYDOWN, llkhf::ALTDOWN));
        let (message, record) = hooked(&mut keys, key(b'X', 0x2D, false, false), 0);
        assert_eq!((message, record.flags), (WM_SYSKEYDOWN, llkhf::ALTDOWN));
        let (message, record) = hooked(&mut keys, key(b'X', 0x2D, false, true), 0);
        assert_eq!((message, record.flags), (WM_KEYUP, llkhf::ALTDOWN | llkhf::UP));
        // Ctrl+Alt: not a system key.
        let _ = hooked(&mut keys, key(VK_LCONTROL, 0x1D, false, false), 0);
        let (message, record) = hooked(&mut keys, key(b'X', 0x2D, false, false), 0);
        assert_eq!((message, record.flags), (WM_KEYDOWN, llkhf::ALTDOWN));
        let _ = hooked(&mut keys, key(VK_LCONTROL, 0x1D, false, true), 0);
        let (message, record) = hooked(&mut keys, key(VK_LMENU, 0x38, false, true), 0);
        assert_eq!((message, record.flags), (WM_KEYUP, llkhf::UP), "Alt is up once released");
    }

    #[test]
    fn set_foreground_window_activates_a_minimized_window_without_the_keyboard() {
        use abi::user::WS_OVERLAPPEDWINDOW;
        let minimized = WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_MINIMIZE;
        // SetForegroundWindow takes it; co_WinPosActivateOtherWindow skips it.
        assert!(can_set_foreground(minimized));
        assert!(can_set_foreground(WS_OVERLAPPEDWINDOW | WS_VISIBLE));
        assert!(can_set_foreground(WS_POPUP | WS_CHILD | WS_VISIBLE), "a popup is not a child");
        assert!(!can_set_foreground(WS_CHILD | WS_VISIBLE));
        assert!(!can_set_foreground(WS_OVERLAPPEDWINDOW), "hidden: not yet (ReactOS takes it)");
        // WM_ACTIVATE says so in its high word, active or not.
        assert_eq!(activate_wparam(WA_ACTIVE, minimized), 0x0001_0001);
        assert_eq!(activate_wparam(WA_INACTIVE, minimized), 0x0001_0000);
        assert_eq!(activate_wparam(WA_ACTIVE, WS_OVERLAPPEDWINDOW | WS_VISIBLE), WA_ACTIVE);
        // Nobody gets the keyboard: its keys become system keys.
        assert!(!activation_takes_focus(minimized));
        assert!(activation_takes_focus(WS_OVERLAPPEDWINDOW | WS_VISIBLE));
        let mut keys = AsyncKeys::default();
        let down = key_message(&mut keys, &key(b'A', 0x1E, false, false), 0x10, true, 0);
        assert_eq!((down.hwnd, down.message), (0x10, WM_SYSKEYDOWN));
    }

    #[test]
    fn a_thread_that_loses_the_foreground_releases_its_modifiers() {
        let mut keys: KeyState = [0; 256];
        for vk in [VK_LSHIFT, VK_SHIFT, VK_RMENU, VK_MENU, VK_LCONTROL, VK_CONTROL, b'A'] {
            keys[usize::from(vk)] = DOWN | LOCKED;
        }
        release_modifier_keys(&mut keys);
        for vk in [VK_LSHIFT, VK_SHIFT, VK_RMENU, VK_MENU, VK_LCONTROL, VK_CONTROL] {
            assert_eq!(keys[usize::from(vk)], LOCKED, "{vk:#x} up, still toggled");
        }
        assert_eq!(keys[usize::from(b'A')], DOWN | LOCKED, "not a modifier");
    }

    #[test]
    fn a_letter_goes_down_then_up() {
        let mut keys = AsyncKeys::default();
        let down = key_message(&mut keys, &key(b'A', 0x1E, false, false), 0x10, false, 5);
        assert_eq!((down.hwnd, down.message, down.w_param, down.time), (0x10, WM_KEYDOWN, u32::from(b'A'), 5));
        assert_eq!(down.l_param, 0x001E_0001, "one repeat, the scan code");
        assert!(is_down(&keys.state, b'A'));
        let again = key_message(&mut keys, &key(b'A', 0x1E, false, false), 0x10, false, 6);
        assert_eq!(again.l_param, 0x401E_0001, "held: KF_REPEAT");
        let up = key_message(&mut keys, &key(b'A', 0x1E, false, true), 0x10, false, 7);
        assert_eq!((up.message, up.l_param), (WM_KEYUP, 0xC01E_0001), "KF_UP and the previous state");
        assert!(!is_down(&keys.state, b'A') && is_locked(&keys.state, b'A'), "toggled once");
    }

    #[test]
    fn a_side_key_is_its_side_and_holds_the_common_one() {
        let mut keys = AsyncKeys::default();
        let left = key_message(&mut keys, &key(VK_LSHIFT, 0x2A, false, false), 1, false, 0);
        assert_eq!(left.w_param, u32::from(VK_LSHIFT));
        assert!(is_down(&keys.state, VK_SHIFT) && is_down(&keys.state, VK_LSHIFT));
        let right = key_message(&mut keys, &key(VK_RSHIFT, 0x36, true, false), 1, false, 0);
        assert_eq!(
            (right.w_param, right.l_param & (KF_EXTENDED << 16)),
            (u32::from(VK_RSHIFT), 0),
            "Shift: never extended"
        );
        key_message(&mut keys, &key(VK_LSHIFT, 0x2A, false, true), 1, false, 0);
        assert!(is_down(&keys.state, VK_SHIFT), "the right one still holds it");
        key_message(&mut keys, &key(VK_RSHIFT, 0x36, true, true), 1, false, 0);
        assert!(!is_down(&keys.state, VK_SHIFT));
        let ctrl = key_message(&mut keys, &key(VK_RCONTROL, 0x1D, true, false), 1, false, 0);
        assert_eq!((ctrl.w_param, ctrl.l_param >> 16 & KF_EXTENDED), (u32::from(VK_RCONTROL), KF_EXTENDED));
    }

    #[test]
    fn alt_makes_system_keys() {
        let mut keys = AsyncKeys::default();
        let alt = key_message(&mut keys, &key(VK_LMENU, 0x38, false, false), 1, false, 0);
        assert_eq!((alt.message, alt.l_param >> 16 & KF_ALTDOWN), (WM_SYSKEYDOWN, KF_ALTDOWN));
        let f = key_message(&mut keys, &key(b'F', 0x21, false, false), 1, false, 0);
        assert_eq!(f.message, WM_SYSKEYDOWN, "Alt + F");
        key_message(&mut keys, &key(b'F', 0x21, false, true), 1, false, 0);
        let alt_up = key_message(&mut keys, &key(VK_LMENU, 0x38, false, true), 1, false, 0);
        assert_eq!(alt_up.message, WM_KEYUP, "Alt after Alt + F: not alone any more");
        key_message(&mut keys, &key(VK_LMENU, 0x38, false, false), 1, false, 0);
        let alone = key_message(&mut keys, &key(VK_LMENU, 0x38, false, true), 1, false, 0);
        assert_eq!(alone.message, WM_SYSKEYUP, "Alt alone");
        let f10 = key_message(&mut keys, &key(VK_F10, 0x44, false, false), 1, false, 0);
        assert_eq!(f10.message, WM_SYSKEYDOWN, "F10");
        let ctrl = key_message(&mut keys, &key(VK_LCONTROL, 0x1D, false, false), 1, false, 0);
        assert_eq!(ctrl.message, WM_KEYDOWN);
        key_message(&mut keys, &key(VK_LMENU, 0x38, false, false), 1, false, 0);
        let ctrl_alt = key_message(&mut keys, &key(b'E', 0x12, false, false), 1, false, 0);
        assert_eq!(ctrl_alt.message, WM_KEYDOWN, "Ctrl + Alt: not a system key");
        let unfocused = key_message(&mut AsyncKeys::default(), &key(b'A', 0x1E, false, false), 1, true, 0);
        assert_eq!(unfocused.message, WM_SYSKEYDOWN, "no window has the keyboard");
    }

    #[test]
    fn get_async_key_state_says_down_and_recently_down() {
        let mut keys = AsyncKeys::default();
        key_message(&mut keys, &key(b'A', 0x1E, false, false), 1, false, 0);
        assert_eq!(keys.get(b'A'), 0x8001);
        assert_eq!(keys.get(b'A'), 0x8000, "recently: once");
        key_message(&mut keys, &key(b'A', 0x1E, false, true), 1, false, 0);
        // As in ReactOS: releasing a key without sides first updates its
        // common key (itself) as still down, which marks it recently down.
        assert_eq!((keys.get(b'A'), keys.get(b'A'), keys.get(b'B')), (1, 0, 0));
    }

    #[test]
    fn the_numpad_follows_num_lock() {
        assert_eq!(translate_numpad_key(VK_HOME), VK_NUMPAD0 + 7);
        assert_eq!(translate_numpad_key(VK_DELETE), VK_DECIMAL);
        assert_eq!(translate_numpad_key(b'A'), b'A');
        assert_eq!((simplify_vk(VK_RMENU), fix_vk(VK_CONTROL, true), fix_vk(b'A', true)), (VK_MENU, VK_RCONTROL, b'A'));
    }

    /// Tables mapping scan codes 0x1E (A), 0x47 (Home, numpad) and E0 1D
    /// (right Ctrl), E1 1D (Pause).
    fn tables() -> Tables {
        let mut vsc_to_vk = alloc::vec![0u16; 0x48];
        vsc_to_vk[0x1E] = u16::from(b'A');
        vsc_to_vk[0x47] = u16::from(VK_HOME) | KBDNUMPAD | 0x400;
        vsc_to_vk[0x36] = u16::from(VK_RSHIFT);
        Tables {
            vsc_to_vk,
            vsc_to_vk_e0: alloc::vec![(0x1D, u16::from(VK_RCONTROL) | KBDEXT)],
            vsc_to_vk_e1: alloc::vec![(0x1D, 0x13)],
            ..Tables::default()
        }
    }

    fn data(make_code: u16, flags: u16) -> KeyboardInputData {
        KeyboardInputData { make_code, flags, ..KeyboardInputData::default() }
    }

    #[test]
    fn raw_input_becomes_keys() {
        let (tables, none) = (tables(), [0u8; 256]);
        let a = keyboard_input(&data(0x1E, KEY_BREAK), &tables, &none).unwrap();
        assert_eq!(a, [Some(key(b'A', 0x1E, false, true)), None]);
        let ctrl = keyboard_input(&data(0x1D, KEY_E0), &tables, &none).unwrap();
        assert_eq!(ctrl[0], Some(key(VK_RCONTROL, 0x1D, true, false)), "extended");
        let shift = keyboard_input(&data(0x36, 0), &tables, &none).unwrap();
        assert!(shift[0].unwrap().extended, "right Shift");
        let pause = keyboard_input(&data(0x1D, KEY_E1), &tables, &none).unwrap();
        assert_eq!(pause, [Some(key(0x13, 0x1D, false, false)), Some(key(0x13, 0x1D, false, true))], "no break code");
        assert_eq!(keyboard_input(&data(0x30, 0), &tables, &none), None, "no key");
        let home = keyboard_input(&data(0x47, 0), &tables, &none).unwrap()[0].unwrap();
        assert_eq!(home.vk, VK_HOME, "Num Lock off");
        let mut num = [0u8; 256];
        num[usize::from(VK_NUMLOCK)] = LOCKED;
        assert_eq!(keyboard_input(&data(0x47, 0), &tables, &num).unwrap()[0].unwrap().vk, VK_NUMPAD0 + 7);
    }
}
