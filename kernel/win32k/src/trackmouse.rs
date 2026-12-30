//! TrackMouseEvent (`mouse.c`, `msgqueue.c` et `timer.c` de ReactOS, comme
//! spécification) : une fenêtre demande à savoir quand la souris la quitte
//! (WM_MOUSELEAVE) ou s'y arrête (WM_MOUSEHOVER) ; dans son cadre,
//! WM_NCMOUSELEAVE et WM_NCMOUSEHOVER. `uxtheme` s'en sert pour éteindre un
//! bouton du titre que la souris a quitté, les contrôles de `comctl32` pour
//! s'éclairer sous elle.
//!
//! Une seule fenêtre est suivie, celle sous la souris : chaque message de la
//! souris qui sort d'une file dit laquelle, et où ([`moved`]). La demande
//! d'une fenêtre qui n'est pas sous la souris est sans objet : « quittée » lui
//! est posté aussitôt.
//!
//! Le fond d'écran nu n'a pas de file : c'est le thread d'entrée brute qui dit
//! que la souris n'est plus sur aucune fenêtre ([`over_a_window`]). Dans
//! ReactOS, un thread de `csrss` reçoit la souris pour lui.
//!
//! L'arrêt est une minuterie du système ([`crate::timer::set_kernel_timer`]),
//! que relance un mouvement qui sort d'un petit carré autour du dernier point.
//!
//! Écart avec ReactOS : l'état n'est pas propre à chaque bureau. Seul celui
//! qui est à l'écran reçoit la souris.
//!
//! Pas encore : SPI_SETMOUSEHOVERTIME et la taille du carré dans le registre
//! (400 ms et 4 pixels, les valeurs d'XP), une fenêtre de droite à gauche.

use abi::user::{
    tme, Msg32, TrackMouseEvent32, HOVER_DEFAULT, HTCLIENT, WM_MOUSEHOVER, WM_MOUSELEAVE, WM_NCMOUSEHOVER,
    WM_NCMOUSELEAVE,
};
use abi::winerror::ERROR_INVALID_WINDOW_HANDLE;
use alloc::vec::Vec;
use hal::sync::KSpinLock;

use crate::gdi::dib::Rect;
use crate::gui::ThreadInfo;
use crate::timer::TimerKey;
use crate::window::Window;

/// ID_EVENT_SYSTIMER_MOUSEHOVER : la minuterie du système de l'arrêt.
const HOVER_TIMER: u32 = 0xFFF8;
/// Le temps d'arrêt du système (SPI_GETMOUSEHOVERTIME), en millisecondes.
const HOVER_TIME: u32 = 400;
/// Le côté du carré où la souris est « arrêtée » (SPI_GETMOUSEHOVERWIDTH).
const HOVER_SIZE: i32 = 4;

/// Ce qu'un changement du suivi demande à win32k, verrou rendu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    /// Un message à poster : fenêtre, message.
    Post(u32, u32),
    /// La minuterie de l'arrêt : fenêtre, délai.
    Start(u32, u32),
    /// Elle s'arrête : fenêtre.
    Stop(u32),
}

/// Le suivi : `spwndTrack`, `htEx`, `dwDTFlags`, `rcMouseHover` et
/// `dwMouseHoverTime` du bureau.
struct Tracking {
    /// La fenêtre sous la souris, 0 sans.
    hwnd: u32,
    /// Où, d'après WM_NCHITTEST.
    hit: u32,
    /// DF_TME_LEAVE et DF_TME_HOVER : ce qu'elle a demandé.
    leave: bool,
    hover: bool,
    area: Rect,
    time: u32,
    /// La souris n'est sur aucune fenêtre : un message encore dans une file
    /// date d'avant.
    outside: bool,
}

/// Le carré de l'arrêt autour de `point`.
fn hover_area((x, y): (i32, i32)) -> Rect {
    let half = HOVER_SIZE / 2;
    Rect::new(x.saturating_sub(half), y.saturating_sub(half), x.saturating_add(half), y.saturating_add(half))
}

/// `area` contient `point` (PtInRect).
fn contains(area: &Rect, (x, y): (i32, i32)) -> bool {
    x >= area.left && x < area.right && y >= area.top && y < area.bottom
}

impl Tracking {
    const fn new() -> Self {
        Self { hwnd: 0, hit: 0, leave: false, hover: false, area: Rect::new(0, 0, 0, 0), time: 0, outside: false }
    }

    /// Hors de la zone cliente.
    fn in_frame(&self) -> bool {
        self.hit != HTCLIENT
    }

    /// La fenêtre suivie est quittée : ce qu'elle avait demandé finit.
    fn finish(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        if core::mem::take(&mut self.leave) {
            actions.push(Action::Post(self.hwnd, if self.in_frame() { WM_NCMOUSELEAVE } else { WM_MOUSELEAVE }));
        }
        if core::mem::take(&mut self.hover) {
            actions.push(Action::Stop(self.hwnd));
        }
        actions
    }

    /// IntTrackMouseMove : un message de la souris est pour `hwnd`, à
    /// l'endroit `hit` et au point `point` ; `is_move` : un mouvement, pas un
    /// bouton.
    fn moved(&mut self, hwnd: u32, hit: u32, point: (i32, i32), is_move: bool) -> Vec<Action> {
        if self.outside {
            return Vec::new();
        }
        let crossed = self.hwnd != hwnd || self.in_frame() != (hit != HTCLIENT);
        let mut actions = if crossed { self.finish() } else { Vec::new() };
        (self.hwnd, self.hit) = (hwnd, hit);
        if self.hover && (!is_move || !contains(&self.area, point)) {
            self.area = hover_area(point);
            actions.push(Action::Start(hwnd, self.time));
        }
        actions
    }

    /// La souris est sur une fenêtre, ou sur aucune : celle qu'elle a quittée
    /// l'apprend.
    fn over_a_window(&mut self, over: bool) -> Vec<Action> {
        self.outside = !over;
        if over {
            return Vec::new();
        }
        let actions = self.finish();
        (self.hwnd, self.hit) = (0, HTCLIENT);
        actions
    }

    /// IntTrackMouseEvent : la demande `request`, la souris étant en `point`.
    fn track(&mut self, request: &TrackMouseEvent32, point: (i32, i32)) -> Vec<Action> {
        let asked = |flag: u32| request.flags & flag != 0;
        let mut actions = Vec::new();
        if self.hwnd != request.hwnd || self.in_frame() != asked(tme::NONCLIENT) {
            if asked(tme::LEAVE) && !asked(tme::CANCEL) {
                let message = if asked(tme::NONCLIENT) { WM_NCMOUSELEAVE } else { WM_MOUSELEAVE };
                actions.push(Action::Post(request.hwnd, message));
            }
            return actions;
        }
        if asked(tme::CANCEL) {
            self.leave &= !asked(tme::LEAVE);
            if asked(tme::HOVER) && core::mem::take(&mut self.hover) {
                actions.push(Action::Stop(self.hwnd));
            }
            return actions;
        }
        self.leave |= asked(tme::LEAVE);
        if asked(tme::HOVER) {
            self.hover = true;
            self.time = if matches!(request.hover_time, 0 | HOVER_DEFAULT) { HOVER_TIME } else { request.hover_time };
            self.area = hover_area(point);
            actions.push(Action::Start(self.hwnd, self.time));
        }
        actions
    }

    /// IntQueryTrackMouseEvent, pour un thread à qui est la fenêtre suivie :
    /// ce qu'elle a demandé.
    fn query(&self) -> TrackMouseEvent32 {
        let mut record = empty_record();
        if self.leave || self.hover {
            let flag = |set: bool, flag: u32| if set { flag } else { 0 };
            record.flags =
                flag(self.in_frame(), tme::NONCLIENT) | flag(self.leave, tme::LEAVE) | flag(self.hover, tme::HOVER);
            record.hwnd = self.hwnd;
            record.hover_time = if self.hover { self.time } else { 0 };
        }
        record
    }

    /// La minuterie de l'arrêt de `hwnd` a sonné, la souris étant en `point` :
    /// l'endroit où elle s'est arrêtée, si elle l'est.
    fn elapsed(&mut self, hwnd: u32, point: (i32, i32)) -> Option<u32> {
        if self.hwnd != hwnd || !self.hover || !contains(&self.area, point) {
            return None;
        }
        self.hover = false;
        Some(self.hit)
    }
}

/// Un TRACKMOUSEEVENT vide.
fn empty_record() -> TrackMouseEvent32 {
    TrackMouseEvent32 { size: size_of::<TrackMouseEvent32>() as u32, ..TrackMouseEvent32::default() }
}

/// Le suivi du système.
static TRACKING: KSpinLock<Tracking> = KSpinLock::new(Tracking::new());

/// Poste `message` à `window`, à la place `lparam` et avec `wparam`.
fn post(window: &Window, message: u32, wparam: u32, lparam: u32) {
    if let Some(thread) = crate::gui::thread_info_of(window.pti) {
        let message = Msg32 {
            hwnd: window.handle,
            message,
            w_param: wparam,
            l_param: lparam,
            time: hal::timer::get_tick_count() as u32,
            ..Msg32::default()
        };
        crate::queue::post(&thread, message);
    }
}

/// Fait `actions`, le verrou du suivi rendu.
fn perform(actions: Vec<Action>) {
    for action in actions {
        match action {
            Action::Post(hwnd, message) => {
                if let Some(window) = crate::window::get(hwnd) {
                    post(&window, message, 0, 0);
                }
            }
            Action::Start(hwnd, time) => {
                if let Some(window) = crate::window::get(hwnd) {
                    let _ = crate::timer::set_kernel_timer(&window, HOVER_TIMER, time, hovering);
                }
            }
            Action::Stop(hwnd) => stop_timer(hwnd),
        }
    }
}

/// La minuterie de l'arrêt de `hwnd` s'arrête, si sa fenêtre vit encore.
fn stop_timer(hwnd: u32) {
    if let Some(thread) = crate::window::get(hwnd).and_then(|window| crate::gui::thread_info_of(window.pti)) {
        crate::timer::kill_timer(&thread, TimerKey { hwnd, id: HOVER_TIMER, system: true });
    }
}

/// SystemTimerProc : la minuterie de l'arrêt de `hwnd` a sonné. Arrêtée, la
/// souris donne WM_MOUSEHOVER (les boutons, la place dans la zone cliente) ou
/// WM_NCMOUSEHOVER (l'endroit, la place à l'écran), une fois par demande.
fn hovering(hwnd: u32, _id: u32) {
    let point = crate::mouse::cursor_or_center();
    let hit = TRACKING.lock().elapsed(hwnd, point);
    stop_timer(hwnd);
    let (Some(hit), Some(window)) = (hit, crate::window::get(hwnd)) else { return };
    let (x, y) = point;
    if hit == HTCLIENT {
        let client = window.state().client;
        let lparam = crate::mouse::make_lparam(x - client.left, y - client.top);
        post(&window, WM_MOUSEHOVER, crate::mouse::buttons_down(), lparam);
    } else {
        post(&window, WM_NCMOUSEHOVER, hit, crate::mouse::make_lparam(x, y));
    }
}

/// Un message de la souris sort d'une file pour la fenêtre `hwnd`, à l'endroit
/// `hit` et au point `point` de l'écran ; `is_move` : un mouvement. La fenêtre
/// suivie, si elle est quittée, l'apprend.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système.
pub fn moved(hwnd: u32, hit: u32, point: (i32, i32), is_move: bool) {
    let actions = TRACKING.lock().moved(hwnd, hit, point, is_move);
    perform(actions);
}

/// La souris est sur une fenêtre (`over`), dont la file reçoit ses messages, ou
/// sur aucune : personne ne les reçoit, et la fenêtre suivie est quittée.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread d'entrée brute ou dans un service système.
pub fn over_a_window(over: bool) {
    let actions = TRACKING.lock().over_a_window(over);
    perform(actions);
}

/// TrackMouseEvent : la demande `request`.
///
/// # Errors
/// `ERROR_INVALID_WINDOW_HANDLE` pour une fenêtre inconnue.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système.
pub fn track(request: &TrackMouseEvent32) -> Result<(), u32> {
    crate::window::get(request.hwnd).ok_or(ERROR_INVALID_WINDOW_HANDLE)?;
    let point = crate::mouse::cursor_or_center();
    let actions = TRACKING.lock().track(request, point);
    perform(actions);
    Ok(())
}

/// TrackMouseEvent(TME_QUERY) du thread `thread` : ce que sa fenêtre suivie a
/// demandé, une structure vide si la souris est dans une autre.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système.
pub fn query(thread: &ThreadInfo) -> TrackMouseEvent32 {
    let (hwnd, record) = {
        let tracking = TRACKING.lock();
        (tracking.hwnd, tracking.query())
    };
    if crate::window::get(hwnd).is_some_and(|window| window.pti == thread.server) {
        record
    } else {
        empty_record()
    }
}

/// La fenêtre `hwnd` est détruite : elle n'est plus suivie. Ses minuteries et
/// ses messages partent avec elle.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn forget(hwnd: u32) {
    let mut tracking = TRACKING.lock();
    if tracking.hwnd == hwnd {
        *tracking = Tracking { outside: tracking.outside, ..Tracking::new() };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::user::{HTCAPTION, HTCLOSE};

    const LEAVE: u32 = tme::LEAVE;
    const HOVER: u32 = tme::HOVER;

    fn request(hwnd: u32, flags: u32, hover_time: u32) -> TrackMouseEvent32 {
        TrackMouseEvent32 { size: 16, flags, hwnd, hover_time }
    }

    /// The mouse in the client area of window 1.
    fn over_window_1() -> Tracking {
        let mut tracking = Tracking::new();
        assert!(tracking.moved(1, HTCLIENT, (10, 10), true).is_empty());
        tracking
    }

    #[test]
    fn a_window_learns_once_that_the_mouse_left_it() {
        let mut tracking = over_window_1();
        assert!(tracking.moved(2, HTCLIENT, (90, 10), true).is_empty(), "nothing asked");
        tracking.moved(1, HTCLIENT, (10, 10), true);
        assert!(tracking.track(&request(1, LEAVE, 0), (10, 10)).is_empty());
        assert!(tracking.moved(1, HTCLIENT, (12, 10), true).is_empty(), "still there");
        assert_eq!(tracking.moved(2, HTCLIENT, (90, 10), true), [Action::Post(1, WM_MOUSELEAVE)]);
        tracking.moved(1, HTCLIENT, (10, 10), true);
        assert!(tracking.moved(2, HTCLIENT, (90, 10), true).is_empty(), "to be asked again");
    }

    #[test]
    fn the_bare_desktop_has_no_queue_but_the_window_is_left() {
        let mut tracking = over_window_1();
        tracking.track(&request(1, LEAVE | HOVER, 70), (10, 10));
        assert!(tracking.over_a_window(true).is_empty(), "still over one");
        assert_eq!(tracking.over_a_window(false), [Action::Post(1, WM_MOUSELEAVE), Action::Stop(1)]);
        assert!(tracking.over_a_window(false).is_empty(), "once");
        // A move from before, still in the queue of window 1, which asks again.
        tracking.moved(1, HTCLIENT, (12, 10), true);
        assert_eq!(tracking.track(&request(1, LEAVE, 0), (10, 10)), [Action::Post(1, WM_MOUSELEAVE)]);
        // Back in it.
        tracking.over_a_window(true);
        tracking.moved(1, HTCLIENT, (12, 10), true);
        assert!(tracking.track(&request(1, LEAVE, 0), (10, 10)).is_empty());
    }

    #[test]
    fn the_frame_and_the_client_area_are_left_for_one_another() {
        let mut tracking = Tracking::new();
        tracking.moved(1, HTCLOSE, (10, 0), true);
        assert!(tracking.track(&request(1, LEAVE | tme::NONCLIENT, 0), (10, 0)).is_empty());
        assert!(tracking.moved(1, HTCAPTION, (5, 0), true).is_empty(), "still in the frame");
        assert_eq!(tracking.moved(1, HTCLIENT, (5, 30), true), [Action::Post(1, WM_NCMOUSELEAVE)]);
    }

    #[test]
    fn a_window_away_from_the_mouse_is_left_at_once() {
        let mut tracking = over_window_1();
        assert_eq!(tracking.track(&request(2, LEAVE, 0), (10, 10)), [Action::Post(2, WM_MOUSELEAVE)]);
        let frame = request(1, LEAVE | tme::NONCLIENT, 0);
        assert_eq!(tracking.track(&frame, (10, 10)), [Action::Post(1, WM_NCMOUSELEAVE)], "in its client area");
        assert!(tracking.track(&request(2, LEAVE | tme::CANCEL, 0), (10, 10)).is_empty());
        assert_eq!(tracking.query(), empty_record());
    }

    #[test]
    fn the_mouse_hovers_when_it_stays_in_a_small_square() {
        let mut tracking = over_window_1();
        assert_eq!(tracking.track(&request(1, HOVER, HOVER_DEFAULT), (10, 10)), [Action::Start(1, HOVER_TIME)]);
        assert!(tracking.moved(1, HTCLIENT, (11, 11), true).is_empty(), "in the square");
        assert_eq!(tracking.moved(1, HTCLIENT, (20, 11), true), [Action::Start(1, HOVER_TIME)], "it starts again");
        assert_eq!(tracking.elapsed(1, (30, 11)), None, "moved since");
        assert_eq!(tracking.elapsed(1, (20, 11)), Some(HTCLIENT));
        assert_eq!(tracking.elapsed(1, (20, 11)), None, "once");
        assert_eq!(tracking.track(&request(1, HOVER | LEAVE, 50), (20, 11)), [Action::Start(1, 50)]);
        assert_eq!(tracking.moved(1, HTCLIENT, (20, 11), false), [Action::Start(1, 50)], "a click starts it again");
        assert_eq!(tracking.moved(2, 0, (90, 0), true), [Action::Post(1, WM_MOUSELEAVE), Action::Stop(1)]);
    }

    #[test]
    fn what_was_asked_is_told_and_can_be_cancelled() {
        let mut tracking = over_window_1();
        tracking.track(&request(1, HOVER | LEAVE, 70), (10, 10));
        assert_eq!(tracking.query(), request(1, HOVER | LEAVE, 70));
        assert!(tracking.track(&request(1, tme::CANCEL | LEAVE, 0), (10, 10)).is_empty());
        assert_eq!(tracking.query(), request(1, HOVER, 70));
        assert_eq!(tracking.track(&request(1, tme::CANCEL | HOVER, 0), (10, 10)), [Action::Stop(1)]);
        assert_eq!(tracking.query(), request(0, 0, 0));
    }
}
