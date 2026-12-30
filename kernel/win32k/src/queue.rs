//! Les files de messages (02 §7.2) : chaque thread GUI a la sienne, que
//! remplissent PostMessage et PostThreadMessage et que vident PeekMessage et
//! GetMessage.
//!
//! Une file tient ses messages postés dans l'ordre, et WM_QUIT à part
//! (PostQuitMessage) : il ne sort qu'une fois les messages postés tous
//! sortis. Elle tient aussi ses bits de réveil et de changement
//! (`fsWakeBits`, `fsChangeBits`, que `user32` lit dans le
//! `CLIENTTHREADINFO` du thread, dans le tas de son bureau) et un événement
//! de synchronisation, signalé à chaque message, sur lequel GetMessage
//! attend.
//!
//! WM_PAINT n'est pas dans la file : un compte des fenêtres du thread qui ont
//! à se peindre (`cPaintsReady`, et `QS_PAINT` tant qu'il n'est pas nul)
//! dit d'en chercher une ([`crate::paint::paint_message`]) quand aucun
//! message posté ne sort (co_IntPeekMessage : messages postés, WM_QUIT, puis
//! WM_PAINT). WM_TIMER non plus : il vient d'une minuterie prête
//! ([`crate::timer::message`], `QS_TIMER`) quand rien d'autre ne sort.
//!
//! Les touches du clavier (`crate::input`) arrivent à part, dans l'ordre
//! (les messages matériels, `QS_KEY`) : elles sortent après les messages
//! postés et WM_QUIT, avant WM_PAINT. Une touche qui sort de la file change
//! l'état du clavier du thread ([`QueueState::keys`],
//! UpdateKeyStateFromMsg), que lisent GetKeyState, GetKeyboardState et
//! TranslateMessage : celui des messages déjà traités, pas celui du
//! clavier. Elle reçoit alors sa fenêtre ([`QueueState::key_target`]) : celle
//! qui a le clavier quand la touche sort, pas quand elle a été tapée. Les
//! touches tapées pendant que le programme est occupé (un dialogue qui
//! s'ouvre, puis donne le clavier à son champ) vont ainsi où il les attend.
//! ReactOS leur donne leur fenêtre à la frappe (ProcessKeyEvent) ; Wine, à la
//! sortie (`find_hardware_message_window` de `server/queue.c`). La file garde
//! aussi la fenêtre active du thread, celle qui a le clavier et celle qui a la
//! capture de la souris (`spwndActive`, `spwndFocus`, `spwndCapture`).
//!
//! Les messages envoyés par un autre thread (SendMessage, [`crate::sent`])
//! attendent à part (`QS_SENDMESSAGE`) : PeekMessage, GetMessage et
//! WaitMessage les traitent d'abord, sans jamais les rendre.
//!
//! Les événements de la file ([`QueueEvent`], `dwQEvent` : POSTEVENT_SAW,
//! WM_ASYNC_SETACTIVEWINDOW, et POSTEVENT_DAW) disent au thread, posté par
//! un autre, d'activer une de ses fenêtres ou de se désactiver
//! (`crate::input`), ou de recalculer le cadre d'une fenêtre
//! (`crate::winpos::frames_changed`) : ce qui envoie des messages à ses
//! fenêtres se fait dans son thread. PeekMessage, GetMessage et WaitMessage les traitent quand
//! aucun message posté ni aucune entrée ne sort, avant WM_PAINT et WM_TIMER
//! (co_IntPeekMessage, handle_internal_events) ; ils ne sortent jamais.
//!
//! Une fenêtre détruite emporte ses messages de la file
//! ([`QueueState::remove_window_messages`]), mais pas les touches, qui n'ont
//! pas encore de fenêtre ; la fin du thread la vide
//! ([`QueueState::clear`]).
//!
//! Les messages de la souris arrivent bruts, avec les touches : à leur
//! sortie, le thread en fait les messages finals (`crate::mouse::finish` :
//! WM_NCHITTEST, l'activation, le double-clic). Un filtre les demande sous
//! leur forme de la zone cliente, du cadre ou du double-clic.
//!
//! Pas encore : les crochets, le filtre par fenêtre fille des messages
//! postés (seule la fenêtre nommée), la position du curseur des messages
//! postés (`pt` est nul).

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use abi::ntstatus::NtStatus;
use abi::user::vk::{
    VK_CONTROL, VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_MENU, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_SHIFT,
};
use abi::user::{
    Msg32, MWMO_INPUTAVAILABLE, POINTER_MESSAGES, QS_ALLPOSTMESSAGE, QS_KEY, QS_MOUSEBUTTON, QS_MOUSEMOVE, QS_PAINT,
    QS_POSTMESSAGE, QS_SENDMESSAGE, QS_TIMER, WM_DEVICECHANGE, WM_KEYDOWN, WM_KEYFIRST, WM_KEYLAST, WM_KEYUP,
    WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_MBUTTONDBLCLK, WM_MOUSEMOVE, WM_NCMOUSEMOVE, WM_NC_MOUSE_OFFSET, WM_PAINT,
    WM_QUIT, WM_SYSKEYDOWN, WM_SYSKEYUP,
};

/// The wake bit of a hardware message: QS_KEY for the keyboard's,
/// QS_MOUSEMOVE for a move, QS_MOUSEBUTTON for the rest of the mouse's.
pub fn input_bit(message: &Msg32) -> u16 {
    match message.message {
        WM_KEYFIRST..=WM_KEYLAST => QS_KEY,
        WM_MOUSEMOVE | WM_NCMOUSEMOVE => QS_MOUSEMOVE,
        _ => QS_MOUSEBUTTON,
    }
}
use ex::{Event, EventType};
use hal::sync::KSpinLock;
use ob::Object;

use crate::gui::ThreadInfo;
use crate::kbdtables::{is_down, KeyState, DOWN, LOCKED};

/// Un message porte un pointeur, et ne peut pas être posté
/// (is_pointer_message : `ERROR_MESSAGE_SYNC_ONLY`).
pub fn is_pointer_message(message: u32, wparam: u32) -> bool {
    if message == WM_DEVICECHANGE && wparam & 0x8000 == 0 {
        return false;
    }
    POINTER_MESSAGES.contains(&message)
}

/// Le message porte un pointeur à traduire vers un autre processus, ou à
/// garder après le retour de l'envoyeur : un message à pointeur
/// ([`is_pointer_message`]) dont le `lParam` n'est pas nul. Nul, il n'y a
/// rien à traduire (WM_SETTINGCHANGE sans section, que MSDN permet).
pub fn carries_pointer(message: u32, wparam: u32, lparam: u32) -> bool {
    lparam != 0 && is_pointer_message(message, wparam)
}

/// Les messages que demande PeekMessage ou GetMessage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Filter {
    /// 0 : tous ; `u32::MAX` (-1) : ceux du thread (sans fenêtre) ;
    /// sinon ceux de cette fenêtre.
    pub hwnd: u32,
    /// De `min` à `max` ; les deux à 0 : tous.
    pub min: u32,
    pub max: u32,
}

impl Filter {
    /// `message` est l'un de ceux qu'il demande.
    pub fn matches(&self, message: &Msg32) -> bool {
        let window = match self.hwnd {
            0 => true,
            u32::MAX => message.hwnd == 0,
            hwnd => message.hwnd == hwnd,
        };
        let range = (self.min == 0 && self.max == 0) || (self.min..=self.max).contains(&message.message);
        window && range
    }

    /// Le message brut de la souris `raw` (WM_MOUSEMOVE, ou l'appui ou le
    /// relâchement d'un bouton, pour la zone cliente) est l'un de ceux
    /// qu'il demande sous l'une des formes qu'il prendra : celle de la zone
    /// cliente, celle du cadre (WM_NC*), le double-clic.
    pub fn matches_mouse(&self, raw: &Msg32) -> bool {
        let forms = [
            raw.message,
            raw.message - WM_NC_MOUSE_OFFSET,
            raw.message + (WM_LBUTTONDBLCLK - WM_LBUTTONDOWN),
            raw.message + (WM_LBUTTONDBLCLK - WM_LBUTTONDOWN) - WM_NC_MOUSE_OFFSET,
        ];
        let is_down = raw.message != WM_MOUSEMOVE && (raw.message - WM_LBUTTONDOWN).is_multiple_of(3);
        let count = if is_down { 4 } else { 2 };
        forms[..count].iter().any(|&message| self.matches(&Msg32 { message, ..*raw }))
    }
}

/// Un message brut de la souris, tel que le thread d'entrée le poste :
/// WM_MOUSEMOVE ou un bouton (pas la molette, déjà finale).
fn is_raw_mouse(message: &Msg32) -> bool {
    (WM_MOUSEMOVE..WM_MBUTTONDBLCLK).contains(&message.message)
}

/// Ce que [`QueueState::peek_from`] trouve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Peeked {
    /// Un message, sorti si demandé.
    Message(Msg32),
    /// Un message brut de la souris, laissé à la place `index` des entrées.
    RawMouse { index: usize, raw: Msg32 },
}

/// Un événement de la file (`dwQEvent`), qu'un autre thread y a posté pour
/// ce que le thread doit faire lui-même de ses fenêtres
/// (handle_internal_events).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueEvent {
    /// POSTEVENT_SAW (WM_ASYNC_SETACTIVEWINDOW) : la fenêtre `hwnd` du
    /// thread devient active (IntActivateWindow,
    /// `crate::input::activate_event`). `foreground_from` : le premier plan
    /// vient d'un autre thread, de ce TID (0 : d'aucun), et ses fenêtres
    /// recevront WM_ACTIVATEAPP ; `None` s'il était déjà au thread.
    Activate { hwnd: u32, foreground_from: Option<u32> },
    /// POSTEVENT_DAW : le thread a perdu le premier plan au profit du thread
    /// `tid` (IntDeactivateWindow, `crate::input::deactivate_thread`).
    Deactivate { tid: u32 },
    /// La taille des cadres a changé (SPI_SETNONCLIENTMETRICS) : la fenêtre
    /// `hwnd` du thread recalcule sa zone cliente
    /// (`crate::winpos::frame_changed`).
    FrameChanged { hwnd: u32 },
}

/// Ce que tient une file.
#[derive(Debug)]
pub struct QueueState {
    posted: VecDeque<Msg32>,
    /// Les événements, dans l'ordre (dans `PostedMessagesListHead`, avec
    /// QS_EVENT, chez ReactOS).
    events: VecDeque<QueueEvent>,
    /// Les touches du clavier, dans l'ordre (`HardwareMessagesListHead`).
    input: VecDeque<Msg32>,
    /// Les messages envoyés par d'autres threads, dans l'ordre
    /// (`SentMessagesListHead`).
    sent: VecDeque<Arc<crate::sent::SentMessage>>,
    /// L'état du clavier vu du thread (`afKeyState`).
    pub keys: KeyState,
    /// La fenêtre active du thread et celle qui a le clavier (0 : aucune).
    pub active: u32,
    pub focus: u32,
    /// La fenêtre du thread qui a la capture de la souris (0 : aucune ;
    /// `crate::mouse::set_capture`).
    pub capture: u32,
    /// La fenêtre qui suit un menu (`MenuOwner`, MSQ_STATE_MENUOWNER : celle
    /// du menu déroulant, ou la propriétaire de la barre ; 0 : aucune) : les
    /// messages de la souris gardent leur place à l'écran
    /// (`crate::menutrack`).
    pub menu_owner: u32,
    /// Ce que DefWindowProc retient des touches du menu (QF_FMENUSTATUS,
    /// QF_FF10STATUS : `crate::defwnd::key_menu`).
    pub menu_keys: crate::defwnd::MenuKeys,
    /// WM_QUIT demandé, avec son code de sortie.
    quit: Option<u32>,
    /// `cPaintsReady` : les fenêtres du thread qui ont à se peindre.
    paints: u32,
    /// QS_* : ce qu'il y a dans la file (fsWakeBits), et ce qui y est
    /// arrivé depuis la dernière fois qu'on a regardé (fsChangeBits).
    pub wake: u16,
    pub change: u16,
    /// Le caret du thread (`CaretInfo`, `crate::caret`).
    pub caret: crate::caret::Caret,
    /// La place et la date du dernier message que PeekMessage ou GetMessage a
    /// donné (`ptLast`, `timeLast` du THREADINFO ; [`Self::note_last`]) :
    /// GetMessagePos et GetMessageTime.
    pub last_point: (i32, i32),
    pub last_time: u32,
}

impl Default for QueueState {
    fn default() -> Self {
        Self {
            posted: VecDeque::new(),
            events: VecDeque::new(),
            input: VecDeque::new(),
            sent: VecDeque::new(),
            keys: [0; 256],
            active: 0,
            focus: 0,
            capture: 0,
            menu_owner: 0,
            menu_keys: crate::defwnd::MenuKeys::default(),
            quit: None,
            paints: 0,
            wake: 0,
            change: 0,
            caret: crate::caret::Caret::default(),
            last_point: (0, 0),
            last_time: 0,
        }
    }
}

/// UpdateKeyState : `vk` enfoncée ou relâchée dans `keys` ; une touche qui
/// s'enfonce se bascule.
fn update_key(keys: &mut KeyState, vk: u8, down: bool) {
    let key = &mut keys[usize::from(vk)];
    if down {
        if *key & DOWN == 0 {
            *key ^= LOCKED;
        }
        *key |= DOWN;
    } else {
        *key &= !DOWN;
    }
}

/// UpdateKeyStateFromMsg : l'état `keys` après la touche de `message` ;
/// une touche gauche ou droite change aussi la touche commune.
pub fn update_keys_from_message(keys: &mut KeyState, message: &Msg32) {
    let down = match message.message {
        WM_KEYDOWN | WM_SYSKEYDOWN => true,
        WM_KEYUP | WM_SYSKEYUP => false,
        _ => return,
    };
    let vk = message.w_param as u8;
    update_key(keys, vk, down);
    let common = match vk {
        VK_LCONTROL | VK_RCONTROL => Some((VK_CONTROL, VK_LCONTROL, VK_RCONTROL)),
        VK_LMENU | VK_RMENU => Some((VK_MENU, VK_LMENU, VK_RMENU)),
        VK_LSHIFT | VK_RSHIFT => Some((VK_SHIFT, VK_LSHIFT, VK_RSHIFT)),
        _ => None,
    };
    if let Some((common, left, right)) = common {
        let down = is_down(keys, left) || is_down(keys, right);
        update_key(keys, common, down);
    }
}

impl QueueState {
    /// Les bits de ce qui est posté, et des touches, s'il y a quelque
    /// chose. Sans message envoyé, le bit de changement de
    /// `QS_SENDMESSAGE` tombe avec son bit de réveil, comme ClearMsgBitsMask
    /// les efface ensemble : resté levé, MsgWaitForMultipleObjects de
    /// `user32` rendait aussitôt, sans jamais attendre, chez tout thread
    /// qui avait reçu un message d'un autre.
    fn refresh(&mut self) {
        let posted = QS_POSTMESSAGE | QS_ALLPOSTMESSAGE;
        if self.posted.is_empty() && self.quit.is_none() {
            self.wake &= !posted;
        } else {
            self.wake |= posted;
        }
        let input = QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON;
        self.wake = (self.wake & !input) | self.input.iter().fold(0, |bits, message| bits | input_bit(message));
        if self.sent.is_empty() {
            self.wake &= !QS_SENDMESSAGE;
            self.change &= !QS_SENDMESSAGE;
        } else {
            self.wake |= QS_SENDMESSAGE;
        }
    }

    /// Un message envoyé par un autre thread, après les autres
    /// (`QS_SENDMESSAGE`).
    pub fn push_sent(&mut self, sent: Arc<crate::sent::SentMessage>) {
        self.sent.push_back(sent);
        self.change |= QS_SENDMESSAGE;
        self.refresh();
    }

    /// Le premier message envoyé, sorti de la file.
    pub fn pop_sent(&mut self) -> Option<Arc<crate::sent::SentMessage>> {
        let sent = self.sent.pop_front();
        self.refresh();
        sent
    }

    /// Retire `sent`, que son envoyeur n'attend plus ; rend s'il y était
    /// encore.
    pub fn remove_sent(&mut self, sent: &Arc<crate::sent::SentMessage>) -> bool {
        let before = self.sent.len();
        self.sent.retain(|queued| !Arc::ptr_eq(queued, sent));
        self.refresh();
        self.sent.len() != before
    }

    /// MsqRemoveWindowMessagesFromQueue : les messages postés, ceux de la
    /// souris et les messages envoyés de la fenêtre `hwnd` quittent la file ;
    /// rend les messages envoyés, dont les envoyeurs attendent une réponse.
    /// Les touches restent : la fenêtre qui aura le clavier les prendra. La
    /// fenêtre active, celle qui a le clavier et celle qui a la capture ne
    /// sont plus elle.
    pub fn remove_window_messages(&mut self, hwnd: u32) -> Vec<Arc<crate::sent::SentMessage>> {
        self.posted.retain(|message| message.hwnd != hwnd);
        self.events.retain(|event| match event {
            QueueEvent::Activate { hwnd: target, .. } | QueueEvent::FrameChanged { hwnd: target } => *target != hwnd,
            QueueEvent::Deactivate { .. } => true,
        });
        self.input.retain(|message| input_bit(message) == QS_KEY || message.hwnd != hwnd);
        let (gone, kept): (Vec<_>, Vec<_>) = self.sent.drain(..).partition(|sent| sent.hwnd == hwnd);
        self.sent = kept.into();
        for field in [&mut self.active, &mut self.focus, &mut self.capture] {
            if *field == hwnd {
                *field = 0;
            }
        }
        self.refresh();
        gone
    }

    /// MsqCleanupMessageQueue, à la fin du thread : la file est vidée
    /// (messages postés, entrées, WM_QUIT, compte des fenêtres à peindre,
    /// fenêtres active, du clavier et de la capture) ; rend les messages
    /// envoyés qui y attendaient.
    pub fn clear(&mut self) -> Vec<Arc<crate::sent::SentMessage>> {
        let sent = core::mem::take(&mut self.sent).into();
        *self = Self { keys: self.keys, ..Self::default() };
        sent
    }

    /// MsqPostMessage d'un message matériel : `message` à la fin des
    /// messages du clavier et de la souris (`QS_KEY`, `QS_MOUSEMOVE`,
    /// `QS_MOUSEBUTTON`). Un mouvement qui en suit un autre pour la même
    /// fenêtre le remplace (co_MsqInsertMouseMessage) : seule compte la
    /// dernière place.
    pub fn post_input(&mut self, message: Msg32) {
        let bit = input_bit(&message);
        match self.input.back_mut() {
            Some(last) if bit == QS_MOUSEMOVE && last.message == message.message && last.hwnd == message.hwnd => {
                *last = message;
            }
            _ => self.input.push_back(message),
        }
        self.change |= bit;
        self.refresh();
    }

    /// MsqPostMessage d'un événement (QS_EVENT) : `event` après les autres. Un
    /// cadre à recalculer n'y est qu'une fois : un thread qui ne lit plus sa
    /// file n'en accumule pas.
    pub fn post_event(&mut self, event: QueueEvent) {
        if matches!(event, QueueEvent::FrameChanged { .. }) && self.events.contains(&event) {
            return;
        }
        self.events.push_back(event);
    }

    /// Le premier événement, sorti de la file.
    pub fn take_event(&mut self) -> Option<QueueEvent> {
        self.events.pop_front()
    }

    /// FindRemoveEventMsg(POSTEVENT_DAW, POSTEVENT_NONE) : les
    /// désactivations attendues partent (le thread regagne le premier plan
    /// avant de les avoir vues) ; rend s'il y en avait.
    pub fn remove_deactivations(&mut self) -> bool {
        let before = self.events.len();
        self.events.retain(|event| !matches!(event, QueueEvent::Deactivate { .. }));
        self.events.len() != before
    }

    /// FindRemoveEventMsg(POSTEVENT_SAW, POSTEVENT_DAW) : les activations
    /// attendues avant la première désactivation partent (le thread
    /// s'active lui-même : elles sont dépassées).
    pub fn remove_activations(&mut self) {
        let stop = self.events.iter().position(|event| matches!(event, QueueEvent::Deactivate { .. }));
        let mut index = 0;
        self.events.retain(|event| {
            let keep = stop.is_some_and(|stop| index >= stop) || !matches!(event, QueueEvent::Activate { .. });
            index += 1;
            keep
        });
    }

    /// MsqPostMessage : `message` à la fin de la file.
    pub fn post(&mut self, message: Msg32) {
        self.posted.push_back(message);
        self.change |= QS_POSTMESSAGE | QS_ALLPOSTMESSAGE;
        self.refresh();
    }

    /// MsqIncPaintCountQueue : une fenêtre de plus a à se peindre
    /// (`QS_PAINT`).
    pub fn inc_paint(&mut self) {
        self.paints += 1;
        self.wake |= QS_PAINT;
        self.change |= QS_PAINT;
    }

    /// MsqDecPaintCountQueue : une de moins ; `QS_PAINT` s'éteint avec la
    /// dernière.
    pub fn dec_paint(&mut self) {
        if self.paints == 0 {
            return;
        }
        self.paints -= 1;
        if self.paints == 0 {
            self.wake &= !QS_PAINT;
            self.change &= !QS_PAINT;
        }
    }

    /// Plus aucune fenêtre n'a à se peindre (IntGetPaintMessage, quand le
    /// compte ne trouve aucune fenêtre : une fenêtre cachée ou détruite avec
    /// sa région à mettre à jour).
    pub fn clear_paints(&mut self) {
        self.paints = 0;
        self.wake &= !QS_PAINT;
        self.change &= !QS_PAINT;
    }

    /// `cPaintsReady`.
    pub fn paints(&self) -> u32 {
        self.paints
    }

    /// Une minuterie du thread est prête (`QS_TIMER`, et son bit de
    /// changement), ou plus aucune (`crate::timer`).
    pub fn set_timers_ready(&mut self, ready: bool) {
        if ready {
            if self.wake & QS_TIMER == 0 {
                self.change |= QS_TIMER;
            }
            self.wake |= QS_TIMER;
        } else {
            self.wake &= !QS_TIMER;
            self.change &= !QS_TIMER;
        }
    }

    /// MsqPostQuitMessage : WM_QUIT, de code `code`, sortira une fois les
    /// messages postés sortis.
    pub fn post_quit(&mut self, code: u32) {
        self.quit = Some(code);
        self.change |= QS_POSTMESSAGE | QS_ALLPOSTMESSAGE;
        self.refresh();
    }

    /// co_IntPeekMessage : le premier message posté que demande `filter`,
    /// sorti de la file si `remove` ; sinon WM_QUIT, s'il est demandé et
    /// qu'aucun message posté ne reste ; sinon la première touche demandée
    /// (co_MsqPeekHardwareMessage), dont l'état du clavier du thread prend
    /// compte. Les bits de changement des messages postés et des touches
    /// sont effacés : on a regardé.
    pub fn peek(&mut self, filter: &Filter, remove: bool) -> Option<Msg32> {
        match self.peek_from(filter, remove, 0) {
            Some(Peeked::Message(message)) => Some(message),
            Some(Peeked::RawMouse { raw, .. }) => Some(raw),
            None => None,
        }
    }

    /// Comme [`Self::peek`], mais un message brut de la souris (à partir de
    /// la place `skip` des entrées) n'est que regardé : sa forme finale
    /// dira s'il sort ([`Self::take_input`]).
    pub fn peek_from(&mut self, filter: &Filter, remove: bool, skip: usize) -> Option<Peeked> {
        self.change &= !(QS_POSTMESSAGE | QS_ALLPOSTMESSAGE | QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON | QS_TIMER);
        let found = match self.posted.iter().position(|message| filter.matches(message)) {
            Some(index) if remove => self.posted.remove(index).map(Peeked::Message),
            Some(index) => Some(Peeked::Message(self.posted[index])),
            None if self.posted.is_empty() && self.quit.is_some() => self.quit.map(|code| {
                if remove {
                    self.quit = None;
                }
                Peeked::Message(Msg32 { message: WM_QUIT, w_param: code, ..Msg32::default() })
            }),
            None => self.peek_input(filter, remove, skip),
        };
        self.refresh();
        found
    }

    /// `message` va au programme : GetMessagePos et GetMessageTime donnent sa
    /// place et sa date, qu'il sorte de la file ou reste dedans. WM_PAINT et
    /// WM_QUIT n'en ont pas : celles du message d'avant restent (comme
    /// co_IntGetPeekMessage).
    pub fn note_last(&mut self, message: &Msg32) {
        if message.message != WM_PAINT && message.message != WM_QUIT {
            self.last_point = (message.pt_x, message.pt_y);
            self.last_time = message.time;
        }
    }

    /// Sort de la file le message brut de la souris `raw`, à la place `index`
    /// des entrées, s'il y est encore (un mouvement suivant peut l'avoir
    /// remplacé) ; rend s'il en est sorti.
    pub fn take_input(&mut self, index: usize, raw: &Msg32) -> bool {
        if self.input.get(index) != Some(raw) {
            return false;
        }
        self.input.remove(index);
        self.refresh();
        true
    }

    /// La touche `key`, qui attend sans fenêtre, pour celle à qui elle irait
    /// maintenant : celle qui a le clavier ; sinon la fenêtre active, et c'est
    /// une touche système (WM_SYSKEYDOWN, WM_SYSKEYUP), son bit 29 à zéro si
    /// Alt n'est pas enfoncée. `None` : le thread n'a ni l'une ni l'autre.
    fn key_target(&self, key: Msg32) -> Option<Msg32> {
        if self.focus != 0 {
            return Some(Msg32 { hwnd: self.focus, ..key });
        }
        let message = match key.message {
            WM_KEYDOWN => WM_SYSKEYDOWN,
            WM_KEYUP => WM_SYSKEYUP,
            other => other,
        };
        (self.active != 0).then_some(Msg32 { hwnd: self.active, message, ..key })
    }

    /// La première entrée que demande `filter` : une touche, pour la fenêtre
    /// que donne [`Self::key_target`], sortie si `remove` (l'état du clavier
    /// du thread en prend compte, puis la touche gauche ou droite du message
    /// devient la touche commune, co_IntProcessKeyboardMessage) ; ou un
    /// message brut de la souris, à partir de la place `skip`, qui reste dans
    /// la file. Une touche qui n'a aucune fenêtre où aller est perdue ; l'état
    /// du clavier en prend compte.
    fn peek_input(&mut self, filter: &Filter, remove: bool, mut skip: usize) -> Option<Peeked> {
        let mut index = 0;
        while let Some(&queued) = self.input.get(index) {
            if is_raw_mouse(&queued) {
                if index >= skip && filter.matches_mouse(&queued) {
                    return Some(Peeked::RawMouse { index, raw: queued });
                }
            } else if input_bit(&queued) != QS_KEY {
                // The wheel: its `wParam` is MK_* and its amount, not a
                // virtual key.
                if filter.matches(&queued) {
                    if remove {
                        self.input.remove(index);
                    }
                    return Some(Peeked::Message(queued));
                }
            } else if let Some(mut message) = self.key_target(queued) {
                if filter.matches(&message) {
                    if remove {
                        self.input.remove(index);
                    }
                    update_keys_from_message(&mut self.keys, &queued);
                    message.w_param = u32::from(crate::input::simplify_vk(message.w_param as u8));
                    return Some(Peeked::Message(message));
                }
            } else {
                self.input.remove(index);
                update_keys_from_message(&mut self.keys, &queued);
                // The place `skip` moved with it.
                skip -= usize::from(index < skip);
                continue;
            }
            index += 1;
        }
        None
    }

    /// IntGetQueueStatus : `(fsChangeBits & flags) | (fsWakeBits & flags) << 16`
    /// ; les bits de changement demandés sont effacés.
    pub fn status(&mut self, flags: u16) -> u32 {
        let status = u32::from(self.change & flags) | u32::from(self.wake & flags) << 16;
        self.change &= !flags;
        status
    }
}

/// La file d'un thread GUI.
pub struct MessageQueue {
    state: KSpinLock<QueueState>,
    /// Signalé à chaque message (de synchronisation).
    event: Arc<Object<Event>>,
}

impl MessageQueue {
    /// Une file vide.
    pub fn new() -> Self {
        Self {
            state: KSpinLock::new(QueueState::default()),
            event: Event::create(EventType::SynchronizationEvent, false),
        }
    }

    /// Change la file par `change`, et rend ce qu'il rend avec ses bits de
    /// réveil et de changement après.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn with<R>(&self, change: impl FnOnce(&mut QueueState) -> R) -> (R, u16, u16) {
        let mut state = self.state.lock();
        let result = change(&mut state);
        (result, state.wake, state.change)
    }

    /// Réveille celui qui attend un message.
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn wake(&self) {
        self.event.set();
    }

    /// L'événement signalé à chaque message.
    pub fn event(&self) -> &Arc<Object<Event>> {
        &self.event
    }
}

impl Default for MessageQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// UserPostThreadMessage : `message` à la fin de la file de `thread`, qui
/// est réveillé. Un message posté est à la place du curseur (`pt` du MSG,
/// `ptCursor` de ReactOS), que GetMessagePos donnera.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn post(thread: &ThreadInfo, message: Msg32) {
    let (pt_x, pt_y) = crate::mouse::cursor_or_center();
    let ((), wake, change) = thread.queue.with(|queue| queue.post(Msg32 { pt_x, pt_y, ..message }));
    thread.mirror_queue_bits(wake, change);
    thread.queue.wake();
}

/// L'événement `event` pour `thread`, qui est réveillé : il le traitera à
/// son prochain PeekMessage, GetMessage ou WaitMessage ([`process_events`]).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn post_event(thread: &ThreadInfo, event: QueueEvent) {
    thread.queue.with(|queue| queue.post_event(event));
    thread.queue.wake();
}

/// handle_internal_events : le thread courant `thread` fait ce que disent
/// les événements de sa file, dans l'ordre ([`crate::input::activate_event`],
/// [`crate::input::deactivate_thread`], [`crate::winpos::frame_changed`]) ;
/// rend s'il y en avait.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread, sans rien tenir (des rappels).
pub fn process_events(thread: &ThreadInfo) -> bool {
    let mut any = false;
    while let Some(event) = thread.queue.with(QueueState::take_event).0 {
        any = true;
        match event {
            QueueEvent::Activate { hwnd, foreground_from } => {
                crate::input::activate_event(thread, hwnd, foreground_from);
            }
            QueueEvent::Deactivate { tid } => crate::input::deactivate_thread(thread, tid),
            QueueEvent::FrameChanged { hwnd } => crate::winpos::frame_changed(hwnd),
        }
    }
    any
}

/// L'entrée `message` pour `thread`, qui est réveillé : une touche
/// (`QS_KEY`), sans fenêtre ([`QueueState::key_target`]), ou un message de la
/// souris.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn post_input(thread: &ThreadInfo, message: Msg32) {
    let ((), wake, change) = thread.queue.with(|queue| queue.post_input(message));
    thread.mirror_queue_bits(wake, change);
    thread.queue.wake();
}

/// MsqPostQuitMessage : WM_QUIT de code `code` pour `thread`.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn post_quit(thread: &ThreadInfo, code: u32) {
    let ((), wake, change) = thread.queue.with(|queue| queue.post_quit(code));
    thread.mirror_queue_bits(wake, change);
    thread.queue.wake();
}

/// PeekMessage : le premier message de la file de `thread` que demande
/// `filter`, sorti si `remove` ; sinon, ses événements faits
/// ([`process_events`]), on regarde de nouveau ; sinon WM_PAINT pour une de ses fenêtres
/// qui a à se peindre, s'il en a (il ne sort pas : il revient tant que la
/// fenêtre n'est pas peinte) ; sinon WM_TIMER pour une de ses minuteries
/// prêtes, qui ne l'est plus si `remove`.
///
/// Un message brut de la souris est d'abord résolu
/// (`crate::mouse::resolve` : zone cliente ou cadre, double-clic) : sa forme
/// finale doit passer `filter`, sinon il reste dans la file et le suivant est
/// cherché ; il ne sort qu'ensuite (`crate::mouse::commit` : le dernier clic,
/// l'activation). Mangé (MA_*ANDEAT), ou sa fenêtre n'étant plus, le suivant
/// est cherché.
///
/// Le message trouvé passe ensuite par les crochets WH_GETMESSAGE du thread
/// (`crate::hook::get_message`), qui peuvent le changer, comme dans
/// co_IntGetPeekMessage : PeekMessage, GetMessage et les boucles du noyau
/// (menus, déplacement) les appellent ainsi. Avant eux, sa place et sa date
/// deviennent celles du dernier message ([`QueueState::note_last`]).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread, sans rien tenir (des rappels).
pub fn peek(thread: &ThreadInfo, filter: &Filter, remove: bool) -> Option<Msg32> {
    let mut message = peek_unhooked(thread, filter, remove)?;
    thread.queue.with(|queue| queue.note_last(&message));
    crate::hook::get_message(thread, &mut message, remove);
    Some(message)
}

/// [`peek`] sans les crochets.
fn peek_unhooked(thread: &ThreadInfo, filter: &Filter, remove: bool) -> Option<Msg32> {
    // The messages other threads sent come first, and never out.
    crate::sent::dispatch_all(thread);
    let mut skip = 0;
    loop {
        let ((found, paints, timers), wake, change) = thread
            .queue
            .with(|queue| (queue.peek_from(filter, remove, skip), queue.paints(), queue.wake & QS_TIMER != 0));
        thread.mirror_queue_bits(wake, change);
        let (index, raw) = match found {
            Some(Peeked::RawMouse { index, raw }) => (index, raw),
            Some(Peeked::Message(message)) => return Some(message),
            None => {
                // Events last (co_IntPeekMessage): done, then everything is
                // looked at again (they send messages, post some).
                if process_events(thread) {
                    crate::sent::dispatch_all(thread);
                    skip = 0;
                    continue;
                }
                if paints != 0 {
                    if let Some(paint) = crate::paint::paint_message(thread, filter) {
                        return Some(paint);
                    }
                }
                if timers {
                    return crate::timer::message(thread, filter, remove);
                }
                return None;
            }
        };
        let resolved = crate::mouse::resolve(thread, raw).filter(|resolved| filter.matches(&resolved.message));
        let taken = |thread: &ThreadInfo| {
            let (taken, wake, change) = thread.queue.with(|queue| queue.take_input(index, &raw));
            thread.mirror_queue_bits(wake, change);
            taken
        };
        let Some(resolved) = resolved else {
            // Its window gone, or another form than the filter asks: it
            // stays (a window gone, it never comes out: dropped when
            // removing), and the next one is looked at.
            if !(remove && crate::window::get(raw.hwnd).is_none() && taken(thread)) {
                skip = index + 1;
            }
            continue;
        };
        if remove && !taken(thread) {
            // A later move took its place: look again.
            continue;
        }
        match crate::mouse::commit(thread, resolved, remove) {
            Some(message) => return Some(message),
            // Eaten: out of the queue, the next one took its place.
            None => continue,
        }
    }
}

/// MsqIncPaintCountQueue pour `thread`, qui est réveillé.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn inc_paint(thread: &ThreadInfo) {
    let ((), wake, change) = thread.queue.with(QueueState::inc_paint);
    thread.mirror_queue_bits(wake, change);
    thread.queue.wake();
}

/// MsqDecPaintCountQueue pour `thread`.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn dec_paint(thread: &ThreadInfo) {
    let ((), wake, change) = thread.queue.with(QueueState::dec_paint);
    thread.mirror_queue_bits(wake, change);
}

/// Le compte de `thread` sans fenêtre à peindre : remis à zéro.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn clear_paints(thread: &ThreadInfo) {
    let ((), wake, change) = thread.queue.with(QueueState::clear_paints);
    thread.mirror_queue_bits(wake, change);
}

/// IntGetQueueStatus pour `thread`.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn status(thread: &ThreadInfo, flags: u16) -> u32 {
    let (status, wake, change) = thread.queue.with(|queue| queue.status(flags));
    thread.mirror_queue_bits(wake, change);
    status
}

/// IntMsqSetWakeMask (MsgWaitForMultipleObjects : NtUserCallOneParam,
/// ONEPARAM_ROUTINE_GETINPUTEVENT) : le handle de l'événement de la file du
/// thread courant `thread` (`hEventQueueClient`), que `user32` attend avec
/// les objets de l'appelant. Il est signalé tout de suite si la file a
/// changé pour l'un des bits du mot bas de `wake_mask` (`fsChangeBits`), ou,
/// avec MWMO_INPUTAVAILABLE dans son mot haut, si l'un d'eux est levé
/// (`fsWakeBits`) ; ensuite à chaque message, comme pour GetMessage. Pas
/// d'IdlePing : WaitForInputIdle n'est pas encore là.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn input_event(thread: &ThreadInfo, wake_mask: u32) -> u32 {
    let (mask, flags) = (wake_mask as u16, (wake_mask >> 16) as u16);
    let ((), wake, change) = thread.queue.with(|_| ());
    if change & mask != 0 || (flags & MWMO_INPUTAVAILABLE != 0 && wake & mask != 0) {
        thread.queue.wake();
    }
    thread.queue_event_handle()
}

/// GetMessage : le premier message de la file du thread courant `thread`
/// que demande `filter`, sorti ; attend qu'il en arrive un sinon (une
/// attente du mode utilisateur, que la fin du thread interrompt).
///
/// # Errors
/// Le statut d'une attente qui finit autrement ;
/// `STATUS_THREAD_IS_TERMINATING` ([`check_end`]).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread.
pub fn get(thread: &ThreadInfo, filter: &Filter) -> Result<Msg32, NtStatus> {
    loop {
        check_end()?;
        if let Some(message) = peek(thread, filter, true) {
            return Ok(message);
        }
        wait(thread)?;
    }
}

/// WaitMessage : attend qu'un message arrive dans la file du thread courant
/// `thread`, s'il n'y en a pas (ni message posté, ni entrée, ni fenêtre à
/// peindre, ni minuterie prête) ; les messages envoyés par d'autres threads
/// et les événements de la file sont traités, avant et pendant l'attente,
/// sans la finir.
///
/// # Errors
/// Le statut d'une attente qui finit autrement ;
/// `STATUS_THREAD_IS_TERMINATING` ([`check_end`]).
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread.
pub fn wait_message(thread: &ThreadInfo) -> Result<(), NtStatus> {
    let waking = QS_POSTMESSAGE | QS_KEY | QS_MOUSEMOVE | QS_MOUSEBUTTON | QS_PAINT | QS_TIMER;
    loop {
        check_end()?;
        // A message sent while the thread waits is handled here, and the
        // wait goes on: its sender may need it to post what ends the wait.
        // So are the events (its activation).
        crate::sent::dispatch_all(thread);
        if process_events(thread) {
            continue;
        }
        let ((), wake, _) = thread.queue.with(|_| ());
        if wake & waking != 0 {
            return Ok(());
        }
        wait(thread)?;
    }
}

/// `STATUS_THREAD_IS_TERMINATING` si la fin du thread courant est demandée. À
/// chaque tour d'une boucle de messages : une file qui n'est jamais vide
/// n'attend jamais, et une fenêtre dont la procédure n'est plus appelée ne se
/// peint plus, son WM_PAINT revient toujours.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn check_end() -> Result<(), NtStatus> {
    if ke::sched::current_thread_end_requested() {
        return Err(abi::ntstatus::STATUS_THREAD_IS_TERMINATING);
    }
    Ok(())
}

/// Attend l'événement de la file du thread courant `thread`, le verrou de
/// USER rendu.
fn wait(thread: &ThreadInfo) -> Result<(), NtStatus> {
    // SAFETY: the current Ps thread, at PASSIVE_LEVEL; `thread`, held by
    // the caller, keeps its queue and its event.
    let status = crate::user_lock::leave_for(|| unsafe {
        ke::dispatcher::ke_wait_for_single_object::<ke::sched::KePlatform>(
            thread.queue.event().dispatcher_object(),
            ke::dispatcher::ProcessorMode::User,
            false,
            None,
        )
    });
    match status {
        abi::ntstatus::STATUS_WAIT_0 => Ok(()),
        other => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(hwnd: u32, message: u32, w_param: u32) -> Msg32 {
        Msg32 { hwnd, message, w_param, ..Msg32::default() }
    }

    /// A key as `crate::input` queues it: without a window.
    fn key(message: u32, vk: u8) -> Msg32 {
        self::message(0, message, vk.into())
    }

    #[test]
    fn the_last_message_s_place_and_time_are_kept_but_not_wm_paint_s() {
        use abi::user::WM_RBUTTONUP;
        let mut queue = QueueState::default();
        assert_eq!((queue.last_point, queue.last_time), ((0, 0), 0), "none yet");
        let click = Msg32 { pt_x: 135, pt_y: -7, time: 1234, ..message(7, WM_RBUTTONUP, 0) };
        queue.note_last(&click);
        assert_eq!((queue.last_point, queue.last_time), ((135, -7), 1234));
        // They have neither: explorer asks after it painted what it selected.
        queue.note_last(&message(7, WM_PAINT, 0));
        queue.note_last(&message(0, WM_QUIT, 3));
        assert_eq!((queue.last_point, queue.last_time), ((135, -7), 1234), "still the click's");
    }

    #[test]
    fn a_key_goes_to_the_window_that_has_the_keyboard_when_it_comes_out() {
        // A dialog shows itself, then gives the keyboard to its Edit: what is
        // typed in between is for the Edit.
        let mut queue = QueueState { active: 5, focus: 7, ..QueueState::default() };
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        queue.post_input(key(WM_KEYDOWN, b'F'));
        queue.post_input(key(WM_KEYUP, b'F'));
        queue.focus = 8;
        let old = Filter { hwnd: 7, ..all };
        assert_eq!(queue.peek(&old, true), None, "nothing for the window that had it");
        let new = Filter { hwnd: 8, ..all };
        assert_eq!(queue.peek(&new, false).map(|m| (m.hwnd, m.message)), Some((8, WM_KEYDOWN)), "looked at");
        // Looked at, it still follows the keyboard.
        queue.focus = 9;
        assert_eq!(queue.peek(&all, true), Some(message(9, WM_KEYDOWN, b'F'.into())));
        assert_eq!(queue.peek(&all, true), Some(message(9, WM_KEYUP, b'F'.into())));
        assert_eq!(queue.wake & QS_KEY, 0, "none left");
    }

    #[test]
    fn without_a_window_that_has_the_keyboard_keys_are_system_keys_for_the_active_one() {
        let mut queue = QueueState { active: 5, focus: 7, ..QueueState::default() };
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        for message in [WM_KEYDOWN, WM_KEYUP] {
            queue.post_input(key(message, b'A'));
        }
        queue.focus = 0;
        let plain = Filter { min: WM_KEYDOWN, max: WM_KEYUP, ..all };
        assert_eq!(queue.peek(&plain, true), None, "the filter sees what they become");
        assert_eq!(queue.peek(&all, true), Some(message(5, WM_SYSKEYDOWN, b'A'.into())));
        // A window takes the keyboard: the next one is a plain key again.
        queue.focus = 7;
        assert_eq!(queue.peek(&all, true), Some(message(7, WM_KEYUP, b'A'.into())));
        // Alt's own keys are system keys wherever they go.
        queue.post_input(key(WM_SYSKEYDOWN, VK_LMENU));
        assert_eq!(queue.peek(&all, true), Some(message(7, WM_SYSKEYDOWN, VK_MENU.into())));
    }

    #[test]
    fn a_key_without_any_window_is_lost_but_the_thread_s_keys_know_it() {
        use abi::user::WM_LBUTTONDOWN;
        let mut queue = QueueState::default();
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        let (skipped, click) = (message(7, WM_LBUTTONDOWN, 1), message(8, WM_LBUTTONDOWN, 1));
        queue.post_input(key(WM_KEYDOWN, VK_LSHIFT));
        queue.post_input(skipped);
        queue.post_input(click);
        // The place 2 is that of the second click; the key leaves before it.
        assert_eq!(queue.peek_from(&all, true, 2), Some(Peeked::RawMouse { index: 1, raw: click }));
        assert_eq!(queue.wake & QS_KEY, 0, "the key is gone");
        assert!(is_down(&queue.keys, VK_SHIFT), "Shift is down all the same");
    }

    #[test]
    fn keys_come_after_posted_messages_and_change_the_thread_s_keys() {
        let mut queue = QueueState { focus: 7, ..QueueState::default() };
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        queue.post_input(key(WM_KEYDOWN, VK_LSHIFT));
        queue.post_input(key(WM_KEYDOWN, b'A'));
        queue.post(message(7, 0x0400, 1));
        assert_eq!(queue.wake & (QS_KEY | QS_POSTMESSAGE), QS_KEY | QS_POSTMESSAGE);
        assert_eq!(queue.peek(&all, true).map(|m| m.message), Some(0x0400), "posted first");
        assert!(!is_down(&queue.keys, VK_SHIFT), "no key out yet");
        let peeked = queue.peek(&all, false).unwrap();
        assert_eq!((peeked.message, peeked.w_param), (WM_KEYDOWN, u32::from(VK_SHIFT)), "the common key");
        assert!(is_down(&queue.keys, VK_LSHIFT) && is_down(&queue.keys, VK_SHIFT), "the common key too");
        queue.peek(&all, true);
        let only_window_8 = Filter { hwnd: 8, min: 0, max: 0 };
        assert_eq!(queue.peek(&only_window_8, true), None, "the filter applies");
        assert_eq!(queue.peek(&all, true).map(|m| m.w_param), Some(u32::from(b'A')));
        assert_eq!(queue.wake & QS_KEY, 0, "no key left");
        queue.post_input(key(WM_KEYUP, VK_LSHIFT));
        queue.post_quit(0);
        assert_eq!(queue.peek(&all, true).map(|m| m.message), Some(WM_QUIT), "WM_QUIT before the keys");
        queue.peek(&all, true);
        assert!(!is_down(&queue.keys, VK_SHIFT) && is_locked_key(&queue.keys, VK_LSHIFT), "up, toggled once");
    }

    fn is_locked_key(keys: &KeyState, vk: u8) -> bool {
        crate::kbdtables::is_locked(keys, vk)
    }

    #[test]
    fn pointer_messages_cannot_be_posted() {
        assert!(is_pointer_message(0x0001, 0), "WM_CREATE");
        assert!(is_pointer_message(0x000C, 0), "WM_SETTEXT");
        assert!(!is_pointer_message(0x0400, 0), "WM_USER");
        assert!(!is_pointer_message(WM_DEVICECHANGE, 0x0007), "WM_DEVICECHANGE without a pointer");
        assert!(is_pointer_message(WM_DEVICECHANGE, 0x8000), "WM_DEVICECHANGE with one");
    }

    #[test]
    fn a_pointer_message_with_a_null_lparam_carries_nothing() {
        const WM_SETTINGCHANGE: u32 = 0x001A;
        assert!(carries_pointer(WM_SETTINGCHANGE, 0x2F, 0x0012_F000), "a section's name");
        assert!(!carries_pointer(WM_SETTINGCHANGE, 0x2F, 0), "no section");
        assert!(!carries_pointer(0x0400, 0, 0x0012_F000), "WM_USER: a value");
    }

    #[test]
    fn filters_pick_windows_and_ranges() {
        let thread = message(0, 0x401, 0);
        let window = message(0x0002_0020, 0x402, 0);
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        assert!(all.matches(&thread) && all.matches(&window));
        let thread_only = Filter { hwnd: u32::MAX, ..all };
        assert!(thread_only.matches(&thread) && !thread_only.matches(&window));
        let one_window = Filter { hwnd: 0x0002_0020, ..all };
        assert!(!one_window.matches(&thread) && one_window.matches(&window));
        let range = Filter { min: 0x402, max: 0x402, ..all };
        assert!(!range.matches(&thread) && range.matches(&window));
    }

    #[test]
    fn messages_come_out_in_order_then_quit() {
        let mut queue = QueueState::default();
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        assert_eq!(queue.peek(&all, true), None);
        queue.post(message(0, 0x401, 1));
        queue.post(message(0, 0x402, 2));
        queue.post_quit(7);
        let second = Filter { min: 0x402, max: 0x402, ..all };
        assert_eq!(queue.peek(&second, false).map(|m| m.w_param), Some(2), "looked at, left");
        assert_eq!(queue.peek(&all, true).map(|m| m.w_param), Some(1));
        assert_eq!(queue.peek(&all, true).map(|m| m.w_param), Some(2));
        let quit = queue.peek(&all, true).unwrap();
        assert_eq!((quit.message, quit.w_param), (WM_QUIT, 7), "WM_QUIT once the posted ones are out");
        assert_eq!(queue.peek(&all, true), None, "once");
    }

    #[test]
    fn qs_paint_lasts_while_windows_have_to_paint() {
        let mut queue = QueueState::default();
        queue.inc_paint();
        queue.inc_paint();
        assert_eq!((queue.paints(), queue.wake & QS_PAINT, queue.change & QS_PAINT), (2, QS_PAINT, QS_PAINT));
        assert_eq!(queue.status(QS_PAINT), 0x0020_0020, "changed and present");
        queue.dec_paint();
        assert_eq!((queue.paints(), queue.wake & QS_PAINT), (1, QS_PAINT), "one window left");
        queue.dec_paint();
        assert_eq!((queue.paints(), queue.wake & QS_PAINT), (0, 0));
        queue.dec_paint();
        assert_eq!(queue.paints(), 0, "never below zero");
        queue.inc_paint();
        queue.clear_paints();
        assert_eq!((queue.paints(), queue.status(QS_PAINT)), (0, 0));
    }

    #[test]
    fn qs_timer_follows_the_ready_timers_and_is_looked_at_by_peek() {
        let mut queue = QueueState::default();
        queue.set_timers_ready(true);
        assert_eq!(queue.status(QS_TIMER), 0x0010_0010, "changed and present");
        queue.set_timers_ready(true);
        assert_eq!(queue.status(QS_TIMER), 0x0010_0000, "no new change while still ready");
        queue.set_timers_ready(false);
        queue.set_timers_ready(true);
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        assert_eq!(queue.peek(&all, true), None, "WM_TIMER comes from crate::timer");
        assert_eq!((queue.wake & QS_TIMER, queue.change & QS_TIMER), (QS_TIMER, 0), "looked at");
        queue.post(message(0, 0x401, 1));
        queue.peek(&all, true);
        assert_eq!(queue.wake & QS_TIMER, QS_TIMER, "posted messages leave it");
        queue.set_timers_ready(false);
        assert_eq!(queue.status(QS_TIMER), 0);
    }

    #[test]
    fn sent_messages_wait_apart_in_order_and_can_be_withdrawn() {
        let mut queue = QueueState::default();
        let first = crate::sent::SentMessage::new(0x20, 0x400, 1, 0, false);
        let second = crate::sent::SentMessage::new(0x20, 0x401, 2, 0, false);
        queue.push_sent(first.clone());
        queue.push_sent(second.clone());
        assert_eq!(queue.status(QS_SENDMESSAGE), 0x0040_0040, "changed and present");
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        assert_eq!(queue.peek(&all, true), None, "never a message GetMessage returns");
        assert!(queue.remove_sent(&first), "its sender gave up");
        assert!(!queue.remove_sent(&first), "once");
        assert_eq!(queue.pop_sent().map(|sent| sent.wparam), Some(2));
        assert_eq!(queue.wake & QS_SENDMESSAGE, 0, "none left");
        assert!(queue.pop_sent().is_none());
    }

    #[test]
    fn the_last_sent_message_taken_clears_its_change_bit() {
        // The loader of Inno Setup waits for its setup.tmp with
        // MsgWaitForMultipleObjects(QS_ALLINPUT), and setup.tmp sends to the
        // loader's window: the change bit of QS_SENDMESSAGE stayed set, so
        // user32 returned at once, before waiting, and the loader looped
        // after setup.tmp had ended, until the bench terminated it.
        let mut queue = QueueState::default();
        queue.push_sent(crate::sent::SentMessage::new(0x20, 0x400, 1, 0, false));
        queue.push_sent(crate::sent::SentMessage::new(0x20, 0x401, 2, 0, false));
        assert_eq!(queue.change & QS_SENDMESSAGE, QS_SENDMESSAGE);
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        assert_eq!(queue.peek(&all, true), None);
        assert_eq!(queue.change & QS_SENDMESSAGE, QS_SENDMESSAGE, "PeekMessage leaves it: one is still there");
        queue.pop_sent();
        assert_eq!(queue.change & QS_SENDMESSAGE, QS_SENDMESSAGE, "one left");
        queue.pop_sent();
        assert_eq!((queue.wake & QS_SENDMESSAGE, queue.change & QS_SENDMESSAGE), (0, 0), "none left: both bits");
        let withdrawn = crate::sent::SentMessage::new(0x20, 0x402, 3, 0, false);
        queue.push_sent(withdrawn.clone());
        assert!(queue.remove_sent(&withdrawn), "its sender gave up");
        assert_eq!((queue.wake & QS_SENDMESSAGE, queue.change & QS_SENDMESSAGE), (0, 0), "withdrawn: both bits");
    }

    #[test]
    fn a_raw_mouse_message_stays_until_its_final_form_is_taken() {
        // Codex's review of #79: a filter that only one form of a raw click
        // could match took the click out before its form was known.
        use abi::user::{WM_LBUTTONDBLCLK, WM_LBUTTONDOWN};
        let mut queue = QueueState { focus: 7, ..QueueState::default() };
        let click = message(7, WM_LBUTTONDOWN, 1);
        queue.post_input(click);
        queue.post_input(key(WM_KEYDOWN, b'A'));
        let double_only = Filter { hwnd: 0, min: WM_LBUTTONDBLCLK, max: WM_LBUTTONDBLCLK };
        assert_eq!(
            queue.peek_from(&double_only, true, 0),
            Some(Peeked::RawMouse { index: 0, raw: click }),
            "looked at: it could be a double-click"
        );
        assert_eq!(queue.peek_from(&double_only, true, 1), None, "skipped: no other candidate");
        assert!(!queue.take_input(0, &message(7, WM_LBUTTONDOWN, 2)), "not the one looked at");
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        assert_eq!(
            queue.peek_from(&all, true, 1).map(|found| matches!(found, Peeked::Message(_))),
            Some(true),
            "the key after it"
        );
        assert!(queue.take_input(0, &click), "the click, still there, comes out");
        assert_eq!(queue.wake & (QS_MOUSEBUTTON | QS_KEY), 0, "nothing left");
    }

    #[test]
    fn quit_waits_for_posted_messages_even_unfiltered() {
        let mut queue = QueueState::default();
        queue.post(message(0, 0x401, 1));
        queue.post_quit(0);
        let other = Filter { hwnd: 0, min: 0x500, max: 0x500 };
        assert_eq!(queue.peek(&other, true), None, "a posted message remains");
    }

    #[test]
    fn wake_and_change_bits_follow_the_queue() {
        let mut queue = QueueState::default();
        let posted = QS_POSTMESSAGE | QS_ALLPOSTMESSAGE;
        assert_eq!(queue.status(0x04FF), 0);
        queue.post(message(0, 0x401, 1));
        assert_eq!((queue.wake, queue.change), (posted, posted));
        assert_eq!(queue.status(0x04FF), 0x0008_0008, "changed and present (QS_ALLINPUT)");
        assert_eq!(queue.status(0x04FF), 0x0008_0000, "the change seen");
        queue.post(message(0, 0x402, 1));
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        queue.peek(&all, true);
        assert_eq!((queue.wake, queue.change), (posted, 0), "looked at; one left");
        queue.peek(&all, true);
        assert_eq!(queue.wake, 0, "empty");
    }

    #[test]
    fn a_destroyed_window_takes_its_messages_out_of_the_queue() {
        let mut queue = QueueState::default();
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        queue.post(message(7, 0x0400, 1));
        queue.post(message(8, 0x0400, 2));
        queue.post(message(0, 0x0400, 3));
        queue.post_input(key(WM_KEYDOWN, b'A'));
        queue.post_input(message(7, WM_LBUTTONDOWN, 1));
        let to_7 = crate::sent::SentMessage::new(7, 0x401, 0, 0, true);
        let to_8 = crate::sent::SentMessage::new(8, 0x402, 0, 0, true);
        queue.push_sent(to_7.clone());
        queue.push_sent(to_8.clone());
        (queue.active, queue.focus, queue.capture) = (7, 7, 8);
        let gone = queue.remove_window_messages(7);
        assert_eq!(gone.len(), 1);
        assert!(Arc::ptr_eq(&gone[0], &to_7), "its sent message, for its sender");
        assert_eq!((queue.active, queue.focus, queue.capture), (0, 0, 8), "neither active nor focused");
        assert_eq!(queue.wake & (QS_KEY | QS_MOUSEBUTTON), QS_KEY, "its click gone, its key kept");
        assert_eq!(queue.peek(&all, true).map(|m| m.w_param), Some(2), "another window's");
        assert_eq!(queue.peek(&all, true).map(|m| m.w_param), Some(3), "the thread's");
        queue.focus = 8;
        assert_eq!(queue.peek(&all, true), Some(message(8, WM_KEYDOWN, b'A'.into())), "for the next one");
        assert_eq!(queue.peek(&all, true), None);
        assert!(queue.pop_sent().is_some_and(|sent| Arc::ptr_eq(&sent, &to_8)), "another window's stays");
    }

    #[test]
    fn events_wait_apart_and_the_stale_ones_go() {
        let mut queue = QueueState::default();
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        let activate = |hwnd| QueueEvent::Activate { hwnd, foreground_from: Some(4) };
        queue.post_event(activate(7));
        queue.post_event(QueueEvent::Deactivate { tid: 8 });
        queue.post_event(activate(9));
        assert_eq!((queue.wake, queue.peek(&all, true)), (0, None), "not messages, no wake bit");
        // The thread activates itself: the activations before the first
        // deactivation are stale.
        queue.remove_activations();
        assert_eq!(queue.take_event(), Some(QueueEvent::Deactivate { tid: 8 }));
        assert_eq!(queue.take_event(), Some(activate(9)), "after the deactivation: kept");
        assert_eq!(queue.take_event(), None);
        // The thread gains the foreground back: its deactivations go.
        queue.post_event(QueueEvent::Deactivate { tid: 8 });
        queue.post_event(activate(7));
        queue.post_event(QueueEvent::Deactivate { tid: 9 });
        assert!(queue.remove_deactivations());
        assert!(!queue.remove_deactivations(), "none left");
        // A destroyed window takes its activation; the end of the thread
        // takes everything.
        queue.post_event(activate(9));
        queue.remove_window_messages(7);
        assert_eq!(queue.take_event(), Some(activate(9)));
        queue.post_event(activate(7));
        queue.clear();
        assert_eq!(queue.take_event(), None);
    }

    #[test]
    fn a_frame_to_compute_waits_once_for_each_window() {
        let mut queue = QueueState::default();
        let frame = |hwnd| QueueEvent::FrameChanged { hwnd };
        for hwnd in [7, 9, 7, 9, 11] {
            queue.post_event(frame(hwnd));
        }
        // The thread's activation does not touch them; a destroyed window
        // takes its own.
        queue.remove_activations();
        assert!(!queue.remove_deactivations());
        queue.remove_window_messages(9);
        assert_eq!([queue.take_event(), queue.take_event()], [Some(frame(7)), Some(frame(11))]);
        assert_eq!(queue.take_event(), None);
        queue.post_event(frame(7));
        assert_eq!(queue.take_event(), Some(frame(7)), "again, once the first is done");
    }

    #[test]
    fn the_end_of_its_thread_empties_the_queue() {
        let mut queue = QueueState::default();
        let all = Filter { hwnd: 0, min: 0, max: 0 };
        queue.post(message(7, 0x0400, 1));
        queue.post_input(key(WM_KEYDOWN, b'A'));
        queue.post_quit(3);
        queue.inc_paint();
        queue.set_timers_ready(true);
        queue.push_sent(crate::sent::SentMessage::new(7, 0x401, 0, 0, true));
        (queue.active, queue.focus, queue.capture) = (7, 7, 7);
        let sent = queue.clear();
        assert_eq!(sent.len(), 1, "the sent message, for its sender");
        assert_eq!((queue.wake, queue.change, queue.paints()), (0, 0, 0));
        assert_eq!((queue.active, queue.focus, queue.capture), (0, 0, 0));
        assert_eq!(queue.peek(&all, true), None, "no WM_QUIT either");
        assert!(queue.pop_sent().is_none());
    }
}
