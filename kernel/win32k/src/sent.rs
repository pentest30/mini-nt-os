//! Les messages envoyés à la fenêtre d'un autre thread (02 §7.2 ;
//! co_MsqSendMessage et co_MsqDispatchOneSentMessage de `msgqueue.c` de
//! ReactOS, comme spécification).
//!
//! SendMessage vers une fenêtre d'un autre thread met le message parmi les
//! messages envoyés de la file de ce thread (`QS_SENDMESSAGE`) et le
//! réveille ; l'envoyeur attend la réponse ([`send`]). Le destinataire
//! traite ses messages envoyés, dans l'ordre ([`dispatch_all`]) : au début de
//! chaque PeekMessage et GetMessage, dans WaitMessage, et pendant qu'il
//! attend lui-même une réponse, si bien que deux threads qui s'envoient des
//! messages l'un à l'autre ne se bloquent pas. La procédure de la fenêtre
//! est appelée dans le thread qui la possède, et sa valeur revient à
//! l'envoyeur. GetMessage ne rend jamais un message envoyé : il le traite et
//! attend la suite.
//!
//! Dans un même processus, `lParam` passe tel quel (ses pointeurs y restent
//! valides) ; vers un autre processus, un message qui porte un pointeur n'est
//! pas encore traduit (refusé, journalisé une fois). Seul WM_COPYDATA l'est :
//! ses données sont copiées à l'envoi, vers tout autre thread, et données au
//! destinataire dans sa mémoire ([`crate::copydata`]). Un message de win32k
//! dont `lParam` est un tampon du noyau (WM_WINDOWPOSCHANGING et son
//! WINDOWPOS, WM_NCCALCSIZE…) emporte une copie du tampon
//! ([`send_buffer`]) : le thread destinataire l'emballe vers son mode
//! utilisateur comme pour un envoi à lui-même, et l'envoyeur reprend à la
//! réponse ce que la procédure y a écrit.
//!
//! Le destinataire peut finir sans répondre : sa fin rend ses messages
//! envoyés à leurs envoyeurs ([`abandon_all`], par le rappel de Ps à la fin
//! d'un thread GUI, `crate::destroy`), comme la destruction de la fenêtre
//! visée ([`SentMessage::abandon`]) ; l'envoi échoue alors aussitôt. Par
//! sûreté, l'envoyeur regarde aussi toutes les [`SLICE_MS`] ms si le
//! destinataire vit encore, quoi qui le réveille entre-temps.
//! SendMessageTimeout borne l'attente ; SendNotifyMessage n'attend pas
//! ([`notify`]) : un message qui porte un pointeur lui est refusé
//! (`ERROR_MESSAGE_SYNC_ONLY`), l'envoyeur pouvant rendre sa mémoire avant
//! que le destinataire la lise.
//!
//! Un message à pointeur dont le `lParam` est nul n'a rien à traduire : il
//! va à un autre processus, et SendNotifyMessage l'accepte
//! ([`crate::queue::carries_pointer`]). La diffusion du noyau aux fenêtres
//! de premier niveau ([`broadcast`]) : co_IntSendMessageTimeout de
//! HWND_BROADCAST.
//!
//! Les crochets de bas niveau passent aussi par là ([`send_hook`],
//! `MSQ_ISHOOK` de ReactOS) : le thread d'entrée brute, sans file, met
//! l'appel du crochet parmi les messages envoyés du thread qui l'a posé, et
//! attend sa valeur un temps borné ; ce thread appelle sa procédure
//! (`crate::hook::call_sent`) quand il traite ses messages envoyés. Un tel
//! appel n'a pas de fenêtre (`hwnd` nul) : aucune destruction de fenêtre ne
//! le retire.
//!
//! Pas encore : InSendMessage(Ex), ReplyMessage, SendMessageCallback,
//! SMTO_ABORTIFHUNG et SMTO_BLOCK, les crochets WH_CALLWNDPROC, la
//! diffusion demandée par le mode utilisateur (HWND_BROADCAST de
//! SendMessage).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use abi::ntstatus::{NtStatus, STATUS_TIMEOUT, STATUS_WAIT_0};
use abi::user::WM_COPYDATA;
use ex::{Event, EventType};
use hal::sync::KSpinLock;
use ob::Object;

use crate::copydata::{ClientBlock, CopyData};
use crate::gui::ThreadInfo;
use crate::window::LParam;

/// L'envoyeur regarde, à ce rythme, si le destinataire vit encore.
pub const SLICE_MS: u32 = 250;

/// Une milliseconde en unités du temps d'interruption (100 ns).
const MILLISECOND: u64 = 10_000;

/// L'appel d'un crochet de bas niveau mis parmi les messages envoyés : le
/// crochet et son code (le type est le `message`, le `wParam` le `wparam`,
/// ce que désigne `lParam` le tampon).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HookCall {
    pub handle: u32,
    pub code: i32,
}

/// Un message envoyé (`USER_SENT_MESSAGE`).
pub struct SentMessage {
    pub hwnd: u32,
    pub message: u32,
    pub wparam: u32,
    pub lparam: u32,
    /// L'appel d'un crochet de bas niveau plutôt qu'un message à une
    /// fenêtre.
    pub hook: Option<HookCall>,
    /// `MSQ_INJECTMODULE` : le processus du thread charge la DLL du crochet
    /// d'API (faux) ou la décharge (vrai), plutôt qu'un message
    /// (`crate::apihook`).
    pub api_hook_unload: Option<bool>,
    /// La valeur de la procédure, une fois revenue.
    reply: KSpinLock<Option<u32>>,
    /// Le destinataire ne répondra pas : son thread a fini, ou sa fenêtre
    /// est détruite.
    abandoned: AtomicBool,
    /// Le tampon du noyau que désigne `lParam`, copié, et si la procédure
    /// y écrit ; le destinataire le prend le temps de la procédure.
    buffer: KSpinLock<Option<(Vec<u8>, bool)>>,
    /// Les données d'un WM_COPYDATA, copiées chez l'envoyeur ; le
    /// destinataire les prend pour les mettre dans sa mémoire.
    copy_data: KSpinLock<Option<CopyData>>,
    /// Signalé à la réponse ; `None` pour SendNotifyMessage, que personne
    /// n'attend.
    done: Option<Arc<Object<Event>>>,
}

impl SentMessage {
    /// Le message `message` pour la fenêtre `hwnd` ; `waited` : son
    /// envoyeur en attend la réponse.
    pub fn new(hwnd: u32, message: u32, wparam: u32, lparam: u32, waited: bool) -> Arc<Self> {
        Arc::new(Self::build(hwnd, message, wparam, lparam, waited))
    }

    fn build(hwnd: u32, message: u32, wparam: u32, lparam: u32, waited: bool) -> Self {
        Self {
            hwnd,
            message,
            wparam,
            lparam,
            hook: None,
            api_hook_unload: None,
            reply: KSpinLock::new(None),
            abandoned: AtomicBool::new(false),
            buffer: KSpinLock::new(None),
            copy_data: KSpinLock::new(None),
            done: waited.then(|| Event::create(EventType::NotificationEvent, false)),
        }
    }

    /// L'appel du crochet `handle`, de type `id`, avec `code`, `wparam` et
    /// la copie `record` de ce que désigne `lParam`, que la procédure lit
    /// seulement ; son envoyeur en attend la valeur. Sans fenêtre.
    pub fn hook(handle: u32, id: i32, code: i32, wparam: u32, record: Vec<u8>) -> Arc<Self> {
        let mut sent = Self::build(0, id as u32, wparam, 0, true);
        sent.hook = Some(HookCall { handle, code });
        sent.buffer = KSpinLock::new(Some((record, false)));
        Arc::new(sent)
    }

    /// La DLL du crochet d'API à charger, ou à décharger (`unload`), par le
    /// processus du destinataire ; sans fenêtre, et personne n'attend.
    fn api_hook(unload: bool) -> Arc<Self> {
        let mut sent = Self::build(0, 0, 0, 0, false);
        sent.api_hook_unload = Some(unload);
        Arc::new(sent)
    }

    /// Le message `message` pour la fenêtre `hwnd`, dont `lParam` est la
    /// copie `bytes` d'un tampon du noyau, où la procédure écrit si
    /// `write_back` ; son envoyeur en attend la réponse.
    pub fn with_buffer(hwnd: u32, message: u32, wparam: u32, bytes: Vec<u8>, write_back: bool) -> Arc<Self> {
        let sent = Self::new(hwnd, message, wparam, 0, true);
        *sent.buffer.lock() = Some((bytes, write_back));
        sent
    }

    /// WM_COPYDATA pour la fenêtre `hwnd`, avec les données `copy` ; son
    /// envoyeur en attend la réponse.
    fn with_copy_data(hwnd: u32, wparam: u32, copy: CopyData) -> Arc<Self> {
        let mut sent = Self::build(hwnd, WM_COPYDATA, wparam, 0, true);
        sent.copy_data = KSpinLock::new(Some(copy));
        Arc::new(sent)
    }

    /// Prend le tampon, le temps de la procédure.
    fn take_buffer(&self) -> Option<(Vec<u8>, bool)> {
        self.buffer.lock().take()
    }

    /// Rend le tampon, tel que la procédure l'a laissé.
    fn put_back(&self, bytes: Vec<u8>, write_back: bool) {
        *self.buffer.lock() = Some((bytes, write_back));
    }

    /// Recopie dans `bytes` ce que la procédure a écrit dans le tampon, si
    /// elle y écrit (`write_back`) ; rien sinon, ou s'il n'est pas revenu.
    fn copy_back(&self, bytes: &mut [u8]) {
        if let Some((copy, true)) = &*self.buffer.lock() {
            let length = copy.len().min(bytes.len());
            bytes[..length].copy_from_slice(&copy[..length]);
        }
    }

    /// La valeur de la procédure, si elle est revenue.
    pub fn reply(&self) -> Option<u32> {
        *self.reply.lock()
    }

    /// La procédure a rendu `result` : l'envoyeur est réveillé.
    pub fn complete(&self, result: u32) {
        *self.reply.lock() = Some(result);
        if let Some(done) = &self.done {
            done.set();
        }
    }

    /// Le destinataire ne répondra pas (son thread a fini, ou la fenêtre
    /// visée est détruite) : l'envoyeur est réveillé, et son envoi échoue
    /// ([`SendError::Gone`]).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL.
    pub fn abandon(&self) {
        self.abandoned.store(true, Ordering::Release);
        if let Some(done) = &self.done {
            done.set();
        }
    }

    /// Le destinataire ne répondra pas.
    pub fn is_abandoned(&self) -> bool {
        self.abandoned.load(Ordering::Acquire)
    }
}

/// Les messages envoyés à un thread qui finit, ou à une fenêtre détruite,
/// sont rendus à leurs envoyeurs ([`SentMessage::abandon`]).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn abandon_all(sent: Vec<Arc<SentMessage>>) {
    for message in sent {
        message.abandon();
    }
}

impl core::fmt::Debug for SentMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SentMessage")
            .field("hwnd", &self.hwnd)
            .field("message", &self.message)
            .field("wparam", &self.wparam)
            .field("lparam", &self.lparam)
            .field("hook", &self.hook)
            .field("reply", &self.reply())
            .finish()
    }
}

/// Pourquoi un envoi n'a pas de réponse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendError {
    /// Le délai de SendMessageTimeout est passé.
    Timeout,
    /// Le thread de la fenêtre est fini.
    Gone,
    /// Le message porte un pointeur vers un autre processus (pas encore).
    Unmarshalled,
    /// Les données d'un WM_COPYDATA n'ont pas pu être copiées : illisibles,
    /// trop grandes ou sans place ([`CopyData::capture`]).
    Copy(NtStatus),
    /// SendNotifyMessage d'un message qui porte un pointeur
    /// (`ERROR_MESSAGE_SYNC_ONLY`).
    SyncOnly,
    /// L'attente de l'envoyeur s'est finie autrement (sa fin).
    Wait(NtStatus),
}

impl SendError {
    /// Le statut d'un envoi du noyau sans réponse.
    pub fn status(self) -> NtStatus {
        match self {
            Self::Timeout => abi::ntstatus::STATUS_IO_TIMEOUT,
            Self::Gone => abi::ntstatus::STATUS_INVALID_HANDLE,
            Self::Unmarshalled | Self::SyncOnly => abi::ntstatus::STATUS_NOT_IMPLEMENTED,
            Self::Copy(status) | Self::Wait(status) => status,
        }
    }
}

/// SendMessage(Timeout) de `message` à `window`, depuis le thread courant
/// `current` : la procédure appelée directement pour une fenêtre de
/// `current` ou de win32k, par la file de son thread sinon ([`send`]).
///
/// # Errors
/// [`SendError`] ; [`SendError::Wait`] pour un rappel qui échoue.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn send_to_window(
    current: &ThreadInfo,
    window: &Arc<crate::window::Window>,
    message: u32,
    wparam: u32,
    lparam: u32,
    timeout_ms: Option<u32>,
) -> Result<u32, SendError> {
    if window.pti == 0 || window.pti == current.server {
        return crate::window::send_message(window, message, wparam, LParam::Value(lparam)).map_err(SendError::Wait);
    }
    let target = crate::gui::thread_info_of(window.pti).ok_or(SendError::Gone)?;
    send(current, &target, window.handle, message, wparam, lparam, timeout_ms)
}

/// SendNotifyMessage de `message` à `window` : appelée tout de suite pour
/// une fenêtre de `current` ou de win32k, mise dans la file de son thread
/// sans attendre sinon ([`notify`]).
///
/// # Errors
/// [`SendError`].
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn notify_window(
    current: &ThreadInfo,
    window: &Arc<crate::window::Window>,
    message: u32,
    wparam: u32,
    lparam: u32,
) -> Result<(), SendError> {
    if window.pti == 0 || window.pti == current.server {
        return crate::window::send_message(window, message, wparam, LParam::Value(lparam))
            .map(|_| ())
            .map_err(SendError::Wait);
    }
    let target = crate::gui::thread_info_of(window.pti).ok_or(SendError::Gone)?;
    notify(&target, window.handle, message, wparam, lparam)
}

/// co_IntSendMessageTimeout de HWND_BROADCAST, depuis le noyau : `message`
/// à chaque fenêtre de premier niveau du bureau du thread courant
/// `current`, `timeout_ms` au plus chacune. Une fenêtre dont le thread n'a
/// pas répondu à temps le reçoit plus tard, sans attente
/// ([`notify_window`]) : comme Windows, qui livre le message d'un
/// SendMessageTimeout dépassé ; ReactOS le retire (la barre des tâches
/// d'`explorer`, occupée, restait en bas de l'ancien écran après un
/// WM_DISPLAYCHANGE).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir. Rappelle le
/// mode utilisateur.
pub fn broadcast(current: &ThreadInfo, message: u32, wparam: u32, lparam: u32, timeout_ms: u32) {
    let Some(desktop) = current.desktop() else { return };
    let top_level = crate::window::children(&desktop.desktop.window, false);
    for window in top_level.into_iter().filter_map(crate::window::get) {
        if send_to_window(current, &window, message, wparam, lparam, Some(timeout_ms)) == Err(SendError::Timeout) {
            log::info!(
                "win32k: message {message:#x} to {:#x}: no answer within {timeout_ms} ms, sent later",
                window.handle
            );
            let _ = notify_window(current, &window, message, wparam, lparam);
        }
    }
}

/// SendNotifyMessage de HWND_BROADCAST, depuis le noyau : `message` à chaque
/// fenêtre de premier niveau du bureau du thread courant `current`, sans
/// attendre celles d'un autre thread ([`notify_window`]).
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir. Rappelle le
/// mode utilisateur.
pub fn notify_all(current: &ThreadInfo, message: u32, wparam: u32, lparam: u32) {
    let Some(desktop) = current.desktop() else { return };
    let top_level = crate::window::children(&desktop.desktop.window, false);
    for window in top_level.into_iter().filter_map(crate::window::get) {
        let _ = notify_window(current, &window, message, wparam, lparam);
    }
}

/// Met `sent` parmi les messages envoyés de `target`, qui est réveillé.
fn queue_to(target: &ThreadInfo, sent: Arc<SentMessage>) {
    let ((), wake, change) = target.queue.with(|queue| queue.push_sent(sent));
    target.mirror_queue_bits(wake, change);
    target.queue.wake();
}

/// Demande au processus de `target` de charger la DLL du crochet d'API, ou de
/// la décharger (`unload`), quand ce thread traitera ses messages envoyés
/// (co_MsqSendMessageAsync, `MSQ_INJECTMODULE`).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn ask_api_hook(target: &ThreadInfo, unload: bool) {
    queue_to(target, SentMessage::api_hook(unload));
}

/// Retire `sent` des messages envoyés de `target`, s'il n'en est pas
/// encore sorti.
fn withdraw(target: &ThreadInfo, sent: &Arc<SentMessage>) {
    let (_, wake, change) = target.queue.with(|queue| queue.remove_sent(sent));
    target.mirror_queue_bits(wake, change);
}

/// Le message vers un autre processus que `current` porte un pointeur
/// qu'il faudrait traduire.
fn unmarshalled(current: &ThreadInfo, target: &ThreadInfo, message: u32, wparam: u32, lparam: u32) -> bool {
    if !crate::queue::carries_pointer(message, wparam, lparam) {
        return false;
    }
    let process = |thread: &ThreadInfo| crate::gui::process_id_of(thread.server);
    if process(current) == process(target) {
        return false;
    }
    static REPORTED: AtomicBool = AtomicBool::new(false);
    if !REPORTED.swap(true, Ordering::Relaxed) {
        log::warn!("win32k: message {message:#x} with a pointer sent to another process: not yet");
    }
    true
}

/// co_MsqSendMessage : envoie `message` à la fenêtre `hwnd` du thread
/// `target`, depuis le thread courant `current`, et attend la valeur de sa
/// procédure, au plus `timeout_ms` ms s'il est donné. Pendant l'attente, les
/// messages envoyés à `current` sont traités. Les données d'un WM_COPYDATA
/// sont d'abord copiées ([`crate::copydata`]).
///
/// # Errors
/// [`SendError`].
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn send(
    current: &ThreadInfo,
    target: &Arc<ThreadInfo>,
    hwnd: u32,
    message: u32,
    wparam: u32,
    lparam: u32,
    timeout_ms: Option<u32>,
) -> Result<u32, SendError> {
    if message == WM_COPYDATA && lparam != 0 {
        let copy = CopyData::capture(lparam, ke::usermem::copy_from_user).map_err(SendError::Copy)?;
        return wait_reply(Some(current), target, SentMessage::with_copy_data(hwnd, wparam, copy), timeout_ms);
    }
    if unmarshalled(current, target, message, wparam, lparam) {
        return Err(SendError::Unmarshalled);
    }
    wait_reply(Some(current), target, SentMessage::new(hwnd, message, wparam, lparam, true), timeout_ms)
}

/// co_IntCallLowLevelHook : l'appel du crochet `handle`, de type `id`, avec
/// `code`, `wparam` et la copie `record` de ce que désigne `lParam`, mis
/// parmi les messages envoyés de `target` (le thread qui l'a posé), depuis
/// un thread sans file (le thread d'entrée brute) ; rend la valeur de la
/// procédure, attendue au plus `timeout_ms` ms. À l'échéance, un appel
/// encore dans la file en est retiré et ne sera pas fait ; un appel que
/// `target` a déjà pris ([`dispatch_one`]) va au bout, et sa valeur est
/// perdue. ReactOS ne retire aussi qu'un message pas encore distribué
/// (co_MsqSendMessage).
///
/// # Errors
/// [`SendError::Timeout`], [`SendError::Gone`] (le thread a fini),
/// [`SendError::Wait`].
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir.
pub fn send_hook(
    target: &Arc<ThreadInfo>,
    handle: u32,
    id: i32,
    code: i32,
    wparam: u32,
    record: &[u8],
    timeout_ms: u32,
) -> Result<u32, SendError> {
    wait_reply(None, target, SentMessage::hook(handle, id, code, wparam, record.to_vec()), Some(timeout_ms))
}

/// co_MsqSendMessage d'un message de win32k dont `lParam` est le tampon du
/// noyau `bytes` : le message emporte sa copie, que le thread `target`
/// emballe vers son mode utilisateur ; à la réponse, ce que la procédure y
/// a écrit revient dans `bytes` (`write_back`). Sans délai.
///
/// # Errors
/// [`SendError`].
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir.
pub fn send_buffer(
    current: &ThreadInfo,
    target: &Arc<ThreadInfo>,
    hwnd: u32,
    message: u32,
    wparam: u32,
    bytes: &mut [u8],
    write_back: bool,
) -> Result<u32, SendError> {
    let sent = SentMessage::with_buffer(hwnd, message, wparam, bytes.to_vec(), write_back);
    let result = wait_reply(Some(current), target, sent.clone(), None)?;
    sent.copy_back(bytes);
    Ok(result)
}

/// Met `sent` parmi les messages envoyés de `target` et attend sa réponse,
/// au plus `timeout_ms` ms s'il est donné, en traitant les messages envoyés
/// à `current` ; sans `current` (un thread du système sans file), l'attente
/// est celle du noyau, sur la réponse seule. Le verrou de USER est rendu
/// pendant l'attente.
fn wait_reply(
    current: Option<&ThreadInfo>,
    target: &Arc<ThreadInfo>,
    sent: Arc<SentMessage>,
    timeout_ms: Option<u32>,
) -> Result<u32, SendError> {
    let done = sent.done.clone().expect("a waited message has its event");
    queue_to(target, sent.clone());
    let slice = u64::from(SLICE_MS) * MILLISECOND;
    let deadline = timeout_ms.map(|ms| hal::timer::precise_time() + u64::from(ms) * MILLISECOND);
    // The recipient's liveness is looked at on this schedule, whatever wakes
    // the wait: messages to the sender can wake it more often than a slice.
    let mut next_check = hal::timer::precise_time() + slice;
    loop {
        if let Some(result) = sent.reply() {
            return Ok(result);
        }
        if sent.is_abandoned() {
            return Err(SendError::Gone);
        }
        let now = hal::timer::precise_time();
        if deadline.is_some_and(|deadline| now >= deadline) {
            withdraw(target, &sent);
            return Err(SendError::Timeout);
        }
        if now >= next_check {
            if !crate::gui::thread_alive(target) {
                withdraw(target, &sent);
                return Err(SendError::Gone);
            }
            next_check = now + slice;
        }
        let until = deadline.map_or(next_check, |deadline| deadline.min(next_check));
        let wait = until.saturating_sub(now).max(1);
        let both = current.map(|current| [done.dispatcher_object(), current.queue.event().dispatcher_object()]);
        let alone = [done.dispatcher_object()];
        let (objects, mode): (&[_], _) = match &both {
            Some(both) => (both, ke::dispatcher::ProcessorMode::User),
            None => (&alone, ke::dispatcher::ProcessorMode::Kernel),
        };
        // The USER lock is given back for the wait: the recipient needs it
        // to answer.
        // SAFETY: the current thread, at PASSIVE_LEVEL; `done` and
        // `current`, held here, keep their events for the whole wait.
        let status = crate::user_lock::leave_for(|| unsafe {
            ke::dispatcher::ke_wait_for_multiple_objects::<ke::sched::KePlatform>(
                objects,
                ke::dispatcher::WaitType::WaitAny,
                mode,
                false,
                Some(-(wait as i64)),
                None,
            )
        });
        match status {
            // The reply, or a deadline: looked at above.
            STATUS_WAIT_0 | STATUS_TIMEOUT => {}
            status if status == NtStatus::wait(1) => {
                if let Some(current) = current {
                    dispatch_all(current);
                }
            }
            other => {
                withdraw(target, &sent);
                return Err(SendError::Wait(other));
            }
        }
    }
}

/// SendNotifyMessage vers la fenêtre `hwnd` du thread `target` : le message
/// est mis parmi ses messages envoyés, sans attendre sa réponse.
///
/// # Errors
/// [`SendError::SyncOnly`] pour un message qui porte un pointeur
/// ([`crate::queue::carries_pointer`]) : rien ne le garde après le retour
/// de l'envoyeur.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn notify(target: &Arc<ThreadInfo>, hwnd: u32, message: u32, wparam: u32, lparam: u32) -> Result<(), SendError> {
    if crate::queue::carries_pointer(message, wparam, lparam) {
        return Err(SendError::SyncOnly);
    }
    queue_to(target, SentMessage::new(hwnd, message, wparam, lparam, false));
    Ok(())
}

/// co_MsqDispatchOneSentMessage : le premier message envoyé au thread
/// courant `thread`, à la procédure de sa fenêtre (0 si elle n'est plus), ou
/// l'appel d'un crochet de bas niveau à sa procédure ; sa valeur réveille
/// l'envoyeur. Rend s'il y en avait un.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread, sans rien tenir. Rappelle le mode
/// utilisateur.
pub fn dispatch_one(thread: &ThreadInfo) -> bool {
    let (sent, wake, change) = thread.queue.with(crate::queue::QueueState::pop_sent);
    thread.mirror_queue_bits(wake, change);
    let Some(sent) = sent else { return false };
    if let Some(call) = sent.hook {
        let result = match sent.take_buffer() {
            Some((record, _)) => {
                crate::hook::call_sent(thread, call.handle, sent.message as i32, call.code, sent.wparam, &record)
            }
            None => 0,
        };
        sent.complete(result);
        return true;
    }
    if let Some(unload) = sent.api_hook_unload {
        let done = if unload {
            crate::apihook::unload_from_current_process()
        } else {
            crate::apihook::load_in_current_process()
        };
        sent.complete(u32::from(done));
        return true;
    }
    let result = match crate::window::get(sent.hwnd) {
        Some(window) if window.pti == thread.server => {
            let send = |lparam| crate::window::send_message(&window, sent.message, sent.wparam, lparam);
            let copy = sent.copy_data.lock().take();
            if let Some(copy) = copy {
                // The recipient's block lives as long as its procedure runs.
                ClientBlock::new(copy).and_then(|block| send(LParam::Value(block.address()))).unwrap_or(0)
            } else if let Some((mut bytes, write_back)) = sent.take_buffer() {
                let result = send(LParam::Buffer { bytes: &mut bytes, write_back }).unwrap_or(0);
                sent.put_back(bytes, write_back);
                result
            } else {
                send(LParam::Value(sent.lparam)).unwrap_or(0)
            }
        }
        _ => 0,
    };
    sent.complete(result);
    true
}

/// Traite tous les messages envoyés au thread courant `thread`, y compris
/// ceux qui arrivent pendant qu'on les traite.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread, sans rien tenir.
pub fn dispatch_all(thread: &ThreadInfo) {
    while dispatch_one(thread) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notifications_never_carry_a_pointer() {
        // Codex's review of #84: SendNotifyMessage does not wait, so the
        // sender may free what a pointer designates before it is read.
        let target = Arc::new(ThreadInfo::new(crate::gui::thread_server_address(8), 0));
        let wm_settext = 0x000C;
        assert_eq!(notify(&target, 0x20, wm_settext, 0, 0x0040_1000), Err(SendError::SyncOnly));
        assert!(target.queue.with(crate::queue::QueueState::pop_sent).0.is_none(), "nothing queued");
        assert_eq!(notify(&target, 0x20, 0x0400, 1, 2), Ok(()));
        let sent = target.queue.with(crate::queue::QueueState::pop_sent).0.expect("queued");
        assert_eq!((sent.message, sent.wparam, sent.lparam, sent.reply()), (0x0400, 1, 2, None));
        sent.complete(0);
        assert_eq!(sent.reply(), Some(0), "nobody waits: no event");
    }

    #[test]
    fn an_abandoned_message_wakes_its_sender_without_a_reply() {
        let sent = SentMessage::new(0x20, 0x400, 0, 0, true);
        assert!(!sent.is_abandoned());
        abandon_all(alloc::vec![sent.clone()]);
        assert!(sent.is_abandoned());
        assert_eq!(sent.reply(), None, "no value: the send fails");
        assert_eq!(sent.done.as_ref().map(|done| done.state()), Some(1), "the sender is woken");
    }

    #[test]
    fn a_kernel_buffer_travels_as_a_copy_and_comes_back_when_written() {
        let mut bytes = [1u8, 2, 3, 4];
        let sent = SentMessage::with_buffer(0x20, 0x0046, 0, bytes.to_vec(), true);
        let (mut copy, write_back) = sent.take_buffer().expect("the copy");
        assert!(write_back && sent.take_buffer().is_none(), "taken by the recipient");
        copy[0] = 9; // What the procedure writes.
        sent.put_back(copy, write_back);
        sent.copy_back(&mut bytes);
        assert_eq!(bytes, [9, 2, 3, 4]);
        let mut kept = [1u8, 2];
        let read_only = SentMessage::with_buffer(0x20, 0x0081, 0, alloc::vec![7, 7], false);
        read_only.copy_back(&mut kept);
        assert_eq!(kept, [1, 2], "a buffer the procedure only reads stays");
    }

    #[test]
    fn the_data_of_a_copy_go_with_their_message() {
        let header = abi::user::CopyDataStruct32 { data: 1, length: 0, pointer: 0 };
        let read = |to: &mut [u8], _: u64| {
            to.copy_from_slice(header.as_bytes());
            Ok(())
        };
        let copy = || CopyData::capture(0x1000, read).expect("captured");
        let target = Arc::new(ThreadInfo::new(crate::gui::thread_server_address(16), 0));
        let sent = SentMessage::with_copy_data(0x20, 0x30, copy());
        assert_eq!((sent.hwnd, sent.message, sent.wparam), (0x20, 0x004A, 0x30));
        assert!(sent.done.is_some(), "its sender waits");
        // SendMessageTimeout gives up: nothing but the sender holds them.
        queue_to(&target, sent.clone());
        withdraw(&target, &sent);
        assert_eq!(Arc::strong_count(&sent), 1);
        // The window is destroyed while the message waits.
        queue_to(&target, sent.clone());
        abandon_all(target.queue.with(|queue| queue.remove_window_messages(0x20)).0);
        assert!(sent.is_abandoned());
        assert_eq!(Arc::strong_count(&sent), 1);
        // Taken by the recipient, then its sender gives up: they are the
        // recipient's alone.
        let sent = SentMessage::with_copy_data(0x20, 0x30, copy());
        assert!(sent.copy_data.lock().take().is_some());
        assert!(sent.copy_data.lock().is_none(), "taken once");
    }

    #[test]
    fn a_low_level_hook_call_is_a_sent_message_without_a_window() {
        let target = Arc::new(ThreadInfo::new(crate::gui::thread_server_address(12), 0));
        let record = [1u8, 2, 3, 4, 5];
        let call = SentMessage::hook(0x2_0040, abi::user::wh::KEYBOARD_LL, 0, 0x0100, record.to_vec());
        assert_eq!((call.hwnd, call.message, call.wparam), (0, 13, 0x0100), "the type in `message`");
        assert_eq!(call.hook, Some(HookCall { handle: 0x2_0040, code: 0 }));
        assert!(call.done.is_some(), "its sender waits");
        queue_to(&target, call.clone());
        // Destroying a window takes that window's sent messages, not a hook
        // call.
        let gone = target.queue.with(|queue| queue.remove_window_messages(0x2_0086)).0;
        assert!(gone.is_empty());
        let popped = target.queue.with(crate::queue::QueueState::pop_sent).0.expect("still queued");
        assert!(Arc::ptr_eq(&popped, &call));
        // At its deadline, the call is withdrawn: never made later.
        queue_to(&target, call.clone());
        withdraw(&target, &call);
        assert!(target.queue.with(crate::queue::QueueState::pop_sent).0.is_none());
        let (copy, write_back) = call.take_buffer().expect("the record");
        assert_eq!((copy.as_slice(), write_back), (&record[..], false), "read only");
        let mut kept = [0u8; 5];
        call.copy_back(&mut kept);
        assert_eq!(kept, [0; 5], "nothing comes back");
    }

    #[test]
    fn a_buffer_taken_by_a_recipient_that_ends_does_not_come_back() {
        // The recipient's thread ends during the procedure: the message is
        // abandoned (`abandon_all`) with its copy still taken.
        let mut bytes = [1u8, 2, 3, 4];
        let sent = SentMessage::with_buffer(0x20, 0x0046, 0, bytes.to_vec(), true);
        let (mut copy, _) = sent.take_buffer().expect("the copy");
        copy[0] = 9;
        abandon_all(alloc::vec![sent.clone()]);
        assert!(sent.is_abandoned() && sent.reply().is_none(), "the send fails");
        sent.copy_back(&mut bytes);
        assert_eq!(bytes, [1, 2, 3, 4], "nothing half-written comes back");
    }
}
