//! L'écran de veille (`input.c` de ReactOS, DoTheScreenSaver, et
//! `sysparams.c`, comme spécification) : ses réglages, que change
//! SystemParametersInfo (`SPI_SETSCREENSAVE*`), l'heure de la dernière entrée
//! de l'utilisateur, que lit GetLastInputInfo de `user32` dans le
//! `SERVERINFO`, et la demande à `winlogon`, qui lance le programme.
//!
//! Le thread d'entrée brute compte le temps sans entrée ([`due`], [`expire`]).
//! Le délai passé, la fenêtre active reçoit WM_SYSCOMMAND SC_SCREENSAVE :
//! un programme qui montre un film ou un jeu répond lui-même et refuse
//! l'écran de veille. DefWindowProc, elle, poste WM_LOGONNOTIFY
//! LN_START_SCREENSAVE à la fenêtre SAS de `winlogon` ([`start`]), qui lance
//! `SCRNSAVE.EXE` du profil sous le jeton de l'utilisateur. Le programme
//! finit de lui-même à la première touche ou au premier mouvement.
//!
//! Écarts avec ReactOS : son noyau poste LN_START_SCREENSAVE sans demander à
//! la fenêtre active, compte un écran de veille éteint
//! (SPI_SETSCREENSAVEACTIVE) comme les autres, et recommence tant que le
//! programme n'a pas démarré ; Mino demande une fois, jusqu'à la prochaine
//! entrée.

use core::mem::offset_of;

use abi::user::{ServerInfo32, LN_START_SCREENSAVE};
use hal::sync::KSpinLock;

/// Une seconde, en unités de 100 ns.
const SECOND: u64 = 10_000_000;

/// STARTF_SCREENSAVER (`WindowFlags` des paramètres d'un processus) :
/// `winlogon` le donne au programme de l'écran de veille.
pub const STARTF_SCREENSAVER: u32 = 0x8000_0000;

/// Les réglages de l'écran de veille.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Le délai sans entrée, en secondes ; 0 : jamais (iScrSaverTimeout).
    pub timeout: u32,
    /// Il démarre une fois le délai passé (bScrSaverActive).
    pub active: bool,
    /// Il demande le mot de passe à la fin (bScrSaverSecure) : gardé, sans
    /// effet (le `msgina` de ReactOS ne verrouille pas la session).
    pub secure: bool,
}

/// Les réglages, et ce que le noyau sait de l'utilisateur et du programme.
#[derive(Debug)]
struct State {
    settings: Settings,
    /// La dernière entrée, en temps d'interruption (LastInputTick).
    last_input: u64,
    /// Demandé depuis la dernière entrée.
    asked: bool,
    /// Le PID du programme de l'écran de veille (ppiScrnSaver).
    program: Option<u32>,
}

impl State {
    const fn new() -> Self {
        let settings = Settings { timeout: 0, active: false, secure: false };
        Self { settings, last_input: 0, asked: false, program: None }
    }

    /// Une entrée de l'utilisateur à `now` : le décompte repart.
    fn input(&mut self, now: u64) {
        self.last_input = now;
        self.asked = false;
    }

    /// Quand demander l'écran de veille ; `None` éteint, sans délai, déjà
    /// demandé, ou pendant qu'il tourne.
    fn due(&self) -> Option<u64> {
        let Settings { timeout, active, .. } = self.settings;
        let counts = active && timeout != 0 && !self.asked && self.program.is_none();
        counts.then(|| self.last_input.saturating_add(u64::from(timeout).saturating_mul(SECOND)))
    }

    /// Le délai est passé à `now` : il faut demander l'écran de veille,
    /// une fois.
    fn expire(&mut self, now: u64) -> bool {
        let expired = self.due().is_some_and(|due| due <= now);
        self.asked |= expired;
        expired
    }

    /// Les nouveaux réglages, à `now`. Rallumé, il attend tout son délai :
    /// un film finit bien après la dernière entrée.
    fn set(&mut self, settings: Settings, now: u64) {
        if settings.active && !self.settings.active {
            self.input(now);
        }
        self.settings = settings;
    }
}

static STATE: KSpinLock<State> = KSpinLock::new(State::new());

/// Les réglages en vigueur.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn settings() -> Settings {
    STATE.lock().settings
}

/// Change les réglages par `change` ; le thread d'entrée brute recalcule son
/// attente.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn set(change: impl FnOnce(&mut Settings)) {
    {
        let mut state = STATE.lock();
        let mut settings = state.settings;
        change(&mut settings);
        state.set(settings, hal::timer::precise_time());
    }
    crate::timer::wake_expirer();
}

/// Le programme de l'écran de veille tourne (SPI_GETSCREENSAVERRUNNING).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn running() -> bool {
    STATE.lock().program.is_some()
}

/// IntLastInputTick(TRUE) : une touche, un mouvement ou un bouton vient d'un
/// périphérique ; `SERVERINFO.dwLastRITEventTickCount` le dit à
/// GetLastInputInfo.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread d'entrée brute.
pub fn input_received() {
    STATE.lock().input(hal::timer::precise_time());
    if let Some(section) = crate::shared::section() {
        let at = crate::shared::SERVER_INFO + offset_of!(ServerInfo32, last_rit_event_tick_count) as u32;
        let tick = hal::timer::get_tick_count() as u32;
        let _ = section.write_kernel(u64::from(at), &tick.to_le_bytes());
    }
}

/// Quand le thread d'entrée brute doit appeler [`expire`], en temps
/// d'interruption.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn due() -> Option<u64> {
    STATE.lock().due()
}

/// DoTheScreenSaver : le délai passé sans entrée, l'écran de veille est
/// demandé à la fenêtre active (WM_SYSCOMMAND SC_SCREENSAVE), ou à
/// `winlogon` sans elle.
///
/// # IRQL
/// PASSIVE_LEVEL, dans le thread d'entrée brute, le verrou de USER tenu.
pub fn expire() {
    if !STATE.lock().expire(hal::timer::precise_time()) {
        return;
    }
    let settings = settings();
    let active = crate::window::get(crate::input::foreground_window());
    log::info!(
        "win32k: the screen saver, after {} s without input (window {:#x})",
        settings.timeout,
        active.as_ref().map_or(0, |window| window.handle)
    );
    match active {
        Some(window) => crate::defwnd::post_sys_command(&window, abi::user::SC_SCREENSAVE),
        None => start(),
    }
}

/// Demande à `winlogon` de lancer l'écran de veille (LN_START_SCREENSAVE) :
/// ce que fait DefWindowProc de SC_SCREENSAVE. Rien s'il tourne déjà, ni
/// tant que l'écran est au bureau de `winlogon` (l'ouverture d'une session,
/// Ctrl+Alt+Suppr) : le programme irait sur celui de l'utilisateur, qu'on ne
/// voit pas.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn start() {
    let Some(sas) = crate::window::get(crate::logon::sas_window()) else { return };
    let on_screen = crate::desktop::input_desktop();
    let logon_shown = on_screen.is_none_or(|desktop| alloc::sync::Arc::ptr_eq(&desktop.heap, &sas.heap));
    if !logon_shown && !running() {
        crate::logon::notify(LN_START_SCREENSAVE, 0);
    }
}

/// Le processus `pid`, qui devient un processus GUI, a `flags` dans ses
/// paramètres (`WindowFlags`) : le programme de l'écran de veille se
/// reconnaît à [`STARTF_SCREENSAVER`] (InitProcessCallback).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub(crate) fn process_started(pid: u32, flags: u32) {
    if flags & STARTF_SCREENSAVER != 0 {
        STATE.lock().program = Some(pid);
        log::info!("win32k: the screen saver runs (process {pid})");
    }
}

/// Le processus GUI `pid` finit : si c'est l'écran de veille, il ne tourne
/// plus (UserProcessDestroy).
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub(crate) fn process_ended(pid: u32) {
    let ended = {
        let mut state = STATE.lock();
        let ended = state.program == Some(pid);
        if ended {
            state.program = None;
        }
        ended
    };
    if ended {
        log::info!("win32k: the screen saver ends (process {pid})");
        crate::timer::wake_expirer();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: Settings = Settings { timeout: 60, active: true, secure: false };

    fn state(settings: Settings, last_input: u64) -> State {
        State { settings, last_input, ..State::new() }
    }

    #[test]
    fn it_is_asked_for_once_after_the_delay_without_input() {
        let mut state = state(ON, 5 * SECOND);
        assert_eq!(state.due(), Some(65 * SECOND));
        assert!(!state.expire(65 * SECOND - 1), "too early");
        assert!(state.expire(65 * SECOND));
        assert!(!state.expire(66 * SECOND), "asked already");
        assert_eq!(state.due(), None, "nothing to wait for");
        state.input(70 * SECOND);
        assert_eq!(state.due(), Some(130 * SECOND), "an input starts the count again");
    }

    #[test]
    fn off_or_without_a_delay_it_never_comes() {
        assert_eq!(state(Settings { active: false, ..ON }, 0).due(), None);
        assert_eq!(state(Settings { timeout: 0, ..ON }, 0).due(), None);
        assert_eq!(state(Settings { timeout: u32::MAX, ..ON }, u64::MAX).due(), Some(u64::MAX), "no overflow");
    }

    #[test]
    fn it_does_not_come_while_its_program_runs() {
        let mut state = state(ON, 0);
        state.program = Some(120);
        state.input(SECOND);
        assert_eq!(state.due(), None);
        assert!(!state.expire(100 * SECOND));
        state.program = None;
        assert!(state.expire(100 * SECOND));
    }

    #[test]
    fn turned_on_again_it_waits_its_whole_delay() {
        let mut state = state(ON, 0);
        state.set(Settings { active: false, ..ON }, 10 * SECOND);
        state.set(ON, 7200 * SECOND);
        assert_eq!(state.due(), Some(7260 * SECOND));
        state.set(Settings { timeout: 30, ..ON }, 7210 * SECOND);
        assert_eq!(state.due(), Some(7230 * SECOND), "a shorter delay counts from the last input");
    }
}
