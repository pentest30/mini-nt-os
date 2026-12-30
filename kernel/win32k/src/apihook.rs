//! Le crochet d'API de USER (`hook.c` de ReactOS, comme spécification) :
//! RegisterUserApiHook, par quoi `uxtheme` prend la place de certaines
//! fonctions de `user32` (DefWindowProc, SetScrollInfo, DrawFrameControl…) et
//! dessine lui-même les cadres : les thèmes visuels.
//!
//! Un processus, le serveur, enregistre une DLL et sa fonction
//! d'initialisation ([`register`]) : `SRVINFO_APIHOOK` s'allume dans le
//! `SERVERINFO` que lit chaque `user32`. La DLL entre ensuite dans chaque
//! processus qui a des fenêtres, une fois :
//!
//! - un processus qui dessine le demande lui-même : ses fonctions de `user32`
//!   appellent d'abord LoadUserApiHook (NtUserCallNoParam,
//!   [`load_in_current_process`]) ;
//! - ceux qui ont déjà des fenêtres sur le bureau du serveur reçoivent un
//!   message envoyé sans fenêtre (`MSQ_INJECTMODULE`, [`crate::sent`]), que
//!   leur thread traite comme les autres.
//!
//! Le noyau ne charge rien : il rappelle `user32` (ClientLoadLibrary), qui
//! charge la DLL et appelle sa fonction. Tant que le crochet est là, un titre à
//! redessiner n'est plus peint par le noyau : sa fenêtre reçoit
//! WM_NCUAHDRAWCAPTION ([`crate::paint::repaint_caption`]), et `uxtheme` le
//! dessine, ou rend le message à DefWindowProc (un programme sans thème).
//!
//! [`unregister`] (UnregisterUserApiHook, ou la fin du serveur) éteint le
//! drapeau et fait décharger la DLL.
//!
//! `csrss` n'est jamais accroché, comme dans ReactOS : les fenêtres de ses
//! consoles gardent leur cadre classique.

use abi::user::{ServerInfoHead32, SRVINFO_APIHOOK};
use abi::winerror::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, Ordering};
use hal::sync::KSpinLock;

use crate::gui::ThreadInfo;

/// Le plus long nom accepté, en caractères (`MAX_PATH`) : le noyau en garde une
/// copie, et la donne à chaque processus.
const LONGEST_NAME: usize = 260;

/// Une DLL enregistrée : `strUahModule`, `strUahInitFunc`, `ppiUahServer`.
struct Registration {
    library: Arc<[u16]>,
    function: Arc<[u16]>,
    /// Le PID du serveur.
    server: u32,
}

/// Le crochet enregistré, s'il y en a un.
static REGISTRATION: KSpinLock<Option<Registration>> = KSpinLock::new(None);
/// Il y en a un : ce que dit `SRVINFO_APIHOOK`, lu sans verrou.
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Un crochet d'API est enregistré (`SRVINFO_APIHOOK`).
///
/// # IRQL
/// Tout niveau.
pub fn is_active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

/// Allume ou éteint `SRVINFO_APIHOOK` dans le `SERVERINFO`.
fn publish(active: bool) -> Result<(), abi::ntstatus::NtStatus> {
    let section = crate::shared::section().ok_or(abi::ntstatus::STATUS_UNSUCCESSFUL)?;
    let at = u64::from(crate::shared::SERVER_INFO) + offset_of!(ServerInfoHead32, srvi_flags) as u64;
    let flags = if active { SRVINFO_APIHOOK } else { 0 };
    section.write_kernel(at, &flags.to_le_bytes())?;
    ACTIVE.store(active, Ordering::Release);
    Ok(())
}

/// UserRegisterUserApiHook : le processus de `thread`, le thread courant,
/// enregistre la fonction `function` de la DLL `library` ; les threads qui ont
/// une fenêtre de premier niveau sur son bureau la chargeront.
///
/// # Errors
/// `ERROR_ACCESS_DENIED` si un crochet est déjà enregistré (ReactOS rend
/// FALSE sans erreur) ; `ERROR_INVALID_PARAMETER` pour un nom vide ou trop
/// long ;
/// `ERROR_NOT_ENOUGH_MEMORY` si le `SERVERINFO` ne s'écrit pas.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système.
pub fn register(thread: &ThreadInfo, library: &[u16], function: &[u16]) -> Result<(), u32> {
    if [library, function].iter().any(|name| name.is_empty() || name.len() > LONGEST_NAME) {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let server = crate::gui::process_id_of(thread.server).unwrap_or(0);
    let new = Registration { library: library.into(), function: function.into(), server };
    {
        let mut registration = REGISTRATION.lock();
        if registration.is_some() {
            return Err(ERROR_ACCESS_DENIED);
        }
        *registration = Some(new);
    }
    if publish(true).is_err() {
        drop(take(server));
        return Err(ERROR_NOT_ENOUGH_MEMORY);
    }
    log::info!(
        "win32k: process {server} registers the user API hook {}!{}",
        alloc::string::String::from_utf16_lossy(library),
        alloc::string::String::from_utf16_lossy(function)
    );
    inject(thread, false);
    Ok(())
}

/// Reprend l'enregistrement du processus `server` ; `None` s'il n'en a pas.
fn take(server: u32) -> Option<Registration> {
    let mut registration = REGISTRATION.lock();
    if registration.as_ref().is_some_and(|registration| registration.server == server) {
        registration.take()
    } else {
        None
    }
}

/// UserUnregisterUserApiHook, par le processus de `thread`, le thread courant
/// : la DLL est déchargée des processus qui l'ont. Rend s'il en était le
/// serveur.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système.
pub fn unregister(thread: &ThreadInfo) -> bool {
    let removed = remove(crate::gui::process_id_of(thread.server).unwrap_or(0));
    if removed {
        inject(thread, true);
    }
    removed
}

/// L'enregistrement du processus `server` retiré, et le drapeau éteint.
fn remove(server: u32) -> bool {
    let Some(registration) = take(server) else { return false };
    let _ = publish(false);
    log::info!("win32k: the user API hook of process {} is gone", registration.server);
    true
}

/// Le dernier thread du processus `pid` finit : s'il était le serveur, le
/// crochet part avec lui. Les processus qui ont la DLL la gardent jusqu'à leur
/// fin (le serveur est `winlogon`, dont la fin arrête le système).
///
/// # IRQL
/// PASSIVE_LEVEL, sans rien tenir. Aucun rappel du mode utilisateur.
pub fn process_ended(pid: u32) {
    remove(pid);
}

/// Demande aux threads du bureau de `current` de charger la DLL, ou de la
/// décharger (`unload`) : ceux qui y ont une fenêtre de premier niveau, sauf
/// ceux de `csrss` et du noyau.
fn inject(current: &ThreadInfo, unload: bool) {
    let Some(desktop) = current.desktop() else { return };
    let mut asked: Vec<u32> = Vec::new();
    for window in crate::window::children(&desktop.desktop.window, false).into_iter().filter_map(crate::window::get) {
        if window.pti == 0 || asked.contains(&window.pti) {
            continue;
        }
        asked.push(window.pti);
        if crate::gui::process_id_of(window.pti) == Some(crate::csrss::csrss()) {
            continue;
        }
        if let Some(target) = crate::gui::thread_info_of(window.pti) {
            crate::sent::ask_api_hook(&target, unload);
        }
    }
}

/// UserLoadApiHook (IntLoadHookModule de WH_APIHOOK) : le processus courant
/// charge la DLL enregistrée, s'il ne l'a pas. Rend vrai aussi quand il n'y a
/// rien à faire ; faux si `user32` ne l'a pas chargée : il réessaiera.
///
/// Le processus est noté avant le rappel, où la DLL appelle `user32` et
/// revient ici.
///
/// # IRQL
/// PASSIVE_LEVEL, dans un service système, sans rien tenir. Rappelle le
/// mode utilisateur.
pub fn load_in_current_process() -> bool {
    let names =
        REGISTRATION.lock().as_ref().map(|registration| (registration.library.clone(), registration.function.clone()));
    let Some((library, function)) = names else { return true };
    let Some(loaded) = current_flag() else { return false };
    if loaded.api_hook_loaded.swap(true, Ordering::AcqRel) {
        return true;
    }
    let done = crate::callback::client_load_library(Some((&library, &function)), false).unwrap_or(false);
    if !done {
        loaded.api_hook_loaded.store(false, Ordering::Release);
    }
    done
}

/// IntLoadHookModule (Unload) : le processus courant décharge la DLL, s'il
/// l'a.
///
/// # IRQL
/// Comme [`load_in_current_process`].
pub fn unload_from_current_process() -> bool {
    let Some(loaded) = current_flag() else { return false };
    if !loaded.api_hook_loaded.load(Ordering::Acquire) {
        return true;
    }
    let done = crate::callback::client_load_library(None, true).unwrap_or(false);
    if done {
        loaded.api_hook_loaded.store(false, Ordering::Release);
    }
    done
}

/// Le `PROCESSINFO` du processus courant (`W32PF_APIHOOKLOADED`).
fn current_flag() -> Option<Arc<crate::gui::ProcessInfo>> {
    let thread = ps::ethread::current_thread()?;
    crate::existing_process_info(thread.process())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_server_at_a_time_and_only_it_takes_its_hook_back() {
        let registration = |server| Registration {
            library: [b'u' as u16].as_slice().into(),
            function: [b'f' as u16].as_slice().into(),
            server,
        };
        *REGISTRATION.lock() = Some(registration(8));
        assert!(take(12).is_none(), "another process");
        assert!(REGISTRATION.lock().is_some());
        assert_eq!(take(8).map(|taken| taken.server), Some(8));
        assert!(take(8).is_none(), "once");
    }

    #[test]
    fn a_hook_needs_a_module_and_a_function() {
        let thread = ThreadInfo::new(crate::gui::thread_server_address(8), 0);
        assert_eq!(register(&thread, &[], &[1]), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(register(&thread, &[1], &[]), Err(ERROR_INVALID_PARAMETER));
        assert_eq!(register(&thread, &[1; LONGEST_NAME + 1], &[1]), Err(ERROR_INVALID_PARAMETER));
        assert!(!is_active());
    }
}
