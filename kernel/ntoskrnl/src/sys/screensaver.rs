//! Les réglages de l'écran de veille (`sysparams.c` de ReactOS, comme
//! spécification) : les actions `SPI_*SCREENSAVE*` de SystemParametersInfo,
//! et le profil de l'utilisateur où ils sont gardés
//! (`HKCU\Control Panel\Desktop`). Le noyau compte le temps sans entrée et
//! demande l'écran de veille (`win32k::screensaver`) ; `winlogon` lance le
//! programme que nomme `SCRNSAVE.EXE`, que le panneau Affichage écrit
//! lui-même.

use abi::ntstatus::NtStatus;
use abi::user;
use win32k::screensaver::{self, Settings};

use super::appearance::{read_int, read_text, store_int};
use super::locale::DESKTOP_KEY;
use super::sysparams::{announce, give_parameter, SPIF_UPDATEINIFILE};

/// Les valeurs du profil.
const PROGRAM: &str = "SCRNSAVE.EXE";
const TIMEOUT: &str = "ScreenSaveTimeOut";
const ACTIVE: &str = "ScreenSaveActive";
const SECURE: &str = "ScreenSaverIsSecure";

/// Le délai d'un profil qui n'en dit rien, en secondes (SpiLoadTimeOut).
const DEFAULT_TIMEOUT: i32 = 600;

/// SpiUpdatePerUserSystemParameters : les réglages du profil. Sans programme
/// (`SCRNSAVE.EXE`), il n'y a pas de délai (SpiLoadTimeOut).
///
/// Écart avec ReactOS, qui tient l'écran de veille pour éteint
/// (`bScrSaverActive`) à chaque ouverture de session, et le lance quand même
/// : son noyau ne regarde que le délai. Mino lit `ScreenSaveActive` et
/// `ScreenSaverIsSecure`.
pub(super) fn load() {
    let program = read_text(DESKTOP_KEY, PROGRAM).is_some_and(|name| !name.is_empty());
    let timeout = if program { read_int(DESKTOP_KEY, TIMEOUT).unwrap_or(DEFAULT_TIMEOUT) } else { 0 };
    let on = |name: &str| read_int(DESKTOP_KEY, name).unwrap_or(0) != 0;
    let settings = Settings { timeout: timeout.max(0) as u32, active: on(ACTIVE), secure: on(SECURE) };
    // Éteint d'abord : le décompte repart de l'ouverture de la session.
    screensaver::set(|current| current.active = false);
    screensaver::set(|current| *current = settings);
}

/// SPI_GETSCREENSAVEACTIVE, pour le processus `pid`. `winlogon` lit toujours
/// FALSE : il a son propre décompte (`screensaver.c`), qui lancerait un
/// second écran de veille après celui que demande le noyau. ReactOS lui
/// répond de même à l'ouverture d'une session, le seul moment où il le lit.
fn active_for(pid: Option<u32>, active: bool) -> bool {
    active && pid.is_none_or(|pid| pid != win32k::logon::logon_process())
}

/// Les actions de NtUserSystemParametersInfo sur l'écran de veille ; `None`
/// pour une autre. Une action qui change un réglage l'écrit dans le profil
/// avec `SPIF_UPDATEINIFILE`, et l'annonce avec `SPIF_SENDCHANGE`.
/// - SPI_GETSCREENSAVERRUNNING : le programme de l'écran de veille tourne ;
///   SPI_SETSCREENSAVERRUNNING, par quoi `winlogon` le dit, est sans effet :
///   le noyau connaît le processus.
pub(super) fn parameters_action(action: u32, param: u32, pv: u32, win_ini: u32) -> Option<NtStatus> {
    let give = |value: u32| Some(give_parameter(pv, 0, &value.to_le_bytes(), false));
    let settings = screensaver::settings();
    let (name, value): (_, i32) = match action {
        user::SPI_GETSCREENSAVETIMEOUT => return give(settings.timeout),
        user::SPI_GETSCREENSAVEACTIVE => {
            let pid = ps::ethread::current_thread().map(|thread| thread.process().pid());
            return give(u32::from(active_for(pid, settings.active)));
        }
        user::SPI_GETSCREENSAVESECURE => return give(u32::from(settings.secure)),
        user::SPI_GETSCREENSAVERRUNNING => return give(u32::from(screensaver::running())),
        user::SPI_SETSCREENSAVERRUNNING => return Some(NtStatus(1)),
        user::SPI_SETSCREENSAVETIMEOUT => {
            screensaver::set(|settings| settings.timeout = param);
            (TIMEOUT, param as i32)
        }
        user::SPI_SETSCREENSAVEACTIVE => {
            screensaver::set(|settings| settings.active = param != 0);
            (ACTIVE, i32::from(param != 0))
        }
        user::SPI_SETSCREENSAVESECURE => {
            screensaver::set(|settings| settings.secure = param != 0);
            (SECURE, i32::from(param != 0))
        }
        _ => return None,
    };
    if win_ini & SPIF_UPDATEINIFILE != 0 {
        store_int(DESKTOP_KEY, name, value);
    }
    announce(action, win_ini);
    Some(NtStatus(1))
}
