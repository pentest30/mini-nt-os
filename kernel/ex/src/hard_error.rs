//! Les erreurs graves (NtRaiseHardError) : ce qu'un programme demande de
//! montrer, capturé sans le croire, et ce que le noyau en fait.
//!
//! `kernel32` lève une telle erreur quand un programme s'arrête sur une
//! exception, `ntdll` quand il manque une DLL. Le noyau l'envoie à `csrss`
//! (`LPC_ERROR_EVENT`), dont `winsrv` montre une boîte de message, et rend au
//! programme le bouton choisi. Ce module tient les règles ; le service, dans
//! `ntoskrnl::sys::hard_error`, tient le port et l'attente.
//!
//! Un écart avec ReactOS : là où il arrête le système faute de pouvoir montrer
//! une erreur (avant que `csrss` ait donné son port, ou quand elle vient de
//! `csrss`), Mino la journalise et rend la main. Seule l'arrête une erreur qui
//! le demande ([`ResponseOption::ShutdownSystem`]).

use core::mem::offset_of;

use abi::hard_error::{
    HardErrorData32, ResponseOption, HARDERROR_OVERRIDE_ERRORMODE, MAXIMUM_HARDERROR_PARAMETERS, RESPONSE_CONTINUE,
    RESPONSE_RETURN_TO_CALLER, RTL_SEM_FAILCRITICALERRORS,
};
use abi::ntstatus::{NtStatus, STATUS_INVALID_PARAMETER, STATUS_INVALID_PARAMETER_2, STATUS_INVALID_PARAMETER_4};
use abi::process::SEM_FAILCRITICALERRORS;
use ke::usermem::probe_for_read;

/// La plus longue chaîne, en octets. `winsrv` alloue sa longueur et un nul de
/// deux octets, comptés sur 16 bits, puis la copie : plus longue, elle
/// écraserait le tas de `csrss`, et le système finirait avec lui (un défaut de
/// ReactOS, `UserpCaptureStringParameters`).
const LONGEST_STRING: u16 = u16::MAX - 2;

/// Une erreur grave, capturée : le noyau n'en relit rien chez le programme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardError {
    /// Le statut, avec `HARDERROR_OVERRIDE_ERRORMODE` s'il y était.
    pub status: NtStatus,
    pub option: ResponseOption,
    number: u32,
    strings: u32,
    parameters: [u32; MAXIMUM_HARDERROR_PARAMETERS],
}

/// Qui peut montrer l'erreur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server {
    /// Personne : ni port d'exception du processus, ni port par défaut.
    Missing,
    /// Le processus même de l'erreur : il ne répondrait pas à sa propre
    /// demande.
    Itself,
    /// `csrss`, qui ne connaît pas ce thread. Son `winsrv` lirait par un
    /// pointeur nul et finirait, et le système avec lui.
    UnknownThread,
    Ready,
}

/// Ce que le noyau sait du thread qui lève une erreur.
#[derive(Clone, Copy, Debug)]
pub struct Raiser {
    /// Le mode d'erreur de son processus (`SEM_*`), à la façon de
    /// NtSetInformationProcess : `SEM_FAILCRITICALERRORS` y veut dire que les
    /// erreurs sont montrées (`kernel32` l'inverse dans SetErrorMode).
    pub process_mode: u32,
    /// `TEB.HardErrorMode` (`RTL_SEM_*`), où ce bit veut dire le contraire.
    pub thread_mode: u32,
    /// Il a les privilèges d'arrêter le système.
    pub may_shut_down: bool,
    pub server: Server,
}

/// Ce que le noyau fait d'une erreur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// L'envoyer au port, et attendre la réponse.
    Send,
    /// Arrêter le système (FATAL_UNHANDLED_HARD_ERROR).
    StopSystem,
    /// Refuser l'arrêt du système (`STATUS_PRIVILEGE_NOT_HELD`).
    Refuse,
    /// Rendre la main : le processus ou le thread n'en veut pas.
    Unwanted,
    /// Rendre la main : personne ne peut la montrer ([`Server`]).
    Unanswered,
}

impl HardError {
    /// Capture les arguments de NtRaiseHardError. `read` copie depuis la
    /// mémoire du processus une plage déjà sondée. Chaque chaîne du masque a
    /// un UNICODE_STRING lisible, et des caractères dans la moitié
    /// utilisateur : c'est `winsrv` qui les lit, et qui se passe de ceux
    /// qu'il ne peut pas lire. Des paramètres annoncés mais pas donnés
    /// (adresse nulle) valent 0.
    ///
    /// `winsrv` relit ces chaînes après le noyau : un programme qui change une
    /// longueur entre les deux passe outre [`LONGEST_STRING`].
    ///
    /// # Errors
    /// `STATUS_INVALID_PARAMETER_2` au-delà de 5 paramètres, ou pour leur
    /// adresse sans aucun ; `STATUS_INVALID_PARAMETER_4` pour une option
    /// inconnue ; `STATUS_INVALID_PARAMETER` pour une chaîne de plus de
    /// [`LONGEST_STRING`] octets ; celles de la sonde et de `read`.
    pub fn capture(
        status: NtStatus,
        number: u32,
        strings: u32,
        parameters: u32,
        option: u32,
        read: impl Fn(u32, &mut [u8]) -> Result<(), NtStatus>,
    ) -> Result<Self, NtStatus> {
        let count = number as usize;
        if count > MAXIMUM_HARDERROR_PARAMETERS || (parameters != 0 && count == 0) {
            return Err(STATUS_INVALID_PARAMETER_2);
        }
        let option = ResponseOption::from_u32(option).ok_or(STATUS_INVALID_PARAMETER_4)?;
        let read = |address: u32, out: &mut [u8]| {
            probe_for_read(u64::from(address), out.len(), 4)?;
            read(address, out)
        };
        let mut error = Self { status, option, number, strings: 0, parameters: [0; MAXIMUM_HARDERROR_PARAMETERS] };
        if parameters == 0 {
            return Ok(error);
        }
        let mut bytes = [0u8; 4 * MAXIMUM_HARDERROR_PARAMETERS];
        let bytes = &mut bytes[..4 * count];
        read(parameters, bytes)?;
        for (parameter, bytes) in error.parameters.iter_mut().zip(bytes.chunks_exact(4)) {
            *parameter = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        }
        error.strings = strings & ((1 << number) - 1);
        for index in (0..count).filter(|index| error.strings & (1 << index) != 0) {
            // UNICODE_STRING: Length, MaximumLength, Buffer.
            let mut string = [0u8; 8];
            read(error.parameters[index], &mut string)?;
            if u16::from_le_bytes([string[0], string[1]]) > LONGEST_STRING {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let maximum_length = u16::from_le_bytes([string[2], string[3]]);
            let buffer = u32::from_le_bytes([string[4], string[5], string[6], string[7]]);
            probe_for_read(u64::from(buffer), usize::from(maximum_length), 1)?;
        }
        Ok(error)
    }

    /// Ce que le noyau fait de cette erreur, levée par `raiser`.
    pub fn decide(&self, raiser: &Raiser) -> Decision {
        if self.option == ResponseOption::ShutdownSystem {
            if !raiser.may_shut_down {
                return Decision::Refuse;
            }
            if self.status.is_error() {
                return Decision::StopSystem;
            }
        }
        let shown =
            raiser.process_mode & SEM_FAILCRITICALERRORS != 0 || self.status.0 & HARDERROR_OVERRIDE_ERRORMODE != 0;
        if !shown || raiser.thread_mode & RTL_SEM_FAILCRITICALERRORS != 0 {
            return Decision::Unwanted;
        }
        match raiser.server {
            Server::Ready => Decision::Send,
            Server::Missing | Server::Itself | Server::UnknownThread => Decision::Unanswered,
        }
    }

    /// Les données de son message à `csrss`, à l'heure système `time`.
    pub fn message(&self, time: u64) -> HardErrorData32 {
        HardErrorData32 {
            status: self.status.0 & !HARDERROR_OVERRIDE_ERRORMODE,
            error_time: time,
            valid_response_options: self.option as u32,
            response: RESPONSE_RETURN_TO_CALLER,
            number_of_parameters: self.number,
            unicode_string_parameter_mask: self.strings,
            parameters: self.parameters,
            ..HardErrorData32::default()
        }
    }

    /// Ses paramètres.
    pub fn parameters(&self) -> &[u32] {
        &self.parameters[..self.number as usize]
    }

    /// L'adresse de sa première chaîne, chez le programme.
    pub fn first_string(&self) -> Option<u32> {
        let index = self.strings.trailing_zeros() as usize;
        self.parameters().get(index).copied()
    }
}

/// La réponse que porte `data`, les données du message que rend le serveur ;
/// `RESPONSE_RETURN_TO_CALLER` pour un message trop court ou une valeur
/// inconnue.
pub fn response(data: &[u8]) -> u32 {
    const RESPONSE: usize = offset_of!(HardErrorData32, response);
    let Some(&[a, b, c, d]) = data.get(RESPONSE..RESPONSE + 4) else { return RESPONSE_RETURN_TO_CALLER };
    match u32::from_le_bytes([a, b, c, d]) {
        known @ ..=RESPONSE_CONTINUE => known,
        _ => RESPONSE_RETURN_TO_CALLER,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::hard_error::{RESPONSE_NO, RESPONSE_OK};
    use abi::ntstatus::{STATUS_ACCESS_VIOLATION, STATUS_DATATYPE_MISALIGNMENT};
    use alloc::vec::Vec;

    const EXCEPTION: NtStatus = NtStatus(0xD000_0144);
    const DLL_NOT_FOUND: NtStatus = NtStatus(0xC000_0135);
    const PARAMETERS: u32 = 0x1_0000;
    const STRINGS: u32 = 0x1_0100;
    const OK: u32 = ResponseOption::Ok as u32;

    /// A page at `PARAMETERS`: the parameters `words`, and a UNICODE_STRING
    /// of 4 bytes (6 at most) at `STRINGS`, its characters at `buffer`.
    struct Program {
        page: Vec<u8>,
    }

    impl Program {
        fn new(words: &[u32], buffer: u32) -> Self {
            let mut page = alloc::vec![0u8; 0x1000];
            for (place, word) in page.chunks_exact_mut(4).zip(words) {
                place.copy_from_slice(&word.to_le_bytes());
            }
            let string = &mut page[(STRINGS - PARAMETERS) as usize..][..8];
            string[..4].copy_from_slice(&[4, 0, 6, 0]);
            string[4..].copy_from_slice(&buffer.to_le_bytes());
            Self { page }
        }

        fn read(&self, address: u32, out: &mut [u8]) -> Result<(), NtStatus> {
            let start = address.checked_sub(PARAMETERS).ok_or(STATUS_ACCESS_VIOLATION)? as usize;
            let bytes = self.page.get(start..start + out.len()).ok_or(STATUS_ACCESS_VIOLATION)?;
            out.copy_from_slice(bytes);
            Ok(())
        }

        fn capture(&self, number: u32, strings: u32, parameters: u32, option: u32) -> Result<HardError, NtStatus> {
            HardError::capture(EXCEPTION, number, strings, parameters, option, |address, out| self.read(address, out))
        }
    }

    #[test]
    fn the_parameters_of_an_exception_reach_the_message() {
        let program = Program::new(&[0xC000_0005, 0x40_1000, 1, 0x10, 0xDEAD], 0);
        let error = program.capture(4, 0, PARAMETERS, 2).expect("captured");
        assert_eq!((error.status, error.option), (EXCEPTION, ResponseOption::OkCancel));
        assert_eq!(error.parameters(), [0xC000_0005, 0x40_1000, 1, 0x10]);
        assert_eq!(error.first_string(), None);
        let message = error.message(0x1234_5678_9ABC);
        assert_eq!(message.status, 0xC000_0144, "without the override of the error mode");
        assert_eq!((message.error_time, message.valid_response_options), (0x1234_5678_9ABC, 2));
        assert_eq!((message.number_of_parameters, message.unicode_string_parameter_mask), (4, 0));
        assert_eq!(message.parameters, [0xC000_0005, 0x40_1000, 1, 0x10, 0], "nothing past the fourth");
        assert_eq!((message.response, message.padding, message.padding2), (RESPONSE_RETURN_TO_CALLER, 0, 0));
    }

    #[test]
    fn an_error_has_five_parameters_at_most() {
        let program = Program::new(&[1, 2, 3, 4, 5, 6], 0);
        assert_eq!(program.capture(5, 0, PARAMETERS, OK).expect("five").parameters(), [1, 2, 3, 4, 5]);
        assert_eq!(program.capture(6, 0, PARAMETERS, OK), Err(STATUS_INVALID_PARAMETER_2));
        assert_eq!(program.capture(u32::MAX, u32::MAX, PARAMETERS, OK), Err(STATUS_INVALID_PARAMETER_2));
        assert_eq!(program.capture(0, 0, PARAMETERS, OK), Err(STATUS_INVALID_PARAMETER_2), "an address for none");
    }

    #[test]
    fn parameters_announced_but_not_given_are_zero() {
        let program = Program::new(&[1, 2], 0);
        assert_eq!(program.capture(0, 0, 0, OK).expect("none").parameters(), [0u32; 0]);
        let error = program.capture(2, 3, 0, OK).expect("no address");
        assert_eq!(error.parameters(), [0, 0]);
        assert_eq!(error.message(0).unicode_string_parameter_mask, 0, "nor strings at 0 for csrss to read");
    }

    #[test]
    fn an_unknown_option_is_refused() {
        let program = Program::new(&[], 0);
        assert_eq!(program.capture(0, 0, 0, 8).expect("the last one").option, ResponseOption::CancelTryContinue);
        assert_eq!(program.capture(0, 0, 0, 9), Err(STATUS_INVALID_PARAMETER_4));
        assert_eq!(program.capture(0, 0, 0, u32::MAX), Err(STATUS_INVALID_PARAMETER_4));
    }

    #[test]
    fn parameters_come_from_the_program_only() {
        let program = Program::new(&[1, 2, 3, 4, 5], 0);
        assert_eq!(program.capture(1, 0, 0x9000_0000, OK), Err(STATUS_ACCESS_VIOLATION), "the kernel");
        assert_eq!(program.capture(1, 0, 0xFFFF_FFFC, OK), Err(STATUS_ACCESS_VIOLATION), "the last address");
        assert_eq!(program.capture(5, 0, 0x7FFF_0000 - 8, OK), Err(STATUS_ACCESS_VIOLATION), "across the end");
        assert_eq!(program.capture(1, 0, PARAMETERS + 2, OK), Err(STATUS_DATATYPE_MISALIGNMENT));
        assert_eq!(program.capture(1, 0, 0x100, OK), Err(STATUS_ACCESS_VIOLATION), "nothing there");
    }

    #[test]
    fn a_string_is_checked_when_the_mask_names_it() {
        let program = Program::new(&[7, STRINGS], 0x2_0001);
        let error = program.capture(2, 0b10, PARAMETERS, OK).expect("the second one");
        assert_eq!(error.first_string(), Some(STRINGS));
        assert_eq!(error.message(0).unicode_string_parameter_mask, 0b10);
        assert_eq!(error.message(0).parameters[..2], [7, STRINGS], "its address, as it was");
        assert_eq!(program.capture(2, 0b01, PARAMETERS, OK), Err(STATUS_DATATYPE_MISALIGNMENT), "7 is no string");
        let error = program.capture(1, !1, PARAMETERS, OK).expect("the mask of parameters it does not have");
        assert_eq!((error.first_string(), error.message(0).unicode_string_parameter_mask), (None, 0));
    }

    #[test]
    fn a_string_out_of_the_program_is_refused() {
        let string = |buffer| Program::new(&[STRINGS], buffer).capture(1, 1, PARAMETERS, OK).map(|_| ());
        assert_eq!(string(0x100), Ok(()), "not mapped: winsrv cannot read it either, and does without");
        assert_eq!(string(0x9000_0000), Err(STATUS_ACCESS_VIOLATION), "the kernel");
        assert_eq!(string(0x7FFF_0000 - 4), Err(STATUS_ACCESS_VIOLATION), "its maximum length, 6, across the end");
        assert_eq!(string(0xFFFF_FFFE), Err(STATUS_ACCESS_VIOLATION), "around the last address");
        for (address, wanted) in [
            (0, STATUS_ACCESS_VIOLATION),
            (0x9000_0000, STATUS_ACCESS_VIOLATION),
            (STRINGS + 1, STATUS_DATATYPE_MISALIGNMENT),
            (0x7FFF_0000 - 4, STATUS_ACCESS_VIOLATION),
        ] {
            let program = Program::new(&[address], 0);
            assert_eq!(program.capture(1, 1, PARAMETERS, OK), Err(wanted), "a UNICODE_STRING at {address:#x}");
        }
    }

    /// `winsrv` allocates the length of a string and two bytes, counted in 16
    /// bits, then copies the string: past 0xFFFD, over the heap of `csrss`.
    #[test]
    fn a_string_that_would_overrun_the_buffer_of_winsrv_is_refused() {
        let string = |length: u16| {
            let mut program = Program::new(&[STRINGS], 0x2_0000);
            program.page[(STRINGS - PARAMETERS) as usize..][..2].copy_from_slice(&length.to_le_bytes());
            program.capture(1, 1, PARAMETERS, OK).map(|_| ())
        };
        assert_eq!(string(0xFFFD), Ok(()), "the longest one, past its own maximum");
        assert_eq!(string(0xFFFE), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(string(0xFFFF), Err(STATUS_INVALID_PARAMETER));
    }

    fn error(status: NtStatus, option: ResponseOption) -> HardError {
        HardError::capture(status, 0, 0, 0, option as u32, |_, _| Ok(())).expect("captured")
    }

    const WILLING: Raiser =
        Raiser { process_mode: SEM_FAILCRITICALERRORS, thread_mode: 0, may_shut_down: false, server: Server::Ready };

    #[test]
    fn an_error_goes_to_csrss_unless_its_process_or_thread_does_not_want_it() {
        let missing_dll = error(DLL_NOT_FOUND, ResponseOption::Ok);
        let exception = error(EXCEPTION, ResponseOption::OkCancel);
        assert_eq!(missing_dll.decide(&WILLING), Decision::Send);
        let quiet = Raiser { process_mode: 0x8002, ..WILLING };
        assert_eq!(missing_dll.decide(&quiet), Decision::Unwanted, "SetErrorMode(SEM_FAILCRITICALERRORS)");
        assert_eq!(exception.decide(&quiet), Decision::Send, "HARDERROR_OVERRIDE_ERRORMODE");
        let quiet = Raiser { thread_mode: 0x10, ..WILLING };
        assert_eq!(missing_dll.decide(&quiet), Decision::Unwanted, "RtlSetThreadErrorMode");
        assert_eq!(exception.decide(&quiet), Decision::Unwanted, "nothing overrides that one");
        let other_bits = Raiser { thread_mode: !0x10, ..WILLING };
        assert_eq!(exception.decide(&other_bits), Decision::Send);
    }

    #[test]
    fn an_error_that_nobody_can_show_returns_to_its_caller() {
        for server in [Server::Missing, Server::Itself, Server::UnknownThread] {
            let raiser = Raiser { server, may_shut_down: true, ..WILLING };
            assert_eq!(error(EXCEPTION, ResponseOption::Ok).decide(&raiser), Decision::Unanswered, "{server:?}");
        }
    }

    #[test]
    fn only_a_privileged_thread_stops_the_system() {
        let end_of_smss = error(NtStatus(0xC000_021A), ResponseOption::ShutdownSystem);
        assert_eq!(end_of_smss.decide(&WILLING), Decision::Refuse);
        let no_server = Raiser { server: Server::Missing, process_mode: 0, thread_mode: 0x10, ..WILLING };
        assert_eq!(end_of_smss.decide(&no_server), Decision::Refuse, "before anything else");
        let privileged = Raiser { may_shut_down: true, ..no_server };
        assert_eq!(end_of_smss.decide(&privileged), Decision::StopSystem, "no box, no mode holds it back");
        let warning = error(NtStatus(0x8000_0005), ResponseOption::ShutdownSystem);
        let privileged = Raiser { may_shut_down: true, ..WILLING };
        assert_eq!(warning.decide(&privileged), Decision::Send, "a warning does not stop the system");
        assert_eq!(error(NtStatus(0xC000_021A), ResponseOption::Ok).decide(&privileged), Decision::Send);
    }

    #[test]
    fn an_answer_is_a_known_one() {
        let answer = |response| response_of(&HardErrorData32 { response, ..HardErrorData32::default() });
        fn response_of(data: &HardErrorData32) -> u32 {
            response(data.as_bytes())
        }
        assert_eq!((answer(RESPONSE_OK), answer(RESPONSE_NO), answer(RESPONSE_CONTINUE)), (6, 5, 10));
        assert_eq!((answer(11), answer(u32::MAX)), (RESPONSE_RETURN_TO_CALLER, RESPONSE_RETURN_TO_CALLER));
        let data = HardErrorData32 { response: RESPONSE_OK, ..HardErrorData32::default() };
        assert_eq!(response(&data.as_bytes()[..0x18]), RESPONSE_OK, "all it reads");
        assert_eq!(response(&data.as_bytes()[..0x17]), RESPONSE_RETURN_TO_CALLER, "cut short");
        assert_eq!(response(&[]), RESPONSE_RETURN_TO_CALLER);
    }
}
