//! Les événements du noyau pour le journal « System » de l'Observateur
//! d'événements (`abi::event_log`, docs/compat/m9-evenements.md) : le démarrage, et chaque
//! programme qui finit sur une erreur.
//!
//! [`report`] met un événement en file ; toutes les deux secondes, un thread les
//! donne au service EventLog, par son port, comme IopLogWorker de ReactOS (pris
//! pour spécification). Ce qui arrive avant le service l'attend.

use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

use abi::event_log::{self, Event};
use abi::lpc::{LPC_DATAGRAM, PORT_MAXIMUM_MESSAGE_LENGTH};
use abi::ntstatus::{NtStatus, STATUS_OBJECT_TYPE_MISMATCH};
use abi::teb32::ClientId32;
use hal::sync::Once;
use ke::dispatcher::{ke_delay_execution_thread, ProcessorMode};
use ke::sched::KePlatform;
use ke::KGuardedMutex;
use lpc::{Port, PORT_TYPE};
use ob::Object;
use ps::EProcess;

/// Celle des threads de travail différé, comme l'écrivain paresseux.
const PRIORITY: u8 = 12;
/// Un passage toutes les deux secondes (une échéance relative, en 100 ns).
const PERIOD: i64 = -2 * 10_000_000;
/// Au plus tant d'événements attendent le service ; les suivants sont perdus.
const CAPACITY: usize = 64;

/// Un événement qui attend le service, avec son heure.
struct Waiting {
    event: &'static Event,
    strings: Vec<String>,
    time: u64,
}

/// Ce que le service n'a pas encore.
fn waiting() -> &'static KGuardedMutex<VecDeque<Waiting>> {
    static WAITING: Once<KGuardedMutex<VecDeque<Waiting>>> = Once::new();
    WAITING.call_once(|| KGuardedMutex::new(VecDeque::new()))
}

/// Dit le démarrage, et suit la fin des programmes.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, l'ordonnanceur prêt et les processeurs démarrés.
pub fn start() {
    let megabytes = mm::pfn::stats().physical / 256;
    report(&event_log::STARTED, [hal::pcr::active_count().to_string(), megabytes.to_string()].into());
    ps::set_exit_process_notify(process_ended);
    crate::spawn_kernel_thread(PRIORITY, events_thread, ptr::null_mut());
}

/// Garde `event` et ses chaînes pour le journal « System ».
///
/// # IRQL
/// PASSIVE_LEVEL. Peut bloquer.
pub fn report(event: &'static Event, strings: Vec<String>) {
    let mut waiting = waiting().lock();
    if waiting.len() < CAPACITY {
        waiting.push_back(Waiting { event, strings, time: hal::rtc::system_time() });
    }
}

/// Un processus finit : sur une erreur, l'utilisateur le saura.
fn process_ended(process: &EProcess) {
    let status = process.exit_status();
    if is_failure(status) {
        let strings =
            [process.image_file_name().into(), process.pid().to_string(), alloc::format!("{:#010X}", status.0)];
        report(&event_log::PROGRAM_FAILED, strings.into());
    }
}

/// Un statut de NT qui dit une erreur ou une exception (`0xC…`, `0x8…`), et non
/// le code qu'un programme a choisi : -1 est courant.
fn is_failure(status: NtStatus) -> bool {
    matches!(status.0 >> 28, 0x8 | 0xC)
}

/// Le thread : il cherche le service quand il a quelque chose à lui dire.
fn events_thread(_context: *mut c_void) {
    let mut service = None;
    loop {
        // SAFETY: a kernel thread of Ke, at PASSIVE_LEVEL; it waits for nothing
        // but the interval.
        let _ = unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, PERIOD) };
        if waiting().lock().is_empty() {
            continue;
        }
        if service.is_none() {
            // Not there yet, or never.
            service = Service::connect().ok();
        }
        if service.as_ref().is_some_and(|service| service.give_all().is_err()) {
            service = None;
        }
    }
}

/// Le service EventLog, une fois connecté.
struct Service {
    port: Arc<Object<Port>>,
    client: ClientId32,
}

impl Service {
    /// IopConnectLogPort.
    fn connect() -> Result<Self, NtStatus> {
        let port = ob::namespace().open(event_log::ERROR_LOG_PORT, None, Some(&PORT_TYPE), 0)?;
        let port = ob::downcast::<Port>(&port).ok_or(STATUS_OBJECT_TYPE_MISMATCH)?;
        let client = client()?;
        let port = lpc::connect(&port, client, &[], None, ProcessorMode::Kernel)?.port;
        log::info!("[events] the event log takes the kernel's events");
        Ok(Self { port, client })
    }

    /// Lui donne ce qui attend, dans l'ordre ; ce qu'il ne prend pas reste.
    fn give_all(&self) -> Result<(), NtStatus> {
        loop {
            let Some(data) = waiting().lock().front().map(Waiting::datagram) else { return Ok(()) };
            lpc::request_port(&self.port, self.client, LPC_DATAGRAM, data)?;
            waiting().lock().pop_front();
        }
    }
}

/// Ce que Lpc dit du thread, qui n'a pas d'objet de Ps : réservé une fois, le
/// service là, quel que soit le nombre de connexions.
fn client() -> Result<ClientId32, NtStatus> {
    static TID: AtomicU32 = AtomicU32::new(0);
    if TID.load(Ordering::Relaxed) == 0 {
        TID.store(ps::ethread::reserve_system_thread_id()?, Ordering::Relaxed);
    }
    Ok(ClientId32 { unique_process: ps::system_process().pid(), unique_thread: TID.load(Ordering::Relaxed) })
}

impl Waiting {
    fn datagram(&self) -> Vec<u8> {
        let mut data = [0; PORT_MAXIMUM_MESSAGE_LENGTH as usize];
        let strings: Vec<&str> = self.strings.iter().map(String::as_str).collect();
        let length = event_log::datagram(self.event, &strings, self.time, &mut data);
        data[..length].to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exception_is_a_failure_and_an_exit_code_is_not() {
        for failure in [0xC000_0005, 0x8000_0003, 0xC000_0142] {
            assert!(is_failure(NtStatus(failure)), "{failure:#x}");
        }
        for code in [0, 1, 0xFFFF_FFFF, 0x4000_0015] {
            assert!(!is_failure(NtStatus(code)), "{code:#x}");
        }
    }
}
