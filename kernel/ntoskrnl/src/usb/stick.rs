//! Une clé USB (M9, `docs/compat/m9-journal.md`) : ses secteurs par
//! `drivers/usb/storage`, et le journal du noyau que Mino y écrit, si la clé est faite
//! pour lui (`io_manager::journal`, ADR-040). Une autre clé est lue pour le savoir, puis
//! laissée : elle n'est jamais écrite.
//!
//! Le thread du contrôleur écrit le journal chaque seconde ([`Stick::pass`]), entre deux
//! touches. Il ne dépend ni des programmes, ni de win32k, ni d'Io : ce qui les fige ne
//! l'arrête pas.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use io_manager::journal::{self, Journal};
use ke::dispatcher::ProcessorMode;
use ke::sched::KePlatform;
use usbdisk::{Disk, Function, Pipe, Stop};
use xhci::controller::{Controller, REFUSED};
use xhci::descriptors::{descriptors, Bulk};
use xhci::registers::Mmio;
use xhci::Failure;

use super::{Kernel, MILLISECOND};

/// Entre deux écritures du journal.
pub const PASS_MS: u64 = 1000;
/// Combien de temps une clé peut mettre à un transfert : elle efface parfois sa
/// mémoire avant d'écrire.
const TRANSFER_MS: u64 = 5000;
/// Combien de transferts un passage écrit au plus : le reste attend le suivant.
const MOST_RUNS: usize = 16;
/// Combien de temps l'extinction attend la fin du journal.
const LAST_LINES_MS: u64 = 3000;

/// Jusqu'où le journal est sur une clé (`hal::journal::end`) ; `NOWHERE` sans clé.
static WRITTEN: AtomicU64 = AtomicU64::new(NOWHERE);
const NOWHERE: u64 = u64::MAX;

/// Une clé qui reçoit le journal.
pub struct Stick {
    slot: u8,
    interface: u8,
    disk: Disk,
    journal: Journal,
    /// Ce qui est déjà écrit du journal en mémoire.
    written: u64,
    buffer: Vec<u8>,
}

/// Les transferts de la clé de `slot`.
struct Transfers<'a> {
    controller: &'a mut Controller<Mmio, Kernel>,
    slot: u8,
    interface: u8,
}

fn stop(failure: Failure) -> Stop {
    if failure == REFUSED {
        Stop::Refused
    } else {
        Stop::Lost
    }
}

impl Pipe for Transfers<'_> {
    fn give(&mut self, data: &[u8]) -> Result<(), Stop> {
        self.controller.give(self.slot, data, TRANSFER_MS).map_err(stop)
    }

    fn take(&mut self, data: &mut [u8]) -> Result<usize, Stop> {
        self.controller.take(self.slot, data, TRANSFER_MS).map_err(stop)
    }

    fn recover(&mut self) -> Result<(), Failure> {
        // « Bulk-Only Mass Storage Reset ».
        self.controller.send_request(self.slot, [0x21, 0xFF, 0, 0, self.interface, 0], &[])?;
        self.controller.reset_transfers(self.slot)
    }

    fn pause(&mut self, milliseconds: u64) {
        self.controller.pause(milliseconds);
    }
}

/// Les secteurs d'une clé, pour `io_manager::journal`.
struct Sectors<'a> {
    pipe: Transfers<'a>,
    disk: &'a mut Disk,
}

impl journal::Stick for Sectors<'_> {
    fn sectors(&self) -> u64 {
        self.disk.sectors()
    }

    fn read(&mut self, lba: u64, data: &mut [u8]) -> Result<(), Failure> {
        self.disk.read(&mut self.pipe, lba, data)
    }

    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), Failure> {
        self.disk.write(&mut self.pipe, lba, data)
    }

    fn flush(&mut self) -> Result<(), Failure> {
        self.disk.flush(&mut self.pipe)
    }
}

/// Met en service le périphérique de `slot`, s'il joue un disque : ce qu'il est, pour le
/// journal, et la clé si elle reçoit celui-ci ; `None` s'il n'en joue pas.
///
/// # Errors
/// Il refuse, ou ne répond pas.
///
/// # IRQL
/// PASSIVE_LEVEL. Attend.
pub fn start(controller: &mut Controller<Mmio, Kernel>, slot: u8) -> Result<Option<(String, Option<Stick>)>, Failure> {
    let Some(device) = controller.device(slot) else { return Ok(None) };
    let Some(function) = Function::find(descriptors(&device.configuration)) else { return Ok(None) };
    let bulk =
        [function.input, function.output].map(|end| Bulk { number: end.number, packet: end.packet, burst: end.burst });
    controller.configure(slot, &[], Some(bulk))?;
    let interface = function.interface;
    let mut pipe = Transfers { controller, slot, interface };
    let mut disk = Disk::start(&mut pipe)?;
    let what = format!("disk of {} MiB", disk.sectors() / 2048);
    let date = hal::rtc::date(hal::rtc::boot_time());
    let title = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}; the times below are seconds since then",
        date.year, date.month, date.day, date.hour, date.minute, date.second
    );
    // Une seule clé le reçoit.
    if written().is_some() {
        return Ok(Some((what, None)));
    }
    let Some(journal) = Journal::open(&mut Sectors { pipe, disk: &mut disk }, &title)? else {
        return Ok(Some((what, None)));
    };
    WRITTEN.store(0, Ordering::Release);
    log::info!("[journal] start {} of this stick: its file is being written", journal.start);
    let buffer = vec![0; journal::MOST_SECTORS * usbdisk::SECTOR_BYTES];
    Ok(Some((what, Some(Stick { slot, interface, disk, journal, written: 0, buffer }))))
}

impl Stick {
    /// C'est la clé de `slot`.
    pub fn is(&self, slot: u8) -> bool {
        self.slot == slot
    }

    /// Écrit ce que le journal a de plus depuis la dernière fois.
    ///
    /// # Errors
    /// La clé ne prend plus rien : le journal finit là.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL. Attend.
    pub fn pass(&mut self, controller: &mut Controller<Mmio, Kernel>) -> Result<(), Failure> {
        let end = hal::journal::end();
        if end == self.written {
            return Ok(());
        }
        // Une ligne qui s'écrit encore est finie ensuite (`hal::journal`).
        controller.pause(1);
        let pipe = Transfers { controller, slot: self.slot, interface: self.interface };
        let mut sectors = Sectors { pipe, disk: &mut self.disk };
        for _ in 0..MOST_RUNS {
            let most = end.saturating_sub(self.written).min(self.buffer.len() as u64) as usize;
            if most == 0 {
                break;
            }
            let (start, count) = hal::journal::read(self.written, &mut self.buffer[..most]);
            if start != self.written {
                let lost = format!("\n===== {} bytes are missing here =====\n", start - self.written);
                self.journal.append(&mut sectors, lost.as_bytes())?;
            }
            self.journal.append(&mut sectors, &self.buffer[..count])?;
            self.written = start + count as u64;
        }
        journal::Stick::flush(&mut sectors)?;
        WRITTEN.store(self.written, Ordering::Release);
        Ok(())
    }
}

impl Drop for Stick {
    fn drop(&mut self) {
        WRITTEN.store(NOWHERE, Ordering::Release);
    }
}

/// Jusqu'où le journal est sur une clé ; `None` sans clé.
fn written() -> Option<u64> {
    Some(WRITTEN.load(Ordering::Acquire)).filter(|&at| at != NOWHERE)
}

/// La machine va s'éteindre ou redémarrer : attend que les dernières lignes soient sur la
/// clé, si une clé reçoit le journal.
///
/// # IRQL
/// PASSIVE_LEVEL. Attend, trois secondes au plus.
pub fn finish() {
    let end = hal::journal::end();
    for _ in 0..LAST_LINES_MS / 10 {
        if written().is_none_or(|at| at >= end) {
            return;
        }
        let timeout = -((10 * MILLISECOND) as i64);
        // SAFETY: a thread of a program in its service, or of the kernel, at PASSIVE_LEVEL.
        let _ =
            unsafe { ke::dispatcher::ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, timeout) };
    }
    log::warn!("[journal] the last lines are not on the stick");
}
