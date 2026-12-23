//! Les disques (02 §8) : un disque ATA (`hal::ata`, DMA ou PIO), vu comme
//! périphérique de blocs de secteurs de 512 octets.
//! `hal::ata` sérialise chaque commande complète par canal, même entre copies
//! d’AtaDisk, partitions, volumes et disques maître/esclave.
//!
//! Une commande qui échoue devient [`FatError::Io`] (STATUS_IO_DEVICE_ERROR
//! plus haut) ; le journal en garde la commande, le LBA, le nombre de
//! secteurs et l'[`AtaError`] avec l'état et le registre d'erreur du disque,
//! pour les [`REPORTED_ERRORS`] premières erreurs du démarrage.
//!
//! Pas encore : piles de périphériques et IRP, virtio-blk. Les partitions GPT sont découvertes par
//! `partition`, qui expose une vue bornée du volume système.

use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

use hal::ata::{AtaDrive, AtaError};

use crate::fat::{BlockDevice, FatError};

/// Le plus de secteurs qu'une commande READ SECTORS lit.
const COMMAND_SECTORS: usize = 256;

/// Les erreurs de disque que le journal donne en entier, depuis le démarrage ;
/// une ligne dit ensuite que les suivantes sont tues. Un disque qui ne répond
/// plus fait échouer chaque passage de l'écrivain paresseux : sans borne, le
/// port série ne dirait plus que cela.
pub const REPORTED_ERRORS: u32 = 16;

/// Les erreurs de disque vues depuis le démarrage (saturé).
static ERRORS: AtomicU32 = AtomicU32::new(0);

/// Ce qu'[`AtaDisk`] demande à son disque : [`AtaDrive`], ou dans les tests
/// un disque qui échoue.
pub trait Drive: fmt::Display {
    /// Voir [`AtaDrive::read_sectors`].
    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), AtaError>;
    /// Voir [`AtaDrive::write_sectors`].
    fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), AtaError>;
    /// Voir [`AtaDrive::flush`].
    fn flush(&self) -> Result<(), AtaError>;
}

impl Drive for AtaDrive {
    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), AtaError> {
        AtaDrive::read_sectors(self, lba, out)
    }

    fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), AtaError> {
        AtaDrive::write_sectors(self, lba, data)
    }

    fn flush(&self) -> Result<(), AtaError> {
        AtaDrive::flush(self)
    }
}

/// Une commande d'ATA, pour le journal.
#[derive(Clone, Copy)]
enum Command {
    Read,
    Write,
    Flush,
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Command::Read => "READ SECTORS",
            Command::Write => "WRITE SECTORS",
            Command::Flush => "FLUSH CACHE",
        })
    }
}

/// Une erreur d'ATA, pour le journal : l'état et le registre d'erreur en
/// hexadécimal ; une demande hors du disque, avec sa taille.
struct Reported {
    error: AtaError,
    disk_sectors: u64,
}

impl fmt::Display for Reported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.error {
            AtaError::Timeout(status) => write!(f, "timeout (status {status:#04X})"),
            AtaError::Device(status, error) => write!(f, "device error (status {status:#04X}, error {error:#04X})"),
            AtaError::NoDevice => f.write_str("no device"),
            AtaError::OutOfRange => write!(f, "out of range (disk of {} sectors)", self.disk_sectors),
            AtaError::Transfer(transfer) => write!(f, "{transfer}"),
        }
    }
}

/// Un disque ATA et son nombre de secteurs.
#[derive(Clone)]
pub struct AtaDisk<D = AtaDrive> {
    drive: D,
    sectors: u64,
}

impl AtaDisk {
    /// Le disque `drive`, s'il y en a un (IDENTIFY DEVICE).
    ///
    /// # IRQL
    /// <= DISPATCH_LEVEL (attente active).
    pub fn probe(drive: AtaDrive) -> Option<Self> {
        drive.identify().ok().filter(|&sectors| sectors > 0).map(|sectors| Self { drive, sectors })
    }
}

impl<D: Drive> AtaDisk<D> {
    /// Son nombre de secteurs.
    pub fn sectors(&self) -> u64 {
        self.sectors
    }

    /// La demande de `length` octets depuis `lba` tient-elle dans un secteur
    /// du disque ?
    fn check(&self, command: Command, lba: u64, length: usize) -> Result<(), FatError> {
        if length != 512 || lba >= self.sectors {
            return Err(self.failed(command, Some((lba, length / 512)), AtaError::OutOfRange));
        }
        Ok(())
    }

    /// `error`, que `command` a rendue sur `range` (LBA et nombre de secteurs),
    /// mise au journal tant que le démarrage n'en a pas vu
    /// [`REPORTED_ERRORS`] ; elle devient [`FatError::Io`].
    fn failed(&self, command: Command, range: Option<(u64, usize)>, error: AtaError) -> FatError {
        let seen = ERRORS.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_add(1)));
        let seen = seen.unwrap_or(u32::MAX);
        let error = Reported { error, disk_sectors: self.sectors };
        if seen < REPORTED_ERRORS {
            let drive = &self.drive;
            match range {
                Some((lba, count)) => {
                    let plural = if count == 1 { "" } else { "s" };
                    log::warn!("io: ATA {drive}: {command} at LBA {lba}, {count} sector{plural}: {error}");
                }
                None => log::warn!("io: ATA {drive}: {command}: {error}"),
            }
        } else if seen == REPORTED_ERRORS {
            log::warn!("io: {REPORTED_ERRORS} disk errors reported, the following ones are not");
        }
        FatError::Io
    }
}

impl<D: Drive> BlockDevice for AtaDisk<D> {
    fn sector_size(&self) -> u32 {
        512
    }

    fn read_sector(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        self.check(Command::Read, lba, out.len())?;
        self.drive.read_sectors(lba, out).map_err(|error| self.failed(Command::Read, Some((lba, 1)), error))
    }

    /// The sectors in commands of 256 sectors at most (READ SECTORS takes
    /// up to 256): one command for a run of contiguous clusters, where a
    /// sector each cost a command apiece.
    fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), FatError> {
        let count = (out.len() / 512) as u64;
        if out.is_empty()
            || !out.len().is_multiple_of(512)
            || lba.checked_add(count).is_none_or(|end| end > self.sectors)
        {
            return Err(self.failed(Command::Read, Some((lba, out.len() / 512)), AtaError::OutOfRange));
        }
        for (i, chunk) in out.chunks_mut(COMMAND_SECTORS * 512).enumerate() {
            let at = lba + (i * COMMAND_SECTORS) as u64;
            let sectors = chunk.len() / 512;
            self.drive
                .read_sectors(at, chunk)
                .map_err(|error| self.failed(Command::Read, Some((at, sectors)), error))?;
        }
        Ok(())
    }

    fn write_sector(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        self.check(Command::Write, lba, data.len())?;
        self.drive.write_sectors(lba, data).map_err(|error| self.failed(Command::Write, Some((lba, 1)), error))
    }

    fn flush(&self) -> Result<(), FatError> {
        self.drive.flush().map_err(|error| self.failed(Command::Flush, None, error))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use hal::ata::{Cause, Issued, TransferError};
    use std::string::{String, ToString};
    use std::sync::{Mutex, Once};
    use std::vec::Vec;

    /// Les lignes que ce module met au journal.
    static LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());

    struct Capture;

    impl log::Log for Capture {
        fn enabled(&self, metadata: &log::Metadata) -> bool {
            metadata.target() == "io_manager::disk"
        }

        fn log(&self, record: &log::Record) {
            if self.enabled(record.metadata()) {
                LINES.lock().unwrap().push(record.args().to_string());
            }
        }

        fn flush(&self) {}
    }

    fn take_lines() -> Vec<String> {
        static INSTALL: Once = Once::new();
        INSTALL.call_once(|| {
            log::set_logger(&Capture).expect("no other logger in the io tests");
            log::set_max_level(log::LevelFilter::Warn);
        });
        core::mem::take(&mut *LINES.lock().unwrap())
    }

    /// Un disque dont chaque commande à partir de `failing_lba` rend `error`.
    struct FailingDrive {
        failing_lba: u64,
        error: AtaError,
    }

    impl fmt::Display for FailingDrive {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("test drive")
        }
    }

    impl Drive for FailingDrive {
        fn read_sectors(&self, lba: u64, _out: &mut [u8]) -> Result<(), AtaError> {
            if lba >= self.failing_lba {
                Err(self.error)
            } else {
                Ok(())
            }
        }

        fn write_sectors(&self, lba: u64, _data: &[u8]) -> Result<(), AtaError> {
            if lba >= self.failing_lba {
                Err(self.error)
            } else {
                Ok(())
            }
        }

        fn flush(&self) -> Result<(), AtaError> {
            Err(self.error)
        }
    }

    fn disk(failing_lba: u64, error: AtaError) -> AtaDisk<FailingDrive> {
        AtaDisk { drive: FailingDrive { failing_lba, error }, sectors: 4096 }
    }

    /// The only test of this module that fails a disk: the bound counts
    /// every failure since the start of the process.
    #[test]
    fn a_failed_command_is_logged_with_its_lba_and_error() {
        take_lines();
        let mut sector = [0u8; 512];

        let timeout = disk(0, AtaError::Timeout(0xD0));
        assert_eq!(timeout.write_sector(42, &sector), Err(FatError::Io));
        assert_eq!(take_lines(), ["io: ATA test drive: WRITE SECTORS at LBA 42, 1 sector: timeout (status 0xD0)"]);

        let device = disk(0, AtaError::Device(0x51, 0x04));
        assert_eq!(device.read_sector(7, &mut sector), Err(FatError::Io));
        assert_eq!(device.flush(), Err(FatError::Io));
        assert_eq!(
            take_lines(),
            [
                "io: ATA test drive: READ SECTORS at LBA 7, 1 sector: device error (status 0x51, error 0x04)",
                "io: ATA test drive: FLUSH CACHE: device error (status 0x51, error 0x04)",
            ]
        );

        // A command stopped on the way: where, and what the drive said.
        let stopped = disk(
            0,
            AtaError::Transfer(TransferError {
                issued: Issued { command: 0x20, lba: 7, sectors: 1 },
                done: 0,
                cause: Cause::NoData(0x50, 0x00),
                count: 0,
                drive_lba: 8,
                later: [0x50; 8],
                previous: None,
            }),
        );
        assert_eq!(stopped.read_sector(7, &mut sector), Err(FatError::Io));
        assert_eq!(
            take_lines(),
            ["io: ATA test drive: READ SECTORS at LBA 7, 1 sector: device error (status 0x50, error 0x00) waiting \
                 for sector 0; the drive: count 0, LBA 8 (start +1), status then 50 50 50 50 50 50 50 50; no previous \
                 command: the drive finished 1 sector ahead of the driver: data passed that the driver did not count"]
        );

        // 600 sectors from 1000 go in three commands, from 1000, 1256 and
        // 1512; the second one fails.
        let mut run = std::vec![0u8; 600 * 512];
        assert_eq!(disk(1256, AtaError::Timeout(0x80)).read_sectors(1000, &mut run), Err(FatError::Io));
        assert_eq!(take_lines(), ["io: ATA test drive: READ SECTORS at LBA 1256, 256 sectors: timeout (status 0x80)"]);

        // Refused before the drive: past the disk's end.
        let fine = disk(u64::MAX, AtaError::NoDevice);
        assert_eq!(fine.write_sector(4096, &sector), Err(FatError::Io));
        assert_eq!(
            take_lines(),
            ["io: ATA test drive: WRITE SECTORS at LBA 4096, 1 sector: out of range (disk of 4096 sectors)"]
        );
        assert_eq!(fine.read_sector(4095, &mut sector), Ok(()));
        assert_eq!(take_lines(), Vec::<String>::new());

        // Six failures so far: ten more are reported, then one line says
        // the following ones are not, and they are not.
        for _ in 0..30 {
            assert_eq!(timeout.flush(), Err(FatError::Io));
        }
        let lines = take_lines();
        assert_eq!(lines.len(), 11, "{lines:#?}");
        assert!(lines[..10].iter().all(|line| line == "io: ATA test drive: FLUSH CACHE: timeout (status 0xD0)"));
        assert_eq!(lines[10], "io: 16 disk errors reported, the following ones are not");
    }
}
