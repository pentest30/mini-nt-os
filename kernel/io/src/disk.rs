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

/// Le plus de secteurs qu'une commande READ SECTORS lit, ou que WRITE SECTORS
/// écrit.
const COMMAND_SECTORS: usize = 256;

/// Les erreurs de disque que le journal donne en entier, depuis le démarrage ;
/// une ligne dit ensuite que les suivantes sont tues. Un disque qui ne répond
/// plus fait échouer chaque passage de l'écrivain paresseux : sans borne, le
/// port série ne dirait plus que cela.
pub const REPORTED_ERRORS: u32 = 16;

/// Les erreurs de disque vues depuis le démarrage (saturé).
static ERRORS: AtomicU32 = AtomicU32::new(0);

/// Met `line`, l'erreur d'un disque, au journal, tant que le démarrage n'en a
/// pas vu [`REPORTED_ERRORS`].
///
/// # IRQL
/// Tout niveau.
pub(crate) fn report(line: fmt::Arguments<'_>) {
    let seen = ERRORS.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| Some(n.saturating_add(1)));
    match seen.unwrap_or(u32::MAX) {
        seen if seen < REPORTED_ERRORS => log::warn!("io: {line}"),
        REPORTED_ERRORS => log::warn!("io: {REPORTED_ERRORS} disk errors reported, the following ones are not"),
        _ => {}
    }
}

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

    /// La demande de `length` octets depuis `lba` tient-elle dans des
    /// secteurs entiers du disque, un au moins ?
    fn check_run(&self, command: Command, lba: u64, length: usize) -> Result<(), FatError> {
        let count = length / 512;
        if length == 0
            || !length.is_multiple_of(512)
            || lba.checked_add(count as u64).is_none_or(|end| end > self.sectors)
        {
            return Err(self.failed(command, Some((lba, count)), AtaError::OutOfRange));
        }
        Ok(())
    }

    /// `error`, que `command` a rendue sur `range` (LBA et nombre de secteurs),
    /// mise au journal tant que le démarrage n'en a pas vu
    /// [`REPORTED_ERRORS`] ; elle devient [`FatError::Io`].
    fn failed(&self, command: Command, range: Option<(u64, usize)>, error: AtaError) -> FatError {
        let error = Reported { error, disk_sectors: self.sectors };
        let drive = &self.drive;
        match range {
            Some((lba, count)) => {
                let plural = if count == 1 { "" } else { "s" };
                report(format_args!("ATA {drive}: {command} at LBA {lba}, {count} sector{plural}: {error}"));
            }
            None => report(format_args!("ATA {drive}: {command}: {error}")),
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
        self.check_run(Command::Read, lba, out.len())?;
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

    /// The sectors in commands of 256 sectors at most, as
    /// [`read_sectors`](Self::read_sectors) reads them.
    fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), FatError> {
        self.check_run(Command::Write, lba, data.len())?;
        for (i, chunk) in data.chunks(COMMAND_SECTORS * 512).enumerate() {
            let at = lba + (i * COMMAND_SECTORS) as u64;
            let sectors = chunk.len() / 512;
            self.drive
                .write_sectors(at, chunk)
                .map_err(|error| self.failed(Command::Write, Some((at, sectors)), error))?;
        }
        Ok(())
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
    use std::boxed::Box;
    use std::string::{String, ToString};
    use std::sync::Arc;
    use std::sync::{Mutex, Once};
    use std::vec;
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

    /// A disk in memory, which keeps each write command it is given.
    #[derive(Clone)]
    struct MemoryDrive(Arc<Memory>);

    struct Memory {
        bytes: Mutex<Vec<u8>>,
        /// The write commands: their LBA and their number of sectors.
        writes: Mutex<Vec<(u64, usize)>>,
    }

    impl MemoryDrive {
        fn new(bytes: Vec<u8>) -> (Self, AtaDisk<Self>) {
            let sectors = (bytes.len() / 512) as u64;
            let drive = Self(Arc::new(Memory { bytes: Mutex::new(bytes), writes: Mutex::new(Vec::new()) }));
            (drive.clone(), AtaDisk { drive, sectors })
        }

        /// The write commands since the last call.
        fn writes(&self) -> Vec<(u64, usize)> {
            core::mem::take(&mut *self.0.writes.lock().unwrap())
        }
    }

    impl fmt::Display for MemoryDrive {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("memory drive")
        }
    }

    impl Drive for MemoryDrive {
        fn read_sectors(&self, lba: u64, out: &mut [u8]) -> Result<(), AtaError> {
            let at = lba as usize * 512;
            out.copy_from_slice(&self.0.bytes.lock().unwrap()[at..at + out.len()]);
            Ok(())
        }

        fn write_sectors(&self, lba: u64, data: &[u8]) -> Result<(), AtaError> {
            self.0.writes.lock().unwrap().push((lba, data.len() / 512));
            let at = lba as usize * 512;
            self.0.bytes.lock().unwrap()[at..at + data.len()].copy_from_slice(data);
            Ok(())
        }

        fn flush(&self) -> Result<(), AtaError> {
            Ok(())
        }
    }

    #[test]
    fn a_long_write_takes_commands_of_256_sectors() {
        let (drive, disk) = MemoryDrive::new(vec![0u8; 2000 * 512]);
        let data: Vec<u8> = (0..600 * 512).map(|i| (i / 512) as u8 ^ i as u8).collect();
        disk.write_sectors(1000, &data).unwrap();
        assert_eq!(drive.writes(), [(1000, 256), (1256, 256), (1512, 88)]);
        let mut back = vec![0u8; 602 * 512];
        disk.read_sectors(999, &mut back).unwrap();
        assert!(back[512..601 * 512] == data[..], "each sector at its place");
        assert!(back[..512].iter().chain(&back[601 * 512..]).all(|&b| b == 0), "nothing written around them");
    }

    /// Through every layer between a file and the drive of a mounted disk:
    /// a layer that did not hand the run on would write a sector a command.
    #[test]
    fn a_file_written_in_one_call_reaches_the_drive_in_one_command() {
        use crate::partition::PartitionDevice;
        use crate::{File, Volume};

        const FIRST: u64 = 10;
        let volume_bytes = core::mem::take(&mut *crate::write_tests::fat32(4096).0.lock());
        let sectors = (volume_bytes.len() / 512) as u64;
        let (drive, disk) = MemoryDrive::new([vec![0u8; FIRST as usize * 512], volume_bytes].concat());
        let partition = PartitionDevice::new(disk, FIRST + sectors, FIRST, sectors).unwrap();
        // A box around it once more, as a caller that boxes its device.
        let device: crate::fat_volume::SharedBlockDevice = Box::new(Box::new(partition));
        let volume = Arc::new(Volume::mount(device).unwrap());
        let root = File::open(&volume, "\\").unwrap();
        let file = root.create_child("DATA.BIN", false, 0).unwrap();
        drive.writes();

        // 64 Kio, what NtWriteFile gives at once: 128 clusters of a sector.
        let data: Vec<u8> = (0..64 * 1024).map(|i| (i / 512) as u8 ^ i as u8).collect();
        file.write(0, &data).unwrap();
        // The data after the root directory's cluster, in one command, then
        // the two FAT sectors that hold its chain, in each copy of the FAT,
        // and its entry in the root.
        let fat_sectors = (4098 * 4_u64).div_ceil(512);
        let (fat, root) = (FIRST + 32, FIRST + 32 + 2 * fat_sectors);
        let copies = |sector: u64| [(fat + sector, 1), (fat + fat_sectors + sector, 1)];
        let expected = [vec![(root + 1, 128)], copies(0).to_vec(), copies(1).to_vec(), vec![(root, 1)]].concat();
        assert_eq!(drive.writes(), expected);
        assert!(file.read_all().unwrap() == data);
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
        let mut run = vec![0u8; 600 * 512];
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
