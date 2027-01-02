//! Les disques d'une machine réelle (M9, `docs/compat/m9-disques.md`) : chaque
//! contrôleur AHCI (`drivers/storage/ahci`) ou NVMe (`drivers/storage/nvme`)
//! reçoit la projection de ses registres et sa mémoire, et ses disques vont à Io,
//! qui dit seul où Mino peut écrire (`io_manager::hard_disk`, ADR-036). Un lecteur
//! de CD d'un port SATA va à Io aussi, à part : rien ne s'y écrit
//! (`io_manager::optical`).
//!
//! Les disques sont lus sans interruption : Io lit ses volumes avant qu'elles
//! soient permises, et un volume FAT tient un verrou pendant ses lectures.
//!
//! Un disque sous un contrôleur en mode RAID (la classe PCI 01:04) n'est pas vu.

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

use abi::pnp::SetupClass;
use hal::disk::{Drive, Failure, Host};
use hal::dma::Dma;
use hal::mmio::Mmio;
use hal::optical::OpticalDrive;
use hal::pci::{self, Function};
use hal::sync::Once;
use io_manager::devices::{Device, State};
use io_manager::pci_device::PciDevice;

use crate::{dma, pnp};

/// La classe PCI d'un contrôleur AHCI : stockage, SATA, AHCI ; et la barre de
/// ses registres.
const AHCI: (u8, u8, u8) = (0x01, 0x06, 0x01);
const AHCI_BAR: u8 = 5;
/// Celle d'un contrôleur NVMe : stockage, mémoire non volatile, NVMe.
const NVME: (u8, u8, u8) = (0x01, 0x08, 0x02);
const NVME_BAR: u8 = 0;

/// Les disques trouvés au démarrage.
static DRIVES: Once<Vec<&'static dyn Drive>> = Once::new();

/// Une milliseconde, en 100 ns.
const MILLISECOND: u64 = 10_000;

/// Ce qu'un pilote demande au noyau.
#[derive(Clone, Copy)]
struct Kernel;

impl Host for Kernel {
    fn memory(&self, order: usize) -> Option<Dma> {
        let block = dma::block(order).ok()?;
        Some(Dma { physical: block.physical, address: block.address, bytes: block.bytes })
    }

    fn now(&self) -> u64 {
        hal::timer::precise_time() / MILLISECOND
    }
}

/// Ce qui est branché aux contrôleurs.
#[derive(Default)]
pub struct Found {
    pub disks: Vec<&'static dyn Drive>,
    pub cd_drives: Vec<Box<dyn OpticalDrive>>,
}

/// Met en route chaque contrôleur ; ce qu'il a trouvé.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois, avant les autres processeurs.
pub fn start() -> Found {
    let mut found = Found::default();
    let (class, subclass, interface) = AHCI;
    pci::each_of_class(class, subclass, interface, |function| {
        let started = start_ahci(function, &mut found);
        list(function, SetupClass::HDC, "SATA AHCI controller", started.is_ok());
        if let Err(reason) = started {
            log::warn!("[boot] storage: AHCI at {function}: {reason}: left alone");
        }
    });
    let (class, subclass, interface) = NVME;
    pci::each_of_class(class, subclass, interface, |function| {
        let started = start_nvme(function);
        list(function, SetupClass::SCSI_ADAPTER, "NVMe controller", started.is_ok());
        match started {
            Ok(disk) => found.disks.push(disk),
            Err(reason) => log::warn!("[boot] storage: NVMe at {function}: {reason}: left alone"),
        }
    });
    DRIVES.call_once(|| found.disks.clone());
    found
}

/// Met un contrôleur dans la liste du matériel.
fn list(function: Function, class: SetupClass, name: &str, works: bool) {
    let state = if works { State::Started } else { State::Failed };
    pnp::add(Device::driven(&PciDevice::read(function), class, name, state));
}

/// La machine va s'éteindre ou redémarrer, tout est écrit : chaque disque finit
/// son travail, et n'en prend plus.
///
/// # IRQL
/// PASSIVE_LEVEL. Attend, quelques secondes au plus par disque.
pub fn shut_down() {
    for drive in DRIVES.get().into_iter().flatten() {
        match drive.shut_down() {
            Ok(()) => log::info!("[power] {drive} stopped"),
            Err(reason) => log::warn!("[power] {drive}: {reason}"),
        }
    }
}

fn start_ahci(function: Function, found: &mut Found) -> Result<(), Failure> {
    let (registers, bytes) = registers(function, AHCI_BAR)?;
    let devices = ahci::bring_up(registers, bytes, function, Kernel)?;
    log::info!("[boot] storage: AHCI at {function}, {} ports in use", devices.len());
    for (port, device) in devices {
        match device {
            Ok(ahci::Device::Disk(disk)) => {
                log::info!("[boot] storage: {disk}: {}, {} sectors", disk.model(), disk.sectors());
                pnp::add(Device::drive("IDE", SetupClass::DISK_DRIVE, disk.model(), &disk.to_string()));
                found.disks.push(Box::leak(Box::new(disk)));
            }
            Ok(ahci::Device::CdDrive(drive)) => {
                log::info!("[boot] storage: {drive}: {}", drive.model());
                pnp::add(Device::drive("IDE", SetupClass::CD_DRIVE, drive.model(), &drive.to_string()));
                found.cd_drives.push(Box::new(drive));
            }
            Err(reason) => log::info!("[boot] storage: AHCI {function} port {port}: {reason}: left alone"),
        }
    }
    Ok(())
}

fn start_nvme(function: Function) -> Result<&'static dyn Drive, Failure> {
    let (registers, bytes) = registers(function, NVME_BAR)?;
    let disk = nvme::Disk::bring_up(registers, bytes, function, Kernel)?;
    log::info!("[boot] storage: {disk}: {}, {} sectors", disk.model(), disk.sectors());
    pnp::add(Device::drive("NVME", SetupClass::DISK_DRIVE, disk.model(), &disk.to_string()));
    Ok(Box::leak(Box::new(disk)))
}

/// Les registres de `function`, dans sa barre `bar`, et leur taille ; la fonction
/// peut ensuite lire et écrire la mémoire.
fn registers(function: Function, bar: u8) -> Result<(Mmio, usize), Failure> {
    let physical = pci::memory_bar(function, bar).ok_or("no registers in memory")?;
    let bytes = pci::memory_bar_bytes(function, bar).ok_or("its BAR has no size")?;
    // SAFETY: the BAR of the controller, which only its driver touches.
    let base = unsafe { mm::io_space::map(physical, bytes) }.map_err(|_| "its registers cannot be mapped")?;
    pci::enable_bus_master(function);
    pci::message::silence(function);
    // SAFETY: just mapped, uncached, for good; this driver alone has them.
    Ok((unsafe { Mmio::new(base as usize, bytes as usize) }, bytes as usize))
}
