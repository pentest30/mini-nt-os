//! Les disques d'une machine réelle (M9, `docs/compat/m9-disques.md`) : chaque
//! contrôleur AHCI (`drivers/storage/ahci`) reçoit la projection de ses
//! registres et sa mémoire, et ses disques vont à Io, qui dit seul où Mino peut
//! écrire (`io_manager::hard_disk`, ADR-036).
//!
//! Les disques sont lus sans interruption : Io lit ses volumes avant qu'elles
//! soient permises, et un volume FAT tient un verrou pendant ses lectures.
//!
//! Un disque sous un contrôleur en mode RAID (la classe PCI 01:04) n'est pas vu.

use alloc::boxed::Box;
use alloc::vec::Vec;

use hal::disk::{Drive, Failure, Host};
use hal::dma::Dma;
use hal::mmio::Mmio;
use hal::pci::{self, Function};

use crate::dma;

/// La classe PCI d'un contrôleur AHCI : stockage, SATA, AHCI ; et la barre de
/// ses registres.
const AHCI: (u8, u8, u8) = (0x01, 0x06, 0x01);
const AHCI_BAR: u8 = 5;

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

/// Met en route chaque contrôleur ; les disques trouvés.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois, avant les autres processeurs.
pub fn start() -> Vec<&'static dyn Drive> {
    let mut drives = Vec::new();
    let (class, subclass, interface) = AHCI;
    pci::each_of_class(class, subclass, interface, |function| {
        if let Err(reason) = start_ahci(function, &mut drives) {
            log::warn!("[boot] storage: AHCI at {function}: {reason}: left alone");
        }
    });
    drives
}

fn start_ahci(function: Function, drives: &mut Vec<&'static dyn Drive>) -> Result<(), Failure> {
    let (registers, bytes) = registers(function, AHCI_BAR)?;
    let found = ahci::bring_up(registers, bytes, function, Kernel)?;
    log::info!("[boot] storage: AHCI at {function}, {} ports in use", found.len());
    for (port, disk) in found {
        match disk {
            Ok(disk) => {
                log::info!("[boot] storage: {disk}: {}, {} sectors", disk.model(), disk.sectors());
                drives.push(Box::leak(Box::new(disk)));
            }
            Err(reason) => log::info!("[boot] storage: AHCI {function} port {port}: {reason}: left alone"),
        }
    }
    Ok(())
}

/// Les registres de `function`, dans sa barre `bar`, et leur taille ; la fonction
/// peut ensuite lire et écrire la mémoire.
fn registers(function: Function, bar: u8) -> Result<(Mmio, usize), Failure> {
    let physical = pci::memory_bar(function, bar).ok_or("no registers in memory")?;
    let bytes = pci::memory_bar_bytes(function, bar).ok_or("its BAR has no size")?;
    // SAFETY: the BAR of the controller, which only its driver touches.
    let base = unsafe { mm::io_space::map(physical, bytes) }.map_err(|_| "its registers cannot be mapped")?;
    pci::enable_bus_master(function);
    // SAFETY: just mapped, uncached, for good; this driver alone has them.
    Ok((unsafe { Mmio::new(base as usize, bytes as usize) }, bytes as usize))
}
