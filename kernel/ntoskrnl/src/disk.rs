//! Le DMA des disques ATA au démarrage : le bus master du contrôleur IDE
//! (`hal::ata::Controller`), s'il y en a un, va à chaque canal avec sa mémoire,
//! une page pour la table des descripteurs et 128 Kio pour les secteurs d'une
//! commande. `hal` n'alloue rien : c'est ici que Mm les donne. Un canal qui n'a
//! pas de bus master, ou pas de mémoire, garde ses disques en PIO.

use alloc::string::{String, ToString};

use abi::pnp::SetupClass;
use hal::ata::{identified_model, AtaDrive, BusMaster, Channel, Controller, DmaBlock, MAX_SECTORS, PRIMARY, SECONDARY};
use io_manager::devices::{Device, State};
use io_manager::pci_device::PciDevice;

use crate::{dma, pnp};

/// L'ordre du bloc des secteurs (32 pages, 128 Kio).
const BUFFER_ORDER: usize = 5;
const _: () = assert!(4096 << BUFFER_ORDER == MAX_SECTORS * 512);

/// Donne aux deux canaux leur bus master, avant l'identification des disques
/// par Io : c'est elle qui choisit entre DMA et PIO.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, au démarrage, avant les autres processeurs
/// (`hal::pci`).
pub fn start() {
    let Some(controller) = Controller::find() else {
        return log::info!("[boot] Io: no bus master IDE controller, the ATA disks by PIO");
    };
    let f = controller.function;
    pnp::add(Device::driven(&PciDevice::read(f), SetupClass::HDC, "IDE controller", State::Started));
    for (channel, name) in [(PRIMARY, "primary"), (SECONDARY, "secondary")] {
        let place = format_args!("{name} channel of the IDE controller {:02x}:{:02x}.{}", f.bus, f.device, f.function);
        match attach(&controller, channel) {
            Ok(port) => log::info!("[boot] Io: bus master at port {port:#06x}, {place}"),
            Err(reason) => log::warn!("[boot] Io: no bus master for the {place}: {reason}"),
        }
    }
}

/// Met les disques et les lecteurs de CD des deux canaux dans la liste du matériel.
///
/// # IRQL
/// PASSIVE_LEVEL, une fois, au démarrage.
pub fn list() {
    for (channel, slave) in [(PRIMARY, false), (PRIMARY, true), (SECONDARY, false), (SECONDARY, true)] {
        let drive = AtaDrive::new(channel, slave);
        let (class, words) = match (drive.identity(), drive.packet_identity()) {
            (Ok(words), _) => (SetupClass::DISK_DRIVE, words),
            (_, Ok(words)) => (SetupClass::CD_DRIVE, words),
            _ => continue,
        };
        let model = identified_model(&words);
        let model = String::from_utf8_lossy(&model);
        pnp::add(Device::drive("IDE", class, model.trim(), &drive.to_string()));
    }
}

/// Le bus master de `channel` et sa mémoire ; rend son premier port.
fn attach(controller: &Controller, channel: Channel) -> Result<u16, &'static str> {
    let port = controller.bus_master(channel).ok_or("the channel is in native mode")?;
    let block = |order| {
        dma::block(order).map(|block| DmaBlock { physical: block.physical, address: block.address, bytes: block.bytes })
    };
    let (table, buffer) = (block(0)?, block(BUFFER_ORDER)?);
    // SAFETY: the port of this channel's half of the controller (its BAR 4);
    // two blocks just taken from Mm, which nothing else uses.
    let master = unsafe { BusMaster::new(port, table, buffer) }.ok_or("its memory does not suit the controller")?;
    channel.attach(master);
    Ok(port)
}
