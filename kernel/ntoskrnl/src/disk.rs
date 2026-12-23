//! Le DMA des disques ATA au démarrage : le bus master du contrôleur IDE
//! (`hal::ata::Controller`), s'il y en a un, va à chaque canal avec sa mémoire,
//! une page pour la table des descripteurs et 128 Kio pour les secteurs d'une
//! commande. `hal` n'alloue rien : c'est ici que Mm les donne. Un canal qui n'a
//! pas de bus master, ou pas de mémoire, garde ses disques en PIO.

use hal::ata::{BusMaster, Channel, Controller, DmaBlock, MAX_SECTORS, PRIMARY, SECONDARY};

use crate::dma;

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
    for (channel, name) in [(PRIMARY, "primary"), (SECONDARY, "secondary")] {
        let place = format_args!("{name} channel of the IDE controller {:02x}:{:02x}.{}", f.bus, f.device, f.function);
        match attach(&controller, channel) {
            Ok(port) => log::info!("[boot] Io: bus master at port {port:#06x}, {place}"),
            Err(reason) => log::warn!("[boot] Io: no bus master for the {place}: {reason}"),
        }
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
