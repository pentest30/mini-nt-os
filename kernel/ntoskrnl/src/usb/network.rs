//! Le téléphone qui partage son Internet (`docs/compat/m9-telephone.md`) : branché, il
//! joue une carte réseau, qui devient celle de Mino ([`start`]). `usbnet` sait son
//! protocole ; `crate::net` lui donne la pile.
//!
//! Les trames passent d'un thread à l'autre par deux files ([`Cable`]) : celui du
//! réseau y met les siennes et réveille celui du contrôleur, qui les envoie dès qu'un
//! tampon est libre ; et l'inverse. Aucun n'attend l'autre.
//!
//! Une seule carte à la fois : une carte PCI passe avant, le premier téléphone avant
//! le suivant.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use hal::sync::KSpinLock;
use hal::timer::precise_time;
use ke::dispatcher::IO_NO_INCREMENT;
use net::{Link, MacAddress};
use usbnet::frames::Frames;
use usbnet::{rndis, Control, Function};
use xhci::controller::{Controller, Speed, RECEIVE_BYTES, REFUSED, SEND_BYTES};
use xhci::descriptors::{descriptors, Bulk, InterruptIn};
use xhci::registers::Mmio;
use xhci::Failure;

use super::{Bus, Kernel, MILLISECOND};

/// Les trames qui attendent, au plus : vers le téléphone, et de lui.
const TO_PHONE: usize = 64;
const FROM_PHONE: usize = 256;
/// Le plus long avis d'une interface de communication (l'annonce d'une vitesse).
const NOTICE_BYTES: usize = 16;

const _: () = assert!(rndis::MAXIMUM_TRANSFER <= SEND_BYTES);

/// Ce que le thread du contrôleur et celui du réseau se partagent.
struct Cable {
    bus: &'static Bus,
    address: MacAddress,
    /// En bits par seconde.
    speed: u64,
    plugged: AtomicBool,
    to_phone: KSpinLock<Frames>,
    from_phone: KSpinLock<Frames>,
}

/// L'heure, en millisecondes.
fn now() -> u64 {
    precise_time() / MILLISECOND
}

/// La carte, telle que la pile s'en sert.
struct CableLink(Arc<Cable>);

impl Link for CableLink {
    fn address(&self) -> MacAddress {
        self.0.address
    }

    fn ready(&self) -> bool {
        !self.0.plugged.load(Ordering::Relaxed) || self.0.to_phone.lock().is_open(now())
    }

    fn speed(&self) -> Option<u64> {
        self.0.plugged.load(Ordering::Relaxed).then_some(self.0.speed)
    }

    fn send(&mut self, frame: &[u8]) {
        if !self.0.plugged.load(Ordering::Relaxed) {
            return;
        }
        let frame = Vec::from(frame);
        // Refusée, la trame n'est libérée qu'une fois le verrou rendu.
        let refused = self.0.to_phone.lock().push(frame, now());
        if refused.is_ok() {
            self.0.bus.wake.set_with(IO_NO_INCREMENT);
        }
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let frame = self.0.from_phone.lock().pop(now())?;
        buffer[..frame.len()].copy_from_slice(&frame);
        Some(frame.len())
    }
}

/// Le téléphone d'un contrôleur.
pub struct Phone {
    slot: u8,
    /// Les adresses des deux points de terminaison de ses données, et la taille des
    /// paquets qu'il prend.
    ends: [u8; 2],
    packet: u16,
    cable: Arc<Cable>,
}

impl Phone {
    /// Ce téléphone a donné `transfer`.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, comme tout ce type : le thread du contrôleur.
    pub fn received(&self, slot: u8, transfer: &[u8]) {
        if slot != self.slot {
            return;
        }
        rndis::unwrap(transfer, |frame| {
            let frame = Vec::from(frame);
            // Sans place, elle est perdue : TCP la redemandera.
            let _refused = self.cable.from_phone.lock().push(frame, now());
        });
        crate::net::wake();
    }

    /// La prochaine trame pour lui, écrite dans `transfer` : sa longueur.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL.
    pub fn supply(&self, slot: u8, transfer: &mut [u8]) -> Option<usize> {
        if slot != self.slot {
            return None;
        }
        let frame = self.cable.to_phone.lock().pop(now())?;
        Some(rndis::wrap(&frame, self.packet, transfer))
    }

    /// Si c'est lui qui part, ou ses données qui ne passent plus.
    ///
    /// # IRQL
    /// Tout IRQL.
    pub fn is(&self, slot: u8, end: Option<u8>) -> bool {
        slot == self.slot && end.is_none_or(|end| self.ends.contains(&end))
    }
}

impl Drop for Phone {
    /// Le câble est débranché : la pile perd son adresse.
    fn drop(&mut self) {
        self.cable.plugged.store(false, Ordering::Relaxed);
        crate::net::unplug();
    }
}

/// Les demandes au téléphone de `slot`.
struct Requests<'a> {
    controller: &'a mut Controller<Mmio, Kernel>,
    slot: u8,
}

impl Control for Requests<'_> {
    fn ask(&mut self, setup: [u8; 6], length: usize) -> Result<Vec<u8>, Failure> {
        match self.controller.request(self.slot, setup, length) {
            Err(REFUSED) => Ok(Vec::new()),
            answer => answer,
        }
    }

    fn tell(&mut self, setup: [u8; 6], data: &[u8]) -> Result<(), Failure> {
        self.controller.send_request(self.slot, setup, data)
    }

    fn pause(&mut self, milliseconds: u64) {
        self.controller.pause(milliseconds);
    }
}

/// La vitesse d'un port, en bits par seconde.
fn bits(speed: Speed) -> u64 {
    match speed {
        Speed::Low => 1_500_000,
        Speed::Full => 12_000_000,
        Speed::High => 480_000_000,
        Speed::Super => 5_000_000_000,
        Speed::SuperPlus => 10_000_000_000,
    }
}

/// Met en service le périphérique de `slot`, s'il joue une carte réseau : ce qu'il
/// est, pour le journal ; `None` s'il n'en joue pas.
///
/// # Errors
/// Il refuse, ne répond pas, ou Mino a déjà sa carte.
///
/// # IRQL
/// PASSIVE_LEVEL. Attend.
pub fn start(
    bus: &'static Bus,
    controller: &mut Controller<Mmio, Kernel>,
    slot: u8,
) -> Result<Option<String>, Failure> {
    let Some(device) = controller.device(slot) else { return Ok(None) };
    let speed = bits(device.speed);
    let Some(function) = Function::find(descriptors(&device.configuration)) else { return Ok(None) };
    crate::net::wants_a_card()?;
    let notices =
        function.notices.map(|end| InterruptIn { number: end.number, packet: end.packet, interval: end.interval });
    let bulk = [function.input, function.output].map(|end| Bulk { number: end.number, packet: end.packet, burst: 0 });
    controller.configure(slot, notices.as_slice(), Some(bulk))?;
    if let Some(notices) = notices {
        // Ses avis ne servent pas, mais il peut attendre qu'on les prenne.
        let _ = controller.listen(slot, notices.number, NOTICE_BYTES);
    }
    let card = rndis::start(&function, &mut Requests { controller, slot }, RECEIVE_BYTES)?;
    let cable = Arc::new(Cable {
        bus,
        address: card.address,
        speed,
        plugged: AtomicBool::new(true),
        to_phone: KSpinLock::new(Frames::new(TO_PHONE)),
        from_phone: KSpinLock::new(Frames::new(FROM_PHONE)),
    });
    crate::net::plug(Box::new(CableLink(cable.clone())))?;
    let ends = [function.input.number | 0x80, function.output.number];
    controller.system().phone = Some(Phone { slot, ends, packet: function.output.packet, cable });
    controller.open(slot)?;
    Ok(Some(format!("network card (RNDIS), address {}", crate::net::Shown(card.address))))
}
