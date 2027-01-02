//! L'USB (M9, `docs/compat/m9-usb.md`) : au démarrage, chaque contrôleur xHCI
//! (`drivers/usb/xhci`) reçoit la projection de ses registres
//! (`mm::io_space`), son interruption par message (`hal::msi`) et un thread, qui
//! le met en route puis le sert ([`serve`]). Un PC en a souvent deux : celui de
//! son jeu de circuits, et celui de ses prises USB-C.
//!
//! L'interruption met un DPC dans la file, qui réveille le thread ; le thread
//! lit tous les événements et se rendort. Sans interruption (la carte n'en a pas
//! par message, ou la première n'arrive pas), il regarde le contrôleur toutes
//! les 10 ms.
//!
//! Le thread voit aussi ce qu'on branche et débranche. Un clavier ou une souris
//! est mis en service ([`hid`]), un téléphone qui partage son Internet devient la
//! carte réseau ([`network`]), et la clé de Mino reçoit le journal ([`stick`]) ; le
//! reste est nommé dans le journal, puis laissé.
//!
//! Pas encore : les concentrateurs (ce qui y est branché n'est pas vu), les
//! fichiers d'une clé dans une lettre de lecteur, la mise en veille.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::pnp::SetupClass;
use hal::dma::Dma;
use hal::msi::{Handler, Message};
use hal::pci::{self, Function};
use hal::timer::precise_time;
use io_manager::devices::{Device, State};
use io_manager::pci_device::PciDevice;
use io_manager::request::IoEvent;
use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode, IO_NO_INCREMENT};
use ke::dpc::{ke_insert_queue_dpc, KDpc};
use ke::sched::{KePlatform, LOW_REALTIME_PRIORITY};
use xhci::capabilities::Capabilities;
use xhci::controller::{Change, Controller, Interrupts};
use xhci::descriptors::{descriptors, INTERFACE};
use xhci::registers::Mmio;
use xhci::{Failure, System};

use crate::pnp;

mod hid;
mod network;
mod stick;

pub use stick::finish as finish_journal;

/// La classe PCI d'un contrôleur xHCI : bus série, USB, xHCI.
const CLASS: (u8, u8, u8) = (0x0C, 0x03, 0x30);
/// Juste sous le thread d'entrée brute, à qui il donne les touches.
const PRIORITY: u8 = LOW_REALTIME_PRIORITY + 2;
/// Une milliseconde, en 100 ns.
const MILLISECOND: u64 = 10_000;
/// Combien de temps le thread dort entre deux regards, sans interruption.
const POLL_MS: u64 = 10;
/// Combien de temps il dort quand rien ne vient : il vérifie alors que le
/// contrôleur est encore là.
const IDLE_MS: u64 = 60_000;
/// Combien de temps la première interruption peut mettre à venir.
const FIRST_INTERRUPT_MS: u32 = 100;

/// Un contrôleur, ce que son interruption et son thread se partagent.
struct Bus {
    function: Function,
    card: PciDevice,
    registers: Mmio,
    capabilities: Capabilities,
    interrupts: Interrupts<Mmio>,
    dpc: KDpc,
    wake: IoEvent,
    /// Les interruptions venues.
    taken: AtomicU32,
    /// Aucune interruption ne vient : l'horloge le fait regarder.
    polled: AtomicBool,
}

impl Handler for Bus {
    fn interrupt(&self) {
        if self.interrupts.claim() {
            self.taken.fetch_add(1, Ordering::Relaxed);
            let bus = ptr::from_ref(self).cast_mut().cast::<c_void>();
            // SAFETY: the DPC of a `Bus`, leaked by `start`: it keeps its address.
            // Inserting it twice leaves it once in the queue.
            unsafe { ke_insert_queue_dpc(&self.dpc, bus, ptr::null_mut()) };
        }
    }
}

/// Le DPC : réveille le thread du contrôleur `bus`.
fn wake(_dpc: *const KDpc, _context: *mut c_void, bus: *mut c_void, _arg2: *mut c_void) {
    // SAFETY: `interrupt` gave it, a `Bus` that `start` leaked.
    unsafe { &*bus.cast::<Bus>() }.wake.set_with(IO_NO_INCREMENT);
}

impl core::fmt::Display for Bus {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.function.fmt(f)
    }
}

/// Trouve les contrôleurs et donne à chacun son thread.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois, avant les autres processeurs.
pub fn start() {
    let (class, subclass, interface) = CLASS;
    pci::each_of_class(class, subclass, interface, |function| {
        let connected = connect(function);
        let state = if connected.is_ok() { State::Started } else { State::Failed };
        pnp::add(Device::driven(&PciDevice::read(function), SetupClass::USB, "USB controller (xHCI)", state));
        if let Err(reason) = connected {
            log::warn!("[boot] usb: xHCI at {function}: {reason}");
        }
    });
}

/// Projette les registres du contrôleur `function`, branche son interruption et
/// lance son thread.
fn connect(function: Function) -> Result<(), Failure> {
    let physical = pci::memory_bar(function, 0).ok_or("no registers in memory")?;
    let bytes = pci::memory_bar_bytes(function, 0).ok_or("its BAR has no size")?;
    // SAFETY: the BAR of the controller, which only its driver touches.
    let base = unsafe { mm::io_space::map(physical, bytes) }.map_err(|_| "its registers cannot be mapped")?;
    pci::enable_bus_master(function);
    // SAFETY: just mapped, uncached, for good; this driver alone has them.
    let registers = unsafe { Mmio::new(base as usize, bytes as usize) };
    let capabilities = Capabilities::read(&registers, bytes as usize)?;
    let bus: &'static Bus = Box::leak(Box::new(Bus {
        function,
        card: PciDevice::read(function),
        registers,
        interrupts: Interrupts::new(registers, &capabilities),
        capabilities,
        dpc: KDpc::new(wake, ptr::null_mut()),
        wake: IoEvent::new(false),
        taken: AtomicU32::new(0),
        polled: AtomicBool::new(false),
    }));
    let form = hal::msi::connect(bus).and_then(|message| enable_messages(function, message));
    bus.polled.store(form.is_none(), Ordering::Release);
    log::info!(
        "[boot] usb: xHCI at {bus}, {} KiB of registers at {physical:#x}, {} interrupts",
        bytes / 1024,
        form.unwrap_or("no")
    );
    crate::spawn_kernel_thread(PRIORITY, serve, ptr::from_ref(bus).cast_mut().cast());
    Ok(())
}

/// Fait interrompre la carte par `message` ; la forme prise.
fn enable_messages(function: Function, message: Message) -> Option<&'static str> {
    pci::message::enable(function, message, |physical, bytes| {
        // SAFETY: the message table of the controller, which its driver leaves
        // alone.
        let table = unsafe { mm::io_space::map(physical, bytes as u64) }.ok()?;
        Some(table.cast())
    })
}

/// Le thread d'un contrôleur.
fn serve(bus: *mut c_void) {
    // SAFETY: `connect` gave it, a `Bus` leaked for good.
    let bus: &'static Bus = unsafe { &*bus.cast::<Bus>() };
    if let Err(reason) = run(bus) {
        log::warn!("[usb] {bus}: {reason}: left alone");
    }
}

/// Met le contrôleur en route et le sert, jusqu'à ce qu'il s'arrête.
fn run(bus: &'static Bus) -> Result<(), Failure> {
    let kernel = Kernel { bus, inputs: hid::Inputs::default(), phone: None, stick: None, listed: Vec::new() };
    let mut controller = Controller::bring_up(bus.registers, bus.capabilities.clone(), kernel)?;
    controller.no_op()?;
    bus.expect_an_interrupt();
    let version = bus.capabilities.version;
    log::info!(
        "[usb] {bus}: xHCI {:x}.{:x} runs, {} ports, {} slots, {}",
        version >> 8,
        version >> 4 & 0xF,
        bus.capabilities.ports,
        bus.capabilities.slots,
        if bus.polled.load(Ordering::Relaxed) { "looked at every 10 ms" } else { "its interrupts come" }
    );
    while controller.works() {
        while let Some((port, change)) = controller.next_change() {
            match change {
                Change::Plugged(slot) => plugged(bus, &mut controller, port, slot),
                Change::Unplugged(slot) => {
                    controller.system().forget(slot);
                    controller.system().unlist(port);
                    log::info!("[usb] {bus}: port {port}: unplugged");
                }
                Change::Refused(reason) => log::warn!("[usb] {bus}: port {port}: {reason}: left alone"),
            }
        }
        if let Some((slot, endpoint)) = controller.mend() {
            let system = controller.system();
            if system.phone.as_ref().is_some_and(|phone| phone.is(slot, Some(endpoint))) {
                system.phone = None;
            } else {
                system.inputs.forget_endpoint(slot, endpoint & 0xF);
            }
            log::warn!("[usb] {bus}: slot {slot}: endpoint {endpoint:#04x} gives only errors: left alone");
        }
        let Some(mut stick) = controller.system().stick.take() else {
            controller.watch(IDLE_MS);
            continue;
        };
        controller.watch(stick::PASS_MS);
        match stick.pass(&mut controller) {
            Ok(()) => controller.system().stick = Some(stick),
            // Partie, elle est oubliée avec son port.
            Err(reason) => log::warn!("[journal] the stick takes nothing more: {reason}"),
        }
    }
    controller.system().inputs.forget_all();
    controller.system().phone = None;
    controller.system().stick = None;
    for (_, id) in core::mem::take(&mut controller.system().listed) {
        pnp::remove(&id);
    }
    Err("it stopped")
}

/// Un périphérique est branché dans `port` : il est mis en service si Mino sait
/// s'en servir, sinon il rend sa place dans le contrôleur.
fn plugged(bus: &'static Bus, controller: &mut Controller<Mmio, Kernel>, port: u8, slot: u8) {
    let Some((id, speed)) = controller.device(slot).map(|device| (device.descriptor, device.speed)) else { return };
    let inputs = hid::start(controller, slot);
    let (is_input, started) = match inputs {
        Ok(names) if names.is_empty() => (false, start_other(bus, controller, port, slot)),
        inputs => (true, inputs.map(|names| names.into_iter().map(String::from).collect::<Vec<_>>())),
    };
    let what = match &started {
        Ok(names) if names.is_empty() => format!("no driver for it ({})", interfaces(controller, slot)),
        Ok(names) => names.join(", "),
        Err(reason) => format!("{reason}: left alone"),
    };
    log::info!("[usb] {bus}: port {port}: {:04x}:{:04x}, {}: {what}", id.vendor, id.product, speed.name());
    let listed = Device::usb((id.vendor, id.product), &bus.card, port);
    match &started {
        Ok(names) if is_input => {
            for (role, name) in names.iter().enumerate() {
                let class = if name == "keyboard" { SetupClass::KEYBOARD } else { SetupClass::MOUSE };
                controller.system().list(port, listed.driven(role, class, &format!("USB {name}")));
            }
        }
        // `start_other` les a mis dans la liste.
        Ok(names) if !names.is_empty() => {}
        _ => {
            let class = first_class(controller, slot);
            controller.system().list(port, listed.unknown(class));
        }
    }
    if !started.is_ok_and(|names| !names.is_empty()) {
        controller.system().forget(slot);
        controller.release(slot);
    }
}

/// Met en service le périphérique de `slot` qui n'est ni un clavier ni une souris, s'il
/// est un téléphone (que `crate::net` met dans la liste du matériel) ou une clé ; ce
/// qu'il est.
fn start_other(
    bus: &'static Bus,
    controller: &mut Controller<Mmio, Kernel>,
    port: u8,
    slot: u8,
) -> Result<Vec<String>, Failure> {
    if let Some(card) = network::start(bus, controller, slot)? {
        return Ok(alloc::vec![card]);
    }
    let Some((what, stick)) = stick::start(controller, slot)? else { return Ok(Vec::new()) };
    let ids = controller.device(slot).map_or((0, 0), |device| (device.descriptor.vendor, device.descriptor.product));
    let listed = Device::usb(ids, &bus.card, port).driven(0, SetupClass::DISK_DRIVE, &format!("USB {what}"));
    let system = controller.system();
    system.list(port, listed);
    if stick.is_some() {
        system.stick = stick;
    }
    Ok(alloc::vec![what])
}

/// La classe de la première interface du périphérique de `slot`.
fn first_class(controller: &Controller<Mmio, Kernel>, slot: u8) -> Option<u8> {
    let configuration = &controller.device(slot)?.configuration;
    descriptors(configuration).find_map(|(kind, body)| (kind == INTERFACE).then(|| body.get(5).copied())?)
}

/// Ce que le périphérique de `slot` dit jouer, pour savoir quel pilote lui manque :
/// la classe, la sous-classe et le protocole de chaque interface, en hexadécimal.
fn interfaces(controller: &Controller<Mmio, Kernel>, slot: u8) -> String {
    let configuration = controller.device(slot).map_or(&[][..], |device| &device.configuration);
    let kinds = descriptors(configuration).filter_map(|(kind, body)| match (kind, body) {
        (INTERFACE, &[_, _, _, 0, _, class, subclass, protocol, ..]) => {
            Some(format!("{class:02x}/{subclass:02x}/{protocol:02x}"))
        }
        _ => None,
    });
    kinds.collect::<Vec<_>>().join(", ")
}

impl Bus {
    /// La commande d'essai a dû interrompre : sinon, l'horloge fera regarder le
    /// contrôleur.
    fn expect_an_interrupt(&self) {
        for _ in 0..FIRST_INTERRUPT_MS {
            if self.taken.load(Ordering::Relaxed) != 0 || self.polled.load(Ordering::Relaxed) {
                return;
            }
            self.wait(1);
        }
        log::warn!("[usb] {self}: no interrupt from the controller");
        self.polled.store(true, Ordering::Release);
    }

    /// Attend d'être réveillé, `milliseconds` au plus.
    fn wait(&self, milliseconds: u64) {
        let timeout = -((milliseconds.max(1) * MILLISECOND) as i64);
        // SAFETY: an event of `self`, which lives for good; this kernel thread
        // waits at PASSIVE_LEVEL.
        let _ = unsafe {
            ke_wait_for_single_object::<KePlatform>(self.wake.header(), ProcessorMode::Kernel, false, Some(timeout))
        };
        // Avant que l'appelant ne lise les événements : ce qui vient pendant
        // réveille encore le thread.
        self.wake.clear();
    }
}

/// Ce que le noyau donne au pilote, et ce qu'il fait des rapports et des données.
struct Kernel {
    bus: &'static Bus,
    inputs: hid::Inputs,
    phone: Option<network::Phone>,
    /// La clé qui reçoit le journal.
    stick: Option<stick::Stick>,
    /// Ce qui est branché, dans la liste du matériel : son port et son instance.
    listed: Vec<(u8, String)>,
}

impl Kernel {
    /// Met `device`, branché dans `port`, dans la liste du matériel.
    fn list(&mut self, port: u8, device: Device) {
        self.listed.push((port, device.id.clone()));
        pnp::add(device);
    }

    /// Ce qui était branché dans `port` quitte la liste du matériel.
    fn unlist(&mut self, port: u8) {
        for (_, id) in self.listed.extract_if(.., |(at, _)| *at == port) {
            pnp::remove(&id);
        }
    }

    /// Le périphérique de `slot` est parti.
    fn forget(&mut self, slot: u8) {
        self.inputs.forget_device(slot);
        if self.phone.as_ref().is_some_and(|phone| phone.is(slot, None)) {
            self.phone = None;
        }
        if self.stick.as_ref().is_some_and(|stick| stick.is(slot)) {
            self.stick = None;
        }
    }
}

impl System for Kernel {
    fn memory(&mut self, order: usize) -> Option<Dma> {
        let block = crate::dma::block(order).ok()?;
        Some(Dma { physical: block.physical, address: block.address, bytes: block.bytes })
    }

    fn now(&self) -> u64 {
        precise_time() / MILLISECOND
    }

    fn wait(&mut self, milliseconds: u64) {
        let polled = self.bus.polled.load(Ordering::Relaxed);
        let mut most = if polled { milliseconds.min(POLL_MS) } else { milliseconds };
        if let Some(due) = self.inputs.next_repeat() {
            most = most.min(due.saturating_sub(self.now()));
        }
        self.bus.wait(most);
        self.inputs.repeat(self.now());
    }

    fn report(&mut self, slot: u8, endpoint: u8, report: &[u8]) {
        self.inputs.report(slot, endpoint, report, self.now());
    }

    fn received(&mut self, slot: u8, transfer: &[u8]) {
        if let Some(phone) = &self.phone {
            phone.received(slot, transfer);
        }
    }

    fn supply(&mut self, slot: u8, transfer: &mut [u8]) -> Option<usize> {
        self.phone.as_ref()?.supply(slot, transfer)
    }
}
