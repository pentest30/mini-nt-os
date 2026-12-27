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
//! Pas encore : les périphériques branchés.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hal::dma::Dma;
use hal::msi::{Handler, Message};
use hal::pci::{self, Function};
use hal::timer::precise_time;
use io_manager::request::IoEvent;
use ke::dispatcher::{ke_wait_for_single_object, ProcessorMode, IO_NO_INCREMENT};
use ke::dpc::{ke_insert_queue_dpc, KDpc};
use ke::sched::{KePlatform, LOW_REALTIME_PRIORITY};
use xhci::capabilities::Capabilities;
use xhci::controller::{Controller, Interrupts};
use xhci::registers::Mmio;
use xhci::{Failure, System};

/// La classe PCI d'un contrôleur xHCI : bus série, USB, xHCI.
const CLASS: (u8, u8, u8) = (0x0C, 0x03, 0x30);
/// Juste sous le thread d'entrée brute, à qui il donnera les touches.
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
/// Le temps qu'un port met à voir ce qui y est branché, une fois sous tension
/// (USB 2.0, 7.1.7.3 : 100 ms de connexion stable).
const CONNECT_MS: u64 = 100;

/// Un contrôleur, ce que son interruption et son thread se partagent.
struct Bus {
    function: Function,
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
        write!(f, "{}", Place(self.function))
    }
}

/// Une fonction PCI, comme on l'écrit.
struct Place(Function);

impl core::fmt::Display for Place {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:02x}:{:02x}.{}", self.0.bus, self.0.device, self.0.function)
    }
}

/// Trouve les contrôleurs et donne à chacun son thread.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois, avant les autres processeurs.
pub fn start() {
    let (class, subclass, interface) = CLASS;
    pci::each_of_class(class, subclass, interface, |function| {
        if let Err(reason) = connect(function) {
            log::warn!("[boot] usb: xHCI at {}: {reason}", Place(function));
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
    let mut controller = Controller::bring_up(bus.registers, bus.capabilities.clone(), Kernel(bus))?;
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
    controller.pause(CONNECT_MS);
    for port in 1..=bus.capabilities.ports {
        let state = controller.port(port);
        if state.connected() {
            log::info!("[usb] {bus}: port {port}: a device, {}", state.speed().map_or("speed unknown", |s| s.name()));
        }
    }
    while controller.works() {
        controller.pause(IDLE_MS);
    }
    Err("it stopped")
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

/// Ce que le noyau donne au pilote.
struct Kernel(&'static Bus);

impl System for Kernel {
    fn memory(&mut self, order: usize) -> Option<Dma> {
        let block = crate::dma::block(order).ok()?;
        Some(Dma { physical: block.physical, address: block.address, bytes: block.bytes })
    }

    fn now(&self) -> u64 {
        precise_time() / MILLISECOND
    }

    fn wait(&mut self, milliseconds: u64) {
        let polled = self.0.polled.load(Ordering::Relaxed);
        self.0.wait(if polled { milliseconds.min(POLL_MS) } else { milliseconds });
    }
}
