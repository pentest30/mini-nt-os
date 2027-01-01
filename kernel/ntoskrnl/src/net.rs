//! Le réseau (M9, `docs/compat/m9-reseau.md`, ADR-035) : au démarrage, la
//! carte 82540EM (`drivers/net/e1000`), si la machine en a une, est mise en
//! route sous la pile TCP/IP (`kernel/net`), et un thread fait avancer la pile
//! ([`serve`]).
//!
//! L'interruption de la carte (`hal::pic`) la fait taire, puis met un DPC dans
//! la file, qui réveille le thread ; le thread lit toutes les trames, rouvre la
//! carte et se rendort. Une pile au repos ne coûte donc rien. Quand et combien
//! de temps il dort, `net::Pace` le dit.
//!
//! Sans interruption, le thread regarde la carte toutes les 10 ms : la carte
//! n'a pas de ligne que Mino sache ouvrir, son interruption d'essai n'arrive
//! pas, ou une autre carte tient la ligne ([`Network::polled`]).
//!
//! Sans carte, la pile est là aussi : les programmes se parlent par la boucle
//! locale. Un téléphone branché peut alors en jouer une ([`plug`]) ; débranché, il
//! la laisse comme une carte sans câble ([`unplug`]).
//!
//! Les sockets des programmes ([`afd::Sockets`]) tiennent la pile sous leur
//! verrou ; `\Device\Afd` et `\Device\Tcp` y mènent ([`register`]).
//!
//! L'adresse de la carte vient du service DHCP de ReactOS (`dhcpcsvc.dll`, dans
//! `svchost`), par `iphlpapi`. Sans ce service, deux features lui donnent celle
//! du réseau de QEMU : `net-qemu-address` au démarrage, pour les programmes d'un
//! scénario ; `test-net` dans `self_test`, qui demande ensuite des échos à la
//! carte elle-même et à la passerelle.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use afd::Sockets;
use e1000::card::{Card, CardError, Interrupts, Link as Connection, Memory, Mmio};
use e1000::card::{RECEIVE_BYTES, REGISTER_BYTES, RINGS_BYTES, SEND_BYTES};
use hal::dma::Dma;
use hal::pic::Service;
use hal::sync::Once;
use hal::timer::precise_time;
use io_manager::device_file::Driver;
use io_manager::pci_device::PciDevice;
use io_manager::request::IoEvent;
use ke::dispatcher::{ke_delay_execution_thread, ke_wait_for_single_object, ProcessorMode, IO_NO_INCREMENT};
use ke::dpc::{ke_insert_queue_dpc, KDpc};
use ke::sched::KePlatform;
use ke::KGuardedMutex;
use net::{Link, MacAddress, Pace, Stack, Step};

use crate::dma::PAGE_SIZE;

/// Au-dessus des programmes ordinaires, qu'un calcul ne retarde pas les
/// trames ; sous le temps réel, où un voisin qui inonde la carte priverait les
/// autres threads du processeur (le balance set manager relève ceux qui
/// attendent trop).
const PRIORITY: u8 = 13;
/// Une milliseconde, en 100 ns.
const MILLISECOND: u64 = 10_000;
/// Le nom de la carte dans le registre et pour `iphlpapi` : un GUID, qui est
/// toujours le même, car Mino n'a qu'une carte.
const ADAPTER: &str = "{4D494E4F-0000-0000-0000-000000000002}";
/// Le nom de sa connexion, celui que `netcfgx` donne à la première.
const CONNECTION: &str = "Network Connection";
/// Le nom de la carte que joue un téléphone.
const USB_MODEL: &str = "USB network adapter";
/// Combien de temps l'interruption d'essai peut mettre à venir.
const FIRST_INTERRUPT_MS: u32 = 100;

/// Le réseau de QEMU (`-netdev user`) : l'adresse qu'il donne à l'invité, et
/// celle de la passerelle, qu'il joue lui-même. VirtualBox (NAT) a les mêmes.
#[cfg(any(feature = "test-net", feature = "net-qemu-address"))]
mod qemu {
    use net::Ipv4Addr;

    pub const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    pub const PREFIX: u8 = 24;
}

/// La pile, ses sockets, et la carte s'il y en a une.
struct Network {
    sockets: Arc<Sockets>,
    interrupts: Option<Interrupts<Mmio>>,
    /// La carte, telle que le registre la nomme.
    device: Option<PciDevice>,
    /// Celle d'un téléphone, sans carte PCI.
    usb: KGuardedMutex<UsbCard>,
    /// Réveille le thread : une interruption, ou une demande à la pile.
    wake: IoEvent,
    /// Aucune interruption ne vient de la carte : l'horloge la fait regarder.
    polled: AtomicBool,
    /// Les interruptions de la carte, et les passages du thread.
    taken: AtomicU32,
    passes: AtomicU32,
}

/// La carte que joue un téléphone.
#[derive(Default)]
struct UsbCard {
    plugged: bool,
    /// La ruche SYSTEM est là ; la carte y est, depuis son premier branchement.
    hive: bool,
    registered: bool,
}

impl UsbCard {
    /// S'il faut l'inscrire maintenant : une fois par démarrage.
    fn is_due(&mut self) -> bool {
        let is_due = self.hive && self.plugged && !self.registered;
        self.registered |= is_due;
        is_due
    }
}

static NETWORK: Once<Network> = Once::new();
/// Le DPC de l'interruption.
static DPC: KDpc = KDpc::new(wake_the_thread, ptr::null_mut());
/// Ce que `hal::pic` appelle pour la ligne de la carte.
static LINE: Service = Service { claim, lost };

/// Dans l'interruption de la ligne : la carte s'est-elle fait entendre ? Elle se
/// tait alors jusqu'à ce que le thread l'ait lue.
fn claim() -> bool {
    let Some(network) = NETWORK.get() else { return false };
    #[cfg(feature = "test-net")]
    if ping::DEAF.load(Ordering::Relaxed) {
        return false;
    }
    if !network.interrupts.as_ref().is_some_and(Interrupts::claim) {
        return false;
    }
    network.taken.fetch_add(1, Ordering::Relaxed);
    queue_the_dpc();
    true
}

/// Dans l'interruption de la ligne, la dernière : une autre carte la tient, et
/// elle est fermée.
fn lost() {
    if let Some(network) = NETWORK.get() {
        network.polled.store(true, Ordering::Release);
        queue_the_dpc();
    }
}

fn queue_the_dpc() {
    // SAFETY: a static DPC, which keeps its address; inserting it twice leaves
    // it once in the queue.
    unsafe { ke_insert_queue_dpc(&DPC, ptr::null_mut(), ptr::null_mut()) };
}

fn wake_the_thread(_dpc: *const KDpc, _context: *mut c_void, _arg1: *mut c_void, _arg2: *mut c_void) {
    wake();
}

/// Réveille le thread du réseau : la pile a de quoi faire.
///
/// # IRQL
/// <= DISPATCH_LEVEL.
pub fn wake() {
    if let Some(network) = NETWORK.get() {
        network.wake.set_with(IO_NO_INCREMENT);
    }
}

/// La carte, telle que la pile s'en sert.
struct CardLink(Card<Mmio>);

impl Link for CardLink {
    fn address(&self) -> MacAddress {
        self.0.address()
    }

    fn ready(&self) -> bool {
        // Sans câble, la carte garde ses trames et son anneau reste plein :
        // celles d'après sont perdues, la boucle locale continue.
        self.0.can_send() || self.0.link().is_none()
    }

    fn speed(&self) -> Option<u64> {
        self.0.link().map(|link| u64::from(link.megabits) * 1_000_000)
    }

    fn send(&mut self, frame: &[u8]) {
        // Refusée seulement par un anneau plein sans câble (`ready`).
        let _ = self.0.send(frame);
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        self.0.receive(buffer)
    }
}

/// Met en route la carte réseau, si la machine en a une, puis la pile et le
/// thread qui la sert. Une carte qui refuse est laissée : la pile est sans carte.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois, avant les autres processeurs.
pub fn start() {
    let card = find_card();
    let (interrupts, line, device) = match &card {
        Some((card, line, device)) => (Some(card.interrupts()), Some(*line), Some(*device)),
        None => (None, None, None),
    };
    let link = card.map(|(card, ..)| Box::new(CardLink(card)) as Box<dyn Link>);
    #[cfg_attr(not(feature = "net-qemu-address"), expect(unused_mut, reason = "the feature gives it an address"))]
    let mut stack = Stack::new(link, seed(), precise_time());
    #[cfg(feature = "net-qemu-address")]
    if interrupts.is_some() {
        stack.set_address(qemu::GUEST, qemu::PREFIX, Some(qemu::GATEWAY)).expect("QEMU's address");
        log::info!("[boot] net: address {} on QEMU's network", qemu::GUEST);
    }
    let network = NETWORK.call_once(|| Network {
        sockets: Sockets::new(stack, seed(), precise_time, wake),
        interrupts,
        device,
        usb: KGuardedMutex::new(UsbCard::default()),
        wake: IoEvent::new(false),
        polled: AtomicBool::new(false),
        taken: AtomicU32::new(0),
        passes: AtomicU32::new(0),
    });
    if let Some(line) = line {
        network.connect(line);
    }
    crate::spawn_kernel_thread(PRIORITY, serve, ptr::null_mut());
}

/// La carte réseau de la machine, en route, sa ligne d'interruption, et ce que
/// le PCI dit d'elle.
fn find_card() -> Option<(Card<Mmio>, Option<u8>, PciDevice)> {
    let adapter = e1000::Adapter::probe()?;
    let f = adapter.function;
    let card = match bring_up(&adapter) {
        Ok(card) => card,
        Err(reason) => {
            log::warn!("[boot] net: {} at {:02x}:{:02x}.{}: {reason}", e1000::MODEL, f.bus, f.device, f.function);
            return None;
        }
    };
    log::info!(
        "[boot] net: {} at {:02x}:{:02x}.{}, address {}",
        e1000::MODEL,
        f.bus,
        f.device,
        f.function,
        Shown(card.address())
    );
    Some((card, adapter.line(), PciDevice::read(f)))
}

/// Inscrit `\Device\Afd` et `\Device\Tcp`, carte ou pas, et la carte dans le
/// registre.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois, quand l'espace de noms et la ruche
/// SYSTEM sont là.
pub fn register() {
    let Some(network) = NETWORK.get() else { return };
    let drivers: [(&str, Arc<dyn Driver>); 2] = [
        (abi::afd::DEVICE_NAME, Arc::new(afd::Afd(network.sockets.clone()))),
        (abi::tdi::TCP_DEVICE_NAME, Arc::new(afd::Tcp { sockets: network.sockets.clone(), card: ADAPTER })),
    ];
    for (name, driver) in drivers {
        let device: ob::ObjectRef = io_manager::Device::with_driver(driver);
        if let Err(status) = ob::namespace().insert(&device, name, None, abi::object::OBJ_PERMANENT) {
            log::error!("[boot] net: {name} not registered: {status}");
        }
    }
    if let Some(device) = &network.device {
        register_card(&device.instance_id(), &device.hardware_ids(), e1000::MODEL);
    }
    let is_due = {
        let mut usb = network.usb.lock();
        usb.hive = true;
        usb.is_due()
    };
    if is_due {
        register_usb_card();
    }
}

/// Inscrit la carte dans le registre : il n'y en a qu'une.
fn register_card(instance: &str, hardware_ids: &[String], model: &str) {
    if let Err(status) = crate::pnp::register_network_adapter(instance, hardware_ids, ADAPTER, model, CONNECTION) {
        log::warn!("[boot] net: the card is not in the registry: {status}");
    }
}

/// Celle des téléphones : la même pour tous, comme une carte sans bus d'XP.
fn register_usb_card() {
    register_card("ROOT\\NET\\0000", &[String::from("ROOT\\NET")], USB_MODEL);
}

/// Si un téléphone peut être la carte de Mino.
///
/// # Errors
/// Il en a déjà une.
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn wants_a_card() -> Result<(), &'static str> {
    let network = NETWORK.get().ok_or("the network has not started")?;
    if network.device.is_some() {
        return Err("a network card, and the computer has its own");
    }
    if network.usb.lock().plugged {
        return Err("a second network card");
    }
    Ok(())
}

/// Donne `link` à la pile, la carte d'un téléphone qu'on vient de brancher. Le
/// service DHCP la voit en 3 s, et demande son adresse.
///
/// # Errors
/// [`wants_a_card`].
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn plug(link: Box<dyn Link>) -> Result<(), &'static str> {
    wants_a_card()?;
    let network = NETWORK.get().ok_or("the network has not started")?;
    let is_due = {
        let mut usb = network.usb.lock();
        if core::mem::replace(&mut usb.plugged, true) {
            return Err("a second network card");
        }
        usb.is_due()
    };
    if is_due {
        register_usb_card();
    }
    network.sockets.with_stack(|stack| stack.plug(link));
    wake();
    Ok(())
}

/// Le téléphone est parti : les connexions sont coupées, l'adresse est perdue. Sa
/// carte reste, sans câble, jusqu'au suivant : le service DHCP n'oublie une carte que
/// s'il la voit ainsi (`docs/compat/m9-telephone.md`).
///
/// # IRQL
/// PASSIVE_LEVEL.
pub fn unplug() {
    let Some(network) = NETWORK.get() else { return };
    network.sockets.with_stack(Stack::unplug);
    network.usb.lock().plugged = false;
    wake();
}

/// Le thread du réseau.
fn serve(_context: *mut c_void) {
    let Some(network) = NETWORK.get() else { return };
    network.try_interrupts();
    let mut told_polled = false;
    let mut link = None;
    network.show_link(&mut link);
    let mut pace = Pace::default();
    loop {
        // Avant le travail : ce qui vient pendant réveille encore le thread.
        network.wake.clear();
        network.passes.fetch_add(1, Ordering::Relaxed);
        let polled = network.polled.load(Ordering::Acquire);
        if let Some(interrupts) = &network.interrupts {
            if polled && !told_polled {
                told_polled = true;
                // Fermée pour de bon : elle ne tient pas une ligne partagée.
                interrupts.close();
                log::warn!("[net] no interrupt from the card: it is looked at every 10 ms");
            }
            if interrupts.link_changed() || polled {
                network.show_link(&mut link);
            }
        }
        let next = network.sockets.poll();
        // Sans carte, il n'y a rien à rouvrir ni à regarder.
        let open = (!polled).then_some(|| network.interrupts.as_ref().is_some_and(Interrupts::open));
        match pace.after(next, precise_time(), open) {
            Step::Again => {}
            Step::Pause(time) => sleep(time),
            Step::Wait(time) => network.wait(time),
        }
    }
}

impl Network {
    /// Relie la carte à sa ligne ; sans ligne, l'horloge la fera regarder.
    fn connect(&self, line: Option<u8>) {
        let refusal = match line {
            None => "the firmware gives it no interrupt line",
            Some(line) => match hal::pic::connect(line, &LINE) {
                Ok(()) => return,
                Err(hal::pic::Refusal::NotForPci) => "its interrupt line is not one of a PCI card",
                Err(hal::pic::Refusal::Taken) => "its interrupt line has a driver already",
            },
        };
        log::warn!("[boot] net: {refusal}");
        self.polled.store(true, Ordering::Release);
    }

    /// Fait interrompre la carte une fois : rien d'autre ne dirait que sa ligne
    /// ne mène pas où le firmware l'a noté.
    fn try_interrupts(&self) {
        let Some(interrupts) = &self.interrupts else { return };
        if self.polled.load(Ordering::Acquire) {
            return;
        }
        interrupts.open();
        interrupts.raise();
        for _ in 0..FIRST_INTERRUPT_MS {
            if self.taken.load(Ordering::Relaxed) != 0 {
                return;
            }
            sleep(MILLISECOND);
        }
        self.polled.store(true, Ordering::Release);
    }

    /// Journalise l'état du lien, s'il n'est plus celui de `shown`.
    fn show_link(&self, shown: &mut Option<Option<Connection>>) {
        let Some(interrupts) = &self.interrupts else { return };
        let link = interrupts.link();
        if shown.replace(link) == Some(link) {
            return;
        }
        match link {
            Some(link) => log::info!(
                "[net] link up: {} Mbit/s, {} duplex",
                link.megabits,
                if link.full_duplex { "full" } else { "half" }
            ),
            None => log::info!("[net] link down"),
        }
    }

    /// Attend d'être réveillé, `time` au plus (100 ns).
    fn wait(&self, time: Option<u64>) {
        // SAFETY: the event lives as long as the network, which is there for
        // good; a kernel thread of Ke, at PASSIVE_LEVEL.
        let _ = unsafe {
            ke_wait_for_single_object::<KePlatform>(
                self.wake.header(),
                ProcessorMode::Kernel,
                false,
                time.map(relative),
            )
        };
    }
}

/// Un délai de Ke : relatif, donc négatif.
fn relative(time: u64) -> i64 {
    -(time.min(i64::MAX as u64) as i64)
}

/// Dort `time` (100 ns), à PASSIVE_LEVEL.
fn sleep(time: u64) {
    // SAFETY: a thread of Ke, at PASSIVE_LEVEL; it waits for nothing but the
    // interval.
    let _ = unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, relative(time)) };
}

/// De quoi ne pas donner deux fois les mêmes nombres : le compteur du
/// processeur, qui dépend du temps que le firmware a pris.
fn seed() -> u64 {
    // SAFETY: RDTSC reads a counter; the kernel already times itself by it.
    unsafe { core::arch::x86_64::_rdtsc() }
}

fn bring_up(adapter: &e1000::Adapter) -> Result<Card<Mmio>, &'static str> {
    let bar = adapter.registers().ok_or("no memory BAR")?;
    if bar + REGISTER_BYTES as u64 > hal::HHDM_SIZE {
        return Err("its registers above 4 GiB");
    }
    adapter.enable();
    // SAFETY: BAR 0 is the card's register block (128 KiB), under 4 GiB and so
    // in the direct map; only this module, once, gives it to its driver.
    let registers = unsafe { Mmio::new((hal::HHDM_OFFSET.load(Ordering::Acquire) + bar) as usize) };
    let memory = Memory { rings: block(RINGS_BYTES)?, receive: block(RECEIVE_BYTES)?, send: block(SEND_BYTES)? };
    Card::bring_up(registers, memory).map_err(|error| match error {
        CardError::Reset => "the card stays in its reset",
        CardError::NoAddress => "the card has no address",
    })
}

/// Au moins `bytes` octets contigus, à la carte pour toujours.
fn block(bytes: usize) -> Result<Dma, &'static str> {
    let order = bytes.div_ceil(PAGE_SIZE).next_power_of_two().trailing_zeros() as usize;
    crate::dma::block(order).map(|block| Dma { physical: block.physical, address: block.address, bytes: block.bytes })
}

/// Une adresse Ethernet, écrite comme d'habitude.
pub struct Shown(pub MacAddress);

impl core::fmt::Display for Shown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

#[cfg(feature = "test-net")]
pub use ping::self_test;

#[cfg(feature = "test-net")]
mod ping {
    use alloc::vec::Vec;

    use super::qemu::{GATEWAY, GUEST, PREFIX};
    use super::*;
    use net::{Ipv4Addr, ECHO_DATA_BYTES};

    /// Plus que les descripteurs de l'un et de l'autre anneau (128 et 64), deux
    /// fois.
    const ECHOES: u16 = 300;
    /// Les échos demandés sans interruption.
    const POLLED_ECHOES: u16 = 10;
    /// L'attente d'une réponse, et celle du lien, en millisecondes.
    const REPLY_MS: usize = 2_000;
    const LINK_MS: usize = 5_000;
    /// Le repos que le test regarde, et ce que le thread peut y faire de
    /// passages : une trame de la passerelle, à la rigueur.
    const REST_MS: u64 = 1_000;
    const REST_PASSES: u32 = 5;

    /// L'interruption de la carte n'est plus la sienne pour personne, comme si
    /// une autre carte tenait la ligne.
    pub(super) static DEAF: AtomicBool = AtomicBool::new(false);

    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage, une fois, les interruptions actives.
    pub fn self_test() {
        match run() {
            Ok(()) => log::info!("[net] PASS"),
            Err(reason) => log::error!("[net] FAIL: {reason}"),
        }
    }

    fn run() -> Result<(), &'static str> {
        let network = NETWORK.get().ok_or("no network")?;
        let interrupts = network.interrupts.as_ref().ok_or("no card")?;
        network.wait_for(LINK_MS, || interrupts.link()).ok_or("the link stays down")?;
        network.echo(Ipv4Addr::LOCALHOST, 0)?;
        network.ask(|stack| stack.set_address(GUEST, PREFIX, Some(GATEWAY))).map_err(|_| "the address is refused")?;
        network.echo(GUEST, 0)?;
        log::info!("[net] ping: 127.0.0.1 and {GUEST} answer by the local loop");
        // La plus longue trame d'abord : 1 514 octets, dans les deux sens.
        let longest = network.echo_of(GATEWAY, ECHOES, ECHO_DATA_BYTES)?;
        log::info!("[net] ping: {GATEWAY} gives back {longest} bytes of data in one frame");

        let (started, taken) = (precise_time(), network.taken.load(Ordering::Relaxed));
        let mut bytes = 0;
        for sequence in 0..ECHOES {
            bytes += network.echo(GATEWAY, sequence)?;
        }
        let elapsed = (precise_time() - started) / MILLISECOND;
        let taken = network.taken.load(Ordering::Relaxed) - taken;
        log::info!("[net] ping: {ECHOES} replies from {GATEWAY}, {bytes} bytes of data");
        log::info!("[net] ping: {elapsed} ms in all, {taken} interrupts");
        if network.polled.load(Ordering::Acquire) {
            return Err("the card is polled: its interrupts do not come");
        }
        // Une interruption par réponse, à celles près qui se suivent de près.
        if taken < u32::from(ECHOES) / 2 {
            return Err("the replies did not come by interrupts");
        }

        sleep(100 * MILLISECOND);
        let passes = network.passes.load(Ordering::Relaxed);
        sleep(REST_MS * MILLISECOND);
        let passes = network.passes.load(Ordering::Relaxed) - passes;
        log::info!("[net] at rest: {passes} passes in {REST_MS} ms");
        if passes > REST_PASSES {
            return Err("the thread does not rest");
        }

        DEAF.store(true, Ordering::Relaxed);
        interrupts.raise();
        let polled = || network.polled.load(Ordering::Acquire).then_some(());
        network.wait_for(REPLY_MS, polled).ok_or("a line that nobody claims stays open")?;
        for sequence in 0..POLLED_ECHOES {
            network.echo(GATEWAY, ECHOES + 1 + sequence)?;
        }
        log::info!("[net] ping: {POLLED_ECHOES} replies with the line closed, the card polled");
        Ok(())
    }

    impl Network {
        /// Demande quelque chose à la pile, que le thread fait ensuite avancer.
        fn ask<T>(&self, request: impl FnOnce(&mut Stack) -> T) -> T {
            let answer = self.sockets.with_stack(request);
            wake();
            answer
        }

        /// Un écho d'une longueur qui change avec `sequence`.
        fn echo(&self, to: Ipv4Addr, sequence: u16) -> Result<usize, &'static str> {
            self.echo_of(to, sequence, usize::from(sequence) * 499 % (ECHO_DATA_BYTES + 1))
        }

        /// Demande à `to` un écho de `length` octets et attend sa réponse, qui
        /// doit rendre les mêmes : `length`. Ne réveille pas le thread pour la
        /// lire : c'est à la carte de le faire.
        fn echo_of(&self, to: Ipv4Addr, sequence: u16, length: usize) -> Result<usize, &'static str> {
            let data: Vec<u8> = (0..length).map(|at| (at ^ usize::from(sequence)) as u8).collect();
            self.ask(|stack| stack.send_echo(to, sequence, &data)).map_err(|_| "the stack refuses an echo request")?;
            let reply = self
                .wait_for(REPLY_MS, || self.sockets.with_stack(Stack::receive_echo))
                .ok_or("no reply to an echo request")?;
            let same = reply.from == to && reply.sequence == sequence && reply.data == data;
            same.then_some(length).ok_or("a reply that is not to the request")
        }

        /// Ce que rend `look`, essayé toutes les millisecondes, `tries` fois.
        fn wait_for<T>(&self, tries: usize, mut look: impl FnMut() -> Option<T>) -> Option<T> {
            (0..tries).find_map(|_| {
                let found = look();
                if found.is_none() {
                    sleep(MILLISECOND);
                }
                found
            })
        }
    }
}
