//! Le réseau au démarrage (M9, `docs/compat/m9-reseau.md`, ADR-035) : la carte
//! 82540EM (`drivers/net/e1000`), trouvée et journalisée, sans être mise en
//! route tant que rien ne s'en sert.
//!
//! La feature `test-net` ajoute `self_test` : la carte mise en route demande
//! l'adresse Ethernet de la passerelle de QEMU par ARP, assez de fois pour
//! faire le tour de ses deux anneaux.
//!
//! Pas encore : la pile TCP/IP et les interruptions de la carte.

/// Trouve la carte ; rien sans elle.
///
/// # IRQL
/// PASSIVE_LEVEL, au démarrage, une fois.
pub fn start() {
    let Some(adapter) = e1000::Adapter::probe() else { return };
    let f = adapter.function;
    log::info!("[boot] net: {} at {:02x}:{:02x}.{}", e1000::MODEL, f.bus, f.device, f.function);
}

#[cfg(feature = "test-net")]
pub use exchange::self_test;

#[cfg(feature = "test-net")]
mod exchange {
    use core::sync::atomic::Ordering;

    use e1000::card::{Card, Link, MacAddress, Memory, Mmio, MAXIMUM_FRAME, RECEIVE_BYTES, REGISTER_BYTES};
    use e1000::card::{RINGS_BYTES, SEND_BYTES};
    use hal::dma::Dma;
    use ke::dispatcher::{ke_delay_execution_thread, ProcessorMode};
    use ke::sched::KePlatform;

    use crate::dma::PAGE_SIZE;

    /// Les adresses du réseau de QEMU (`-netdev user`) : celle qu'il donne à
    /// l'invité, et celle de la passerelle, qu'il joue lui-même.
    const GUEST: [u8; 4] = [10, 0, 2, 15];
    const GATEWAY: [u8; 4] = [10, 0, 2, 2];
    /// Plus que les descripteurs de l'un et de l'autre anneau (128 et 64), deux
    /// fois.
    const EXCHANGES: usize = 300;
    /// Une demande sans réponse est refaite, trois fois en tout.
    const ATTEMPTS: usize = 3;
    /// Une milliseconde, en 100 ns, relative.
    const MILLISECOND: i64 = -10_000;
    /// L'attente d'une réponse, et celle du lien, en millisecondes.
    const REPLY_MS: usize = 1_000;
    const LINK_MS: usize = 5_000;

    /// Une trame ARP sur Ethernet et IPv4 (RFC 826), en-tête compris.
    const ARP_BYTES: usize = 42;
    /// Ethertype ARP, matériel Ethernet, protocole IPv4, adresses de 6 et 4
    /// octets ; suit l'opération.
    const ARP_HEADER: [u8; 8] = [0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 6, 4];
    const REQUEST: [u8; 2] = [0, 1];
    const REPLY: [u8; 2] = [0, 2];

    /// # IRQL
    /// PASSIVE_LEVEL, au démarrage, une fois : la mémoire de la carte n'est
    /// jamais rendue.
    pub fn self_test() {
        match run() {
            Ok(()) => log::info!("[net] PASS"),
            Err(reason) => log::error!("[net] FAIL: {reason}"),
        }
    }

    fn run() -> Result<(), &'static str> {
        let mut card = bring_up()?;
        let ours = card.address();
        let link = wait_for_link(&card).ok_or("the link stays down")?;
        log::info!(
            "[net] {} up: address {}, link {} Mbit/s, {} duplex",
            e1000::MODEL,
            Shown(ours),
            link.megabits,
            if link.full_duplex { "full" } else { "half" }
        );
        let gateway = exchange(&mut card, ours)?;
        log::info!("[net] ARP: 10.0.2.2 is at {}", Shown(gateway));
        for _ in 1..EXCHANGES {
            if exchange(&mut card, ours)? != gateway {
                return Err("the gateway changed its address");
            }
        }
        if card.damaged() != 0 {
            return Err("damaged frames received");
        }
        log::info!("[net] {EXCHANGES} ARP exchanges, around both rings");
        Ok(())
    }

    fn bring_up() -> Result<Card<Mmio>, &'static str> {
        let adapter = e1000::Adapter::probe().ok_or("no card")?;
        let bar = adapter.registers().ok_or("no memory BAR")?;
        if bar + REGISTER_BYTES as u64 > hal::HHDM_SIZE {
            return Err("its registers above 4 GiB");
        }
        adapter.enable();
        // SAFETY: BAR 0 is the card's register block (128 KiB), under 4 GiB and
        // so in the direct map; only this test touches it.
        let registers = unsafe { Mmio::new((hal::HHDM_OFFSET.load(Ordering::Acquire) + bar) as usize) };
        let memory = Memory { rings: block(RINGS_BYTES)?, receive: block(RECEIVE_BYTES)?, send: block(SEND_BYTES)? };
        Card::bring_up(registers, memory).map_err(|error| match error {
            e1000::card::CardError::Reset => "the card stays in its reset",
            e1000::card::CardError::NoAddress => "the card has no address",
        })
    }

    /// Au moins `bytes` octets contigus, à la carte pour toujours.
    fn block(bytes: usize) -> Result<Dma, &'static str> {
        let order = bytes.div_ceil(PAGE_SIZE).next_power_of_two().trailing_zeros() as usize;
        crate::dma::block(order).map(|block| Dma {
            physical: block.physical,
            address: block.address,
            bytes: block.bytes,
        })
    }

    fn sleep_a_millisecond() {
        // SAFETY: the boot thread, at PASSIVE_LEVEL; it waits for nothing but
        // the interval.
        let _ = unsafe { ke_delay_execution_thread::<KePlatform>(ProcessorMode::Kernel, false, MILLISECOND) };
    }

    fn wait_for_link(card: &Card<Mmio>) -> Option<Link> {
        (0..LINK_MS).find_map(|_| {
            let link = card.link();
            if link.is_none() {
                sleep_a_millisecond();
            }
            link
        })
    }

    /// Demande à tous qui a l'adresse de la passerelle, et attend sa réponse.
    fn exchange(card: &mut Card<Mmio>, ours: MacAddress) -> Result<MacAddress, &'static str> {
        let request = request(ours);
        let mut buffer = [0; MAXIMUM_FRAME];
        for _ in 0..ATTEMPTS {
            card.send(&request).map_err(|_| "a request not taken by the card")?;
            for _ in 0..REPLY_MS {
                while let Some(length) = card.receive(&mut buffer) {
                    if let Some(gateway) = answer(&buffer[..length], ours) {
                        return Ok(gateway);
                    }
                }
                sleep_a_millisecond();
            }
        }
        Err("no answer to an ARP request")
    }

    fn request(ours: MacAddress) -> [u8; ARP_BYTES] {
        let mut frame = [0; ARP_BYTES];
        frame[0..6].fill(0xFF);
        frame[6..12].copy_from_slice(&ours);
        frame[12..20].copy_from_slice(&ARP_HEADER);
        frame[20..22].copy_from_slice(&REQUEST);
        frame[22..28].copy_from_slice(&ours);
        frame[28..32].copy_from_slice(&GUEST);
        frame[38..42].copy_from_slice(&GATEWAY);
        frame
    }

    /// L'adresse que donne `frame`, si c'est la réponse de la passerelle à
    /// notre demande.
    fn answer(frame: &[u8], ours: MacAddress) -> Option<MacAddress> {
        let frame = frame.get(..ARP_BYTES)?;
        let ours_asked = frame[0..6] == ours && frame[32..38] == ours && frame[38..42] == GUEST;
        let gateway_answers = frame[12..20] == ARP_HEADER && frame[20..22] == REPLY && frame[28..32] == GATEWAY;
        (ours_asked && gateway_answers).then(|| frame[22..28].try_into().expect("six bytes"))
    }

    /// Une adresse Ethernet, écrite comme d'habitude.
    struct Shown(MacAddress);

    impl core::fmt::Display for Shown {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let [a, b, c, d, e, g] = self.0;
            write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
        }
    }
}
