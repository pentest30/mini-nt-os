//! Le réseau au démarrage (M9, `docs/compat/m9-reseau.md`, ADR-035) : la carte
//! 82540EM (`drivers/net/e1000`), trouvée et journalisée, sans être mise en
//! route tant que rien ne s'en sert.
//!
//! La feature `test-net` ajoute `self_test` : la carte mise en route porte la
//! pile TCP/IP (`kernel/net`), qui se demande un écho à elle-même, puis en
//! demande assez à la passerelle de QEMU pour faire le tour des deux anneaux
//! de la carte. Le thread de démarrage fait avancer la pile lui-même.
//!
//! Pas encore : le thread du réseau et les interruptions de la carte, qui
//! viennent ensemble ; AFD, sans lequel aucun programme n'atteint la pile.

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
pub use ping::self_test;

#[cfg(feature = "test-net")]
mod ping {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use e1000::card::{Card, CardError, Link as Connection, Memory, Mmio, RECEIVE_BYTES, REGISTER_BYTES};
    use e1000::card::{RINGS_BYTES, SEND_BYTES};
    use hal::dma::Dma;
    use hal::timer::precise_time;
    use ke::dispatcher::{ke_delay_execution_thread, ProcessorMode};
    use ke::sched::KePlatform;
    use net::{Ipv4Addr, Link, MacAddress, Stack, ECHO_DATA_BYTES};

    use crate::dma::PAGE_SIZE;

    /// Les adresses du réseau de QEMU (`-netdev user`) : celle qu'il donne à
    /// l'invité, et celle de la passerelle, qu'il joue lui-même. VirtualBox (NAT)
    /// a les mêmes.
    const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    const PREFIX: u8 = 24;
    /// Plus que les descripteurs de l'un et de l'autre anneau (128 et 64), deux
    /// fois.
    const ECHOES: u16 = 300;
    /// Une milliseconde, en 100 ns, relative.
    const MILLISECOND: i64 = -10_000;
    /// L'attente d'une réponse, et celle du lien, en millisecondes.
    const REPLY_MS: usize = 2_000;
    const LINK_MS: usize = 5_000;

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

        fn send(&mut self, frame: &[u8]) {
            // Refusée seulement par un anneau plein sans câble (`ready`).
            let _ = self.0.send(frame);
        }

        fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
            self.0.receive(buffer)
        }
    }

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
        let card = bring_up()?;
        let link = wait_for_link(&card).ok_or("the link stays down")?;
        log::info!(
            "[net] {} up: address {}, link {} Mbit/s, {} duplex",
            e1000::MODEL,
            Shown(card.address()),
            link.megabits,
            if link.full_duplex { "full" } else { "half" }
        );
        let mut stack = Stack::new(Some(Box::new(CardLink(card))), seed(), precise_time());
        echo(&mut stack, Ipv4Addr::LOCALHOST, 0)?;
        stack.set_address(GUEST, PREFIX, Some(GATEWAY)).map_err(|_| "the stack refuses its address")?;
        echo(&mut stack, GUEST, 0)?;
        log::info!("[net] ping: 127.0.0.1 and {GUEST} answer by the local loop");
        // La plus longue trame d'abord : 1 514 octets, dans les deux sens.
        let longest = echo_of(&mut stack, GATEWAY, ECHOES, ECHO_DATA_BYTES)?;
        log::info!("[net] ping: {GATEWAY} gives back {longest} bytes of data in one frame");
        let mut bytes = 0;
        let started = precise_time();
        for sequence in 0..ECHOES {
            bytes += echo(&mut stack, GATEWAY, sequence)?;
        }
        let elapsed = (precise_time() - started) / 10_000;
        log::info!("[net] ping: {ECHOES} replies from {GATEWAY}, {bytes} bytes of data");
        log::info!("[net] ping: {elapsed} ms in all, a poll a millisecond");
        Ok(())
    }

    /// Un écho d'une longueur qui change avec `sequence`.
    fn echo(stack: &mut Stack, to: Ipv4Addr, sequence: u16) -> Result<usize, &'static str> {
        echo_of(stack, to, sequence, usize::from(sequence) * 499 % (ECHO_DATA_BYTES + 1))
    }

    /// Demande à `to` un écho de `length` octets et attend sa réponse, qui doit
    /// rendre les mêmes : `length`.
    fn echo_of(stack: &mut Stack, to: Ipv4Addr, sequence: u16, length: usize) -> Result<usize, &'static str> {
        let data: Vec<u8> = (0..length).map(|at| (at ^ usize::from(sequence)) as u8).collect();
        stack.send_echo(to, sequence, &data).map_err(|_| "the stack refuses an echo request")?;
        for _ in 0..REPLY_MS {
            stack.poll(precise_time());
            if let Some(reply) = stack.receive_echo() {
                let same = reply.from == to && reply.sequence == sequence && reply.data == data;
                return if same { Ok(length) } else { Err("a reply that is not to the request") };
            }
            sleep_a_millisecond();
        }
        Err("no reply to an echo request")
    }

    /// De quoi ne pas donner deux fois les mêmes nombres : le compteur du
    /// processeur, qui dépend du temps que le firmware a pris.
    fn seed() -> u64 {
        // SAFETY: RDTSC reads a counter; the kernel already times itself by it.
        unsafe { core::arch::x86_64::_rdtsc() }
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
            CardError::Reset => "the card stays in its reset",
            CardError::NoAddress => "the card has no address",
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

    fn wait_for_link(card: &Card<Mmio>) -> Option<Connection> {
        (0..LINK_MS).find_map(|_| {
            let link = card.link();
            if link.is_none() {
                sleep_a_millisecond();
            }
            link
        })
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
