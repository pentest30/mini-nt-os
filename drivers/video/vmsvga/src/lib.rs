//! `vmsvga` (`docs/compat/m8-carte-3d.md`) : le pilote de la carte VMware
//! SVGA II, celle qui fait dessiner la carte de l'hôte dans une machine
//! virtuelle. VirtualBox la donne sous deux formes : avec son contrôleur
//! `vboxsvga` (PCI 80EE:BEEF, qui reste aussi le VGA du pilote
//! `bochs-dispi`) et avec `vmsvga` (15AD:0405, celle de VMware et de
//! `-vga vmware` de QEMU, en 2D seulement).
//!
//! Le pilote trouve la carte ([`Adapter::probe`]), négocie sa version et lit
//! ce qu'elle offre ([`registers::Offer`]) ; il sait poser sa file de
//! commandes et ses barrières ([`fifo::Fifo`]), et lui soumettre des tampons
//! de commandes ([`command_buffer::CommandBuffer`]).
//!
//! Il sait aussi juger les commandes 3D qu'un processus compose (ADR-033) :
//! [`verifier::verify`] n'en laisse passer qu'une liste fermée, dont chaque
//! numéro est un objet du fichier du processus ([`objects::Objects`]) et
//! chaque taille tient dans la forme de l'objet ([`shape::Shape`]). Un
//! processus les donne par `\Device\Svga0` ([`device`]) ; [`card`] tient la
//! file des tampons et la durée de vie de ce que la carte connaît, [`mob`]
//! décrit à la carte les pages d'un tampon. Le pilote ne compose lui-même
//! aucune commande de dessin, sauf celles de l'auto-test (feature `self-test`,
//! jamais dans un noyau ordinaire) : un triangle dessiné par la carte, relu et
//! vérifié pixel par pixel (`self_test`).
//!
//! Au démarrage, le noyau lit ce que la carte offre et ne l'allume pas :
//! elle l'est du premier fichier ouvert à deux secondes après le dernier.
//! L'affichage reste à `bochs-dispi` ou à `gopfb`.
//!
//! Le comportement de la carte vient de ses en-têtes (`vmware`) et de ce
//! qu'on observe dans VirtualBox ; ses sources (GPL-3.0) ont servi de
//! spécification, aucun code n'en vient.
//!
//! # IRQL
//! Un seul appelant à la fois ; [`Adapter::probe`] au démarrage, à
//! PASSIVE_LEVEL (`hal::pci`).

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod card;
pub mod command_buffer;
#[cfg(any(test, feature = "self-test"))]
pub mod commands;
pub mod device;
pub mod fifo;
pub mod memory;
pub mod mob;
pub mod objects;
pub mod registers;
#[cfg(any(test, feature = "self-test"))]
pub mod self_test;
#[cfg(any(test, feature = "self-test"))]
pub mod shader;
pub mod shape;
#[cfg(any(test, feature = "self-test"))]
pub mod triangle;
pub mod verifier;
pub mod vmware;

use core::fmt;

use hal::pci::Function;

/// The time, in units of 100 ns (`hal::timer::precise_time`).
pub type Clock = fn() -> u64;

/// What the driver can fail on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The FIFO's memory has no room for commands.
    FifoTooSmall,
    FifoFull,
    /// The card does not write the fences it passes.
    NoFence,
    /// The card did not do it in time.
    Timeout(&'static str),
    /// The size of the commands, in bytes.
    CommandsTooLong(usize),
    /// The status of a submission the card refused.
    Submission(u32),
    /// The command the card refused, and where it starts, in bytes.
    Command {
        id: u32,
        offset: u32,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::FifoTooSmall => f.write_str("its FIFO is too small"),
            Self::FifoFull => f.write_str("its FIFO is full"),
            Self::NoFence => f.write_str("it writes no fence"),
            Self::Timeout(what) => write!(f, "{what} did not end in time"),
            Self::CommandsTooLong(bytes) => write!(f, "{bytes} bytes of commands do not fit a buffer"),
            Self::Submission(status) => write!(f, "a submission ended with status {status}"),
            Self::Command { id, offset } => write!(f, "command {id} refused at offset {offset}"),
        }
    }
}

/// Spins until `done`, at most `timeout`; `false` if it never was.
pub(crate) fn wait_until(clock: Clock, timeout: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = clock().saturating_add(timeout);
    loop {
        if done() {
            return true;
        }
        if clock() >= deadline {
            // Once more: the wait may have been preempted past its deadline.
            return done();
        }
        core::hint::spin_loop();
    }
}

/// The cards: vendor, device, name, and which BAR is what.
struct Model {
    vendor: u16,
    device: u16,
    name: &'static str,
    ports_bar: u8,
    framebuffer_bar: u8,
    fifo_bar: u8,
}

const MODELS: [Model; 2] = [
    Model {
        vendor: 0x80EE,
        device: 0xBEEF,
        name: "VirtualBox VBoxSVGA",
        ports_bar: 1,
        framebuffer_bar: 0,
        fifo_bar: 2,
    },
    Model { vendor: 0x15AD, device: 0x0405, name: "VMware SVGA II", ports_bar: 0, framebuffer_bar: 1, fifo_bar: 2 },
];

/// An SVGA II card on the PCI bus.
#[derive(Clone, Copy, Debug)]
pub struct Adapter {
    pub function: Function,
    pub model: &'static str,
    /// Its I/O BAR.
    pub ports: u16,
    /// The physical address of its framebuffer.
    pub framebuffer: u64,
    /// The physical address of its FIFO.
    pub fifo: u64,
}

impl Adapter {
    /// The first SVGA II card. VirtualBox's plain VBoxVGA has the same
    /// vendor and device as its VBoxSVGA, but only the framebuffer's BAR: it
    /// is not one.
    ///
    /// # IRQL
    /// PASSIVE_LEVEL, at boot (`hal::pci`).
    pub fn probe() -> Option<Self> {
        MODELS.iter().find_map(|model| {
            let function = hal::pci::find(model.vendor, model.device)?;
            Some(Self {
                function,
                model: model.name,
                ports: hal::pci::io_bar(function, model.ports_bar)?,
                framebuffer: hal::pci::memory_bar(function, model.framebuffer_bar)?,
                fifo: hal::pci::memory_bar(function, model.fifo_bar)?,
            })
        })
    }
}

#[cfg(test)]
pub(crate) mod fake;

#[cfg(test)]
pub(crate) mod tests {
    use core::cell::Cell;

    use super::*;

    std::thread_local! {
        static NOW: Cell<u64> = const { Cell::new(0) };
    }
    extern crate std;

    /// A clock that advances by 1 each time it is read.
    pub(crate) fn clock() -> u64 {
        NOW.with(|now| {
            now.set(now.get() + 1);
            now.get()
        })
    }

    /// Moves [`clock`] on by `time`.
    pub(crate) fn pass(time: u64) {
        NOW.with(|now| now.set(now.get() + time));
    }

    #[test]
    fn a_wait_ends_at_its_deadline() {
        let mut turns = 0;
        assert!(!wait_until(clock, 10, || {
            turns += 1;
            false
        }));
        assert!((10..=12).contains(&turns), "{turns} turns");
    }

    #[test]
    fn a_wait_looks_once_more_after_its_deadline() {
        let mut turns = 0;
        assert!(wait_until(clock, 0, || {
            turns += 1;
            turns == 2
        }));
    }
}
